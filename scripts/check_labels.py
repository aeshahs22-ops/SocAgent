"""Validate the human-written ground-truth labels (eval/labels.csv) before they are frozen.

Usage (from the project root, after scripts/make_unified.py):
    python scripts/check_labels.py [--labels eval/labels.csv]
    python scripts/check_labels.py --set v2 --labels eval/labels_v2.csv   # labels-v2 (D32)
    python scripts/check_labels.py --set wazuh --labels eval/labels_wazuh.csv   # labels-wazuh-v1 (D56)

This script only READS labels. It never writes, fills in or suggests label values (rule 2).

Checks (errors make the exit code 1; warnings are printed but do not fail):
- columns are exactly the plan's columns
- 30-50 rows, no duplicate alert_id
- every alert_id exists in data/unified/ (falls back to MANIFEST.csv if the alert files
  have not been generated, with a warning)
- no empty required values; true_technique required for malicious rows
- valid verdict / should_escalate / severity values; malicious and uncertain must escalate
- true_technique looks like T1234 or T1234.001 and is an active technique in our
  ATT&CK bundle (if data/mitre/enterprise-attack.json exists)
- source_dataset and synthetic agree with the alert's metadata
- no known_leak alerts (decision D5)
- about 60% malicious / 40% benign (warning outside 50-70%)
- at least 6 different techniques among malicious rows
- near-duplicates: same event, same (dataset, rule) or same command line (warnings)

With --set v2 (D32) the row range is 100-200 and there is no malicious-share target (EVTX adds
mostly attacks). Two extra errors: a row whose notes still contain the "[PREFILL]" marker has
not been reviewed, and every row of eval/labels.csv (v1) must appear in v2 unchanged.

With --set wazuh (D56) the row range is 10-200, there is no malicious-share target (the lab ran
attacks; real benign alerts need the normal-activity baseline), and every row must be a Wazuh
alert (wz-). The [PREFILL] check applies to every set.

Exit codes: 0 = no errors, 1 = errors found, 2 = labels file missing.
"""
import argparse
import csv
import json
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # so "src" imports work when run as a script

LABELS = Path("eval/labels.csv")
UNIFIED_DIR = Path("data/unified")
MANIFEST = UNIFIED_DIR / "MANIFEST.csv"
MITRE = Path("data/mitre/enterprise-attack.json")

COLUMNS = ["alert_id", "true_verdict", "should_escalate", "true_technique", "expected_severity",
           "source_dataset", "synthetic", "notes"]
REQUIRED = ["alert_id", "true_verdict", "should_escalate", "expected_severity", "source_dataset", "synthetic"]
VERDICTS = {"malicious", "benign", "uncertain"}
ESCALATE = {"yes", "no"}
SEVERITIES = {"low", "medium", "high", "critical"}  # the same values as Severity in src/schema.py
BOOLEANS = {"true": True, "false": False}
TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")

MIN_ROWS, MAX_ROWS = 30, 50
TARGET_MALICIOUS, TOLERANCE = 0.60, 0.10   # plan: "about 60% malicious, 40% benign"
MIN_TECHNIQUES = 6

# Label versions: row range and malicious-share target (None = no target)
LABEL_SETS = {
    "v1": {"rows": (MIN_ROWS, MAX_ROWS), "target_malicious": TARGET_MALICIOUS},
    "v2": {"rows": (100, 200), "target_malicious": None},   # D32: v1 + about 120 EVTX alerts
    "wazuh": {"rows": (10, 200), "target_malicious": None},  # D56: Wazuh lab alerts only
}
# Alert ID prefix every row of a set must have (None = any). Wazuh labels are a separate test set.
SET_PREFIX = {"v1": None, "v2": None, "wazuh": "wz-"}
PREFILL_MARKER = "[PREFILL]"   # written by scripts/make_labels_v2.py, removed by the reviewer


@dataclass
class Report:
    errors: list = field(default_factory=list)
    warnings: list = field(default_factory=list)
    stats: dict = field(default_factory=dict)


# ---------- loading ----------

# Alert files and the manifest of each source (ev-: EVTX, D31; wz-: Wazuh, D56)
SOURCE_FILES = [("sd-", "MANIFEST.csv"), ("ev-", "MANIFEST_evtx.csv"), ("wz-", "MANIFEST_wazuh.csv")]


def load_alert_info(unified_dir=UNIFIED_DIR):
    """alert_id -> facts needed for validation, and where they came from.

    Per source: the UnifiedAlert files if there are any, else that source's manifest (so the
    Wazuh files alone do not hide the Security-Datasets and EVTX alerts).
    Reads meta here on purpose: validation compares labels with the alert's metadata.
    Nothing from this script is ever sent to the LLM or used in a retrieval query.
    """
    unified_dir = Path(unified_dir)
    info, used = {}, []
    for prefix, manifest_name in SOURCE_FILES:
        files = sorted(unified_dir.glob(f"{prefix}*.json"))
        manifest = unified_dir / manifest_name
        if files:
            for path in files:
                a = json.loads(path.read_text(encoding="utf-8"))
                meta, raw = a.get("meta", {}), a.get("raw_log", {})
                info[a["alert_id"]] = {
                    "dataset": meta.get("dataset"), "synthetic": bool(meta.get("synthetic")),
                    "known_leak": meta.get("known_leak", ""),
                    "rule_id": meta.get("sigma_rule_id") or (meta.get("wazuh_rule") or {}).get("id"),
                    "rule_name": a.get("rule_name"), "event_sha256": meta.get("event_sha256"),
                    "command_line": raw.get("CommandLine") or raw.get("ScriptBlockText") or "",
                }
            used.append(f"{len(files)} {prefix}* UnifiedAlert files")
        elif manifest.exists():
            with open(manifest, newline="", encoding="utf-8") as f:
                for r in csv.DictReader(f):
                    info[r["alert_id"]] = {
                        "dataset": r["dataset"], "synthetic": r.get("synthetic", "false").lower() == "true",
                        "known_leak": r["known_leak"], "rule_id": r.get("rule_id") or r.get("wazuh_rule_id"),
                        "rule_name": r["rule_name"],
                        "event_sha256": r["event_sha256"], "command_line": "", "from_manifest": True,
                    }
            used.append(f"{manifest_name} only (no {prefix}* files; command-line checks skipped)")
    if used:
        return info, f"{'; '.join(used)} in {unified_dir}"
    return info, "no UnifiedAlert data found"


def load_attack_ids(mitre_path=MITRE):
    """Active (not revoked/deprecated) technique IDs from the ATT&CK bundle, or None if absent."""
    if not Path(mitre_path).exists():
        return None
    from src.rag.build_index import parse_techniques

    techniques, _ = parse_techniques(json.loads(Path(mitre_path).read_text(encoding="utf-8")))
    return {t["technique_id"] for t in techniques}


def load_revoked(mitre_path=MITRE):
    """Revoked technique ID -> the ID that replaces it (from "revoked-by" relationships).

    Example in ATT&CK 19.2: T1562.002 (dataset metadata of SDWIN-220630130349) -> T1685.001.
    Only used to make the error message helpful; the labeler decides the label.
    """
    if not Path(mitre_path).exists():
        return {}
    from src.rag.build_index import attack_id

    bundle = json.loads(Path(mitre_path).read_text(encoding="utf-8"))
    objects = {o["id"]: o for o in bundle["objects"]}
    revoked = {}
    for rel in bundle["objects"]:
        if rel["type"] == "relationship" and rel.get("relationship_type") == "revoked-by":
            old, new = objects.get(rel["source_ref"]), objects.get(rel["target_ref"])
            if old and new and old["type"] == "attack-pattern" and attack_id(old) and attack_id(new):
                revoked[attack_id(old)] = attack_id(new)
    return revoked


def read_labels(path):
    """Return (header, rows) with every value stripped of surrounding spaces."""
    with open(path, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        header = reader.fieldnames or []
        rows = [{k: (v or "").strip() for k, v in row.items() if k is not None} for row in reader]
    return header, rows


# ---------- validation ----------

def normalize_command(text):
    return " ".join(text.lower().split())


def validate(header, rows, alerts, attack_ids=None, revoked=None, label_set="v1", base_rows=None):
    """Check labels against the plan's rules. Returns a Report; changes nothing.

    base_rows: rows of an earlier, frozen labels version that must appear here unchanged (v2).
    """
    rep = Report()
    min_rows, max_rows = LABEL_SETS[label_set]["rows"]
    target_malicious = LABEL_SETS[label_set]["target_malicious"]
    prefix = SET_PREFIX[label_set]
    missing_cols = [c for c in COLUMNS if c not in header]
    if missing_cols:
        rep.errors.append(f"missing columns: {', '.join(missing_cols)}")
        return rep
    extra = [c for c in header if c not in COLUMNS]
    if extra:
        rep.warnings.append(f"extra columns (ignored): {', '.join(extra)}")

    if not min_rows <= len(rows) <= max_rows:
        rep.errors.append(f"{len(rows)} rows; labels {label_set} needs {min_rows}-{max_rows}")
    if base_rows is not None:
        here = {r["alert_id"]: r for r in rows}
        for old in base_rows:
            if here.get(old["alert_id"]) != old:
                rep.errors.append(f"{old['alert_id']}: row of the earlier frozen labels is missing or changed")

    ids = Counter(r["alert_id"] for r in rows)
    duplicates = {a: n for a, n in ids.items() if a and n > 1}
    for a, n in duplicates.items():
        rep.errors.append(f"duplicate alert_id {a} ({n} rows)")

    invalid_rows = set()
    known_leak = []
    for line, r in enumerate(rows, start=2):  # line 1 is the header
        where = f"line {line} ({r['alert_id'] or 'no alert_id'})"

        def bad(msg):
            rep.errors.append(f"{where}: {msg}")
            invalid_rows.add(line)

        for col in REQUIRED:
            if not r[col]:
                bad(f"empty {col}")
        verdict, escalate = r["true_verdict"].lower(), r["should_escalate"].lower()
        if r["true_verdict"] and verdict not in VERDICTS:
            bad(f"invalid true_verdict '{r['true_verdict']}' (allowed: {', '.join(sorted(VERDICTS))})")
        if r["should_escalate"] and escalate not in ESCALATE:
            bad(f"invalid should_escalate '{r['should_escalate']}' (allowed: yes, no)")
        if verdict in ("malicious", "uncertain") and escalate == "no":
            bad(f"{verdict} alerts must have should_escalate = yes")
        if verdict == "benign" and escalate == "yes":
            rep.warnings.append(f"{where}: benign but should_escalate = yes")
        if r["expected_severity"] and r["expected_severity"].lower() not in SEVERITIES:
            bad(f"invalid expected_severity '{r['expected_severity']}' (allowed: {', '.join(sorted(SEVERITIES))})")
        if r["synthetic"] and r["synthetic"].lower() not in BOOLEANS:
            bad(f"invalid synthetic '{r['synthetic']}' (allowed: true, false)")

        tech = r["true_technique"]
        if verdict == "malicious" and not tech:
            bad("malicious row without true_technique")
        if tech and not TECHNIQUE.match(tech):
            bad(f"true_technique '{tech}' is not an ATT&CK ID like T1059 or T1059.001")
        elif tech and attack_ids is not None and tech not in attack_ids:
            hint = f" (revoked, replaced by {revoked[tech]})" if revoked and tech in revoked else ""
            bad(f"true_technique {tech} is not an active technique in our ATT&CK version{hint}")
        if not r["notes"]:
            rep.warnings.append(f"{where}: empty notes (the plan asks for a one-line reason)")
        if PREFILL_MARKER in r["notes"]:
            bad(f"still marked {PREFILL_MARKER}: not reviewed yet (remove the marker after review)")

        if prefix and r["alert_id"] and not r["alert_id"].startswith(prefix):
            bad(f"labels {label_set} only hold {prefix} alerts")
        alert = alerts.get(r["alert_id"])
        if r["alert_id"] and alert is None:
            bad("alert_id not found in the UnifiedAlert data")
            continue
        if alert is None:
            continue
        if alert["known_leak"]:
            known_leak.append(r["alert_id"])
            bad(f"known_leak alert must be excluded (decision D5): {alert['known_leak'][:80]}")
        if r["source_dataset"] and r["source_dataset"] != alert["dataset"]:
            bad(f"source_dataset '{r['source_dataset']}' but the alert comes from {alert['dataset']}")
        if r["synthetic"].lower() in BOOLEANS and BOOLEANS[r["synthetic"].lower()] != alert["synthetic"]:
            bad(f"synthetic '{r['synthetic']}' but the alert's metadata says {alert['synthetic']}")

    near_dupes = near_duplicates(rows, alerts)
    rep.warnings.extend(near_dupes)

    verdicts = Counter(r["true_verdict"].lower() for r in rows)
    total = len(rows) or 1
    malicious_share = verdicts["malicious"] / total
    if target_malicious is not None and abs(malicious_share - target_malicious) > TOLERANCE:
        rep.warnings.append(f"malicious share {malicious_share:.0%}, the plan aims for about "
                            f"{target_malicious:.0%} (accepted range {target_malicious - TOLERANCE:.0%}-"
                            f"{target_malicious + TOLERANCE:.0%})")
    techniques = {r["true_technique"] for r in rows if r["true_verdict"].lower() == "malicious" and r["true_technique"]}
    if len(techniques) < MIN_TECHNIQUES:
        rep.errors.append(f"only {len(techniques)} different techniques among malicious rows; "
                          f"the plan needs at least {MIN_TECHNIQUES}")

    rep.stats = {
        "total": len(rows),
        "malicious": verdicts["malicious"], "benign": verdicts["benign"], "uncertain": verdicts["uncertain"],
        "unique_techniques": sorted(techniques),
        "duplicate_ids": sum(n - 1 for n in duplicates.values()),
        "near_duplicate_warnings": len(near_dupes),
        "known_leak": known_leak,
        "invalid_rows": len(invalid_rows),
        "synthetic": sum(1 for r in rows if r["synthetic"].lower() == "true"),
        "prefill_left": sum(1 for r in rows if PREFILL_MARKER in r["notes"]),
    }
    return rep


def near_duplicates(rows, alerts):
    """Warnings for labeled alerts that are probably the same activity twice."""
    groups = {"the same raw event": defaultdict(list), "the same dataset and Sigma rule": defaultdict(list),
              "the same command line": defaultdict(list)}
    for r in rows:
        a = alerts.get(r["alert_id"])
        if a is None:
            continue
        groups["the same raw event"][a["event_sha256"]].append(r["alert_id"])
        groups["the same dataset and Sigma rule"][(a["dataset"], a["rule_id"])].append(r["alert_id"])
        if a["command_line"]:
            groups["the same command line"][normalize_command(a["command_line"])].append(r["alert_id"])
    warnings = []
    for what, group in groups.items():
        for members in group.values():
            unique = sorted(set(members))
            if len(unique) > 1:
                warnings.append(f"possible near-duplicates ({what}): {', '.join(unique)}")
    return warnings


# ---------- report ----------

def pct(n, total):
    return f"{n} ({n / total:.0%})" if total else str(n)


def format_report(rep, source):
    s = rep.stats
    lines = ["Label validation report", "=======================", f"Alert data: {source}"]
    if s:
        t = s["total"]
        lines += [
            f"Total labels:        {t}",
            f"Malicious:           {pct(s['malicious'], t)}",
            f"Benign:              {pct(s['benign'], t)}",
            f"Uncertain:           {pct(s['uncertain'], t)}",
            f"Synthetic rows:      {s['synthetic']}",
            f"Unique techniques:   {len(s['unique_techniques'])} {', '.join(s['unique_techniques'])}",
            f"Duplicate alert_ids: {s['duplicate_ids']}",
            f"Near-duplicate warnings: {s['near_duplicate_warnings']}",
            f"known_leak included: {len(s['known_leak'])} {', '.join(s['known_leak'])}",
            f"Invalid rows:        {s['invalid_rows']}",
            f"Not reviewed yet:    {s['prefill_left']} (rows marked {PREFILL_MARKER})",
        ]
    lines += ["", f"Errors ({len(rep.errors)}):"] + [f"  - {e}" for e in rep.errors]
    lines += ["", f"Warnings ({len(rep.warnings)}):"] + [f"  - {w}" for w in rep.warnings]
    lines += ["", "RESULT: " + ("FAILED, fix the errors above" if rep.errors else "OK, ready to freeze (see reports/week2_notes.md)")]
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Validate eval/labels.csv (read-only).")
    parser.add_argument("--labels", type=Path, default=LABELS)
    parser.add_argument("--unified", type=Path, default=UNIFIED_DIR)
    parser.add_argument("--mitre", type=Path, default=MITRE)
    parser.add_argument("--set", dest="label_set", choices=sorted(LABEL_SETS), default="v1",
                        help="labels version: v1 (eval/labels.csv), v2 (eval/labels_v2.csv, D32) "
                             "or wazuh (eval/labels_wazuh.csv, D56)")
    parser.add_argument("--base", type=Path, default=LABELS,
                        help="with --set v2: the frozen v1 file whose rows must appear unchanged")
    args = parser.parse_args(argv)

    if not args.labels.exists():
        print(f"{args.labels} does not exist yet. It is written by the human labeler "
              f"(columns: {','.join(COLUMNS)}). Nothing to validate.")
        return 2
    alerts, source = load_alert_info(args.unified)
    header, rows = read_labels(args.labels)
    base_rows = read_labels(args.base)[1] if args.label_set == "v2" else None   # v1 must stay unchanged in v2
    rep = validate(header, rows, alerts, load_attack_ids(args.mitre), load_revoked(args.mitre),
                   args.label_set, base_rows)
    if not alerts:
        rep.errors.append("no UnifiedAlert data: run scripts/make_unified.py first")
    elif any(alerts.get(r["alert_id"], {}).get("from_manifest") for r in rows):
        rep.warnings.append("alert files missing: command-line near-duplicate check skipped")
    print(format_report(rep, source))
    return 1 if rep.errors else 0


if __name__ == "__main__":
    sys.exit(main())
