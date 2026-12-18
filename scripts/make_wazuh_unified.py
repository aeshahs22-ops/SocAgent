"""Convert pulled Wazuh alerts into UnifiedAlert files with the Wazuh Adapter (decisions D51-D53).

Usage (from the project root, after scripts/pull_wazuh_alerts.py):
    python scripts/make_wazuh_unified.py                 # every data/detections/wazuh/*.jsonl
    python scripts/make_wazuh_unified.py --name s1_s20

Before converting, each <name>.jsonl is checked against its <name>.pull.json: the sha256 and the
number of lines must match what the puller recorded, otherwise the script stops (the evidence
changed after the pull). The .jsonl files are only read.

Every line ends up in exactly one of: converted, rejected (not JSON, or not a valid alert; listed
with the reason), exact duplicate (same Wazuh id and identical alert, kept once).

Windows alerts are also checked against Windows' own rendering of the event
(data.win.system.message): every field the adapter decodes must have the same value there,
ignoring line breaks and letter case. Differences are listed; they do not stop the run.

Writes data/unified/wz-*.json (ignored by git), data/unified/MANIFEST_wazuh.csv and
data/detections/RUN_INFO_wazuh.md (both committed, no raw event values). As in
make_unified.py, an alert_id already in MANIFEST_wazuh.csv must keep its event_sha256, otherwise
the script stops (labels would point to different content). sd-* and ev-* files are never touched.
"""
import argparse
import csv
import hashlib
import json
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # so "src" imports work when run as a script

from src.adapters.wazuh_adapter import (WINDOWS_DECODER, convert_wazuh_alerts, decode_value,  # noqa: E402
                                        sysmon_name, unwrap)
from src.schema import UnifiedAlert  # noqa: E402

DETECTIONS_DIR = Path("data/detections/wazuh")
UNIFIED_DIR = Path("data/unified")
MANIFEST = UNIFIED_DIR / "MANIFEST_wazuh.csv"
RUN_INFO = Path("data/detections/RUN_INFO_wazuh.md")
COLUMNS = ["alert_id", "dataset", "wazuh_rule_id", "wazuh_level", "rule_name", "rule_severity", "event_id",
           "record_number", "event_sha256", "timestamp", "known_leak"]
MESSAGE_KEY = re.compile(r"^([A-Za-z]+): ?(.*)$")


# ---------- inputs ----------

def file_sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def check_pull(jsonl):
    """Problems between <name>.jsonl and its <name>.pull.json ([] if they match)."""
    meta_path = jsonl.with_name(jsonl.name[:-len(".jsonl")] + ".pull.json")
    if not meta_path.exists():
        return [f"{meta_path} is missing: no record of how {jsonl.name} was collected"]
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    problems = []
    if meta.get("alerts_sha256") != file_sha256(jsonl):
        problems.append(f"sha256 of {jsonl.name} differs from {meta_path.name}")
    lines = sum(1 for line in jsonl.read_text(encoding="utf-8").splitlines() if line.strip())
    if meta.get("collected") != lines:
        problems.append(f"{jsonl.name} has {lines} lines, {meta_path.name} says {meta.get('collected')} were collected")
    if meta.get("total_reported") != meta.get("collected"):
        problems.append(f"{meta_path.name}: total_reported {meta.get('total_reported')} != collected {meta.get('collected')}")
    return problems


def read_lines(jsonl):
    """[(record or None, error)] per non-empty line; a line that is not JSON gets an error."""
    out = []
    for line in jsonl.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            out.append((json.loads(line), None))
        except json.JSONDecodeError as exc:
            out.append((None, f"not JSON: {exc}"))
    return out


# ---------- check against Windows' rendering ----------

def message_fields(message):
    """'Process Create:\\r\\nRuleName: -\\r\\nUtcTime: ...' -> {field: value}. Lines without
    'Name:' continue the previous value (multi-line command lines)."""
    fields, last = {}, None
    for line in message.strip('"').replace("\r\n", "\n").split("\n")[1:]:
        m = MESSAGE_KEY.match(line)
        if m:
            last = m.group(1)
            fields[last] = m.group(2)
        elif last:
            fields[last] += "\n" + line
    return fields


def same(a, b):
    return " ".join(str(a).split()).casefold() == " ".join(str(b).split()).casefold()


def message_differences(record):
    """Decoded eventdata fields whose value differs from data.win.system.message."""
    alert, _ = unwrap(record)
    win = (alert.get("data") or {}).get("win") or {}
    message = (win.get("system") or {}).get("message")
    if not message:
        return []
    shown = message_fields(message)
    diffs = []
    for key, value in (win.get("eventdata") or {}).items():
        name = sysmon_name(key)
        if name in shown and not same(decode_value(value), shown[name]):
            diffs.append(name)
    return diffs


# ---------- outputs ----------

def manifest_row(alert):
    rule = alert.meta["wazuh_rule"]
    return {
        "alert_id": alert.alert_id, "dataset": alert.meta["dataset"], "wazuh_rule_id": rule.get("id"),
        "wazuh_level": rule.get("level"), "rule_name": alert.rule_name, "rule_severity": alert.rule_severity,
        "event_id": alert.raw_log.get("EventID", ""), "record_number": alert.raw_log.get("RecordNumber", ""),
        "event_sha256": alert.meta["event_sha256"], "timestamp": alert.timestamp.isoformat(),
        "known_leak": alert.meta["known_leak"],
    }


def check_against_old_manifest(rows, manifest=MANIFEST):
    """Stop if an existing alert_id now points to different event content."""
    if not manifest.exists():
        return
    with open(manifest, newline="", encoding="utf-8") as f:
        old = {r["alert_id"]: r["event_sha256"] for r in csv.DictReader(f)}
    new = {r["alert_id"]: r["event_sha256"] for r in rows}
    changed = [a for a in old.keys() & new.keys() if old[a] != new[a]]
    if changed:
        sys.exit(f"STOP: {len(changed)} alert IDs now point to different content, e.g. {changed[:3]}")
    print(f"Manifest check: {len(old.keys() & new.keys())} IDs unchanged, "
          f"{len(new.keys() - old.keys())} new, {len(old.keys() - new.keys())} no longer present")


def run_info(results, written):
    lines = ["# Detection run info: Wazuh", "",
             f"- Generated by `scripts/make_wazuh_unified.py` on {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC",
             "- Adapter: `src/adapters/wazuh_adapter.py` (decisions D51-D53)", ""]
    lines += ["| Collection | sha256 of .jsonl | Lines | Converted | Rejected | Exact duplicates | known_leak | Differences from system.message |",
              "|---|---|---|---|---|---|---|---|"]
    for r in results:
        lines.append(f"| {r['name']} | `{r['sha256']}` | {r['lines']} | {r['converted']} | {len(r['rejected'])} | "
                     f"{r['duplicates']} | {r['leaks']} | {r['message_diffs']} |")
    lines += ["", f"UnifiedAlert files written: {written} (`data/unified/wz-*.json`, ignored by git).", ""]
    for r in results:
        for line, reason in r["rejected"]:
            lines.append(f"- {r['name']} line {line} rejected: {reason}")
        for alert_id, fields in r["diff_details"]:
            lines.append(f"- {r['name']} {alert_id}: decoded value differs from system.message in {', '.join(fields)}")
    return "\n".join(lines).rstrip() + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description="Wazuh alerts -> data/unified/wz-*.json")
    parser.add_argument("--name", action="append", help="collection name (repeatable); default: all")
    parser.add_argument("--detections", type=Path, default=DETECTIONS_DIR)
    parser.add_argument("--unified", type=Path, default=UNIFIED_DIR)
    args = parser.parse_args(argv)

    files = ([args.detections / f"{n}.jsonl" for n in args.name] if args.name
             else sorted(args.detections.glob("*.jsonl")))
    if not files:
        print(f"No .jsonl files in {args.detections}; run scripts/pull_wazuh_alerts.py first.")
        return 1
    results, all_alerts = [], {}
    for jsonl in files:
        problems = check_pull(jsonl)
        if problems:
            print(f"STOP: {jsonl}: " + "; ".join(problems))
            return 1
        name = jsonl.name[:-len(".jsonl")]
        lines = read_lines(jsonl)
        records = [rec for rec, err in lines]
        not_json = [(n, err) for n, (rec, err) in enumerate(lines, start=1) if err]
        parsed = [(n, rec) for n, (rec, err) in enumerate(lines, start=1) if not err]
        alerts, rejected, duplicates = convert_wazuh_alerts([rec for _, rec in parsed], dataset=name)
        rejected = not_json + [(parsed[i - 1][0], reason) for i, reason in rejected]
        diff_details = []
        for rec in records:
            if rec is None:
                continue
            alert, _ = unwrap(rec)
            if (alert.get("decoder") or {}).get("name") == WINDOWS_DECODER:
                diffs = message_differences(rec)
                if diffs:
                    diff_details.append((f"wz-{alert.get('id')}", diffs))
        for a in alerts:
            if a.alert_id in all_alerts:
                sys.exit(f"STOP: {a.alert_id} is in more than one collection")
            all_alerts[a.alert_id] = a
        results.append({"name": name, "sha256": file_sha256(jsonl), "lines": len(lines), "converted": len(alerts),
                        "rejected": rejected, "duplicates": duplicates,
                        "leaks": sum(1 for a in alerts if a.meta["known_leak"]),
                        "message_diffs": len(diff_details), "diff_details": diff_details})
        assert len(alerts) + len(rejected) + duplicates == len(lines), "every line must be accounted for"

    alerts = sorted(all_alerts.values(), key=lambda a: (a.timestamp, a.alert_id))
    rows = [manifest_row(a) for a in alerts]
    manifest = args.unified / MANIFEST.name
    check_against_old_manifest(rows, manifest)
    args.unified.mkdir(parents=True, exist_ok=True)
    for a in alerts:
        (args.unified / f"{a.alert_id}.json").write_text(a.model_dump_json(indent=2), encoding="utf-8")
    with open(manifest, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=COLUMNS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    for a in alerts:   # Week 1 Definition of Done, for this source: every file validates
        UnifiedAlert.model_validate_json((args.unified / f"{a.alert_id}.json").read_text(encoding="utf-8"))
    stale = sorted(p.name for p in args.unified.glob("wz-*.json") if p.stem not in all_alerts)
    if args.unified == UNIFIED_DIR:
        RUN_INFO.write_text(run_info(results, len(alerts)), encoding="utf-8")

    for r in results:
        print(f"{r['name']}: {r['lines']} lines -> {r['converted']} converted, {len(r['rejected'])} rejected, "
              f"{r['duplicates']} exact duplicates; known_leak {r['leaks']}; "
              f"differences from system.message {r['message_diffs']}")
        for line, reason in r["rejected"]:
            print(f"  rejected line {line}: {reason}")
        for alert_id, fields in r["diff_details"]:
            print(f"  {alert_id}: differs from system.message in {', '.join(fields)}")
    print(f"Wrote {len(alerts)} UnifiedAlert files (all valid) and {manifest}")
    print(f"Severity: {dict(Counter(a.rule_severity for a in alerts))}")
    if stale:
        print(f"Note: {len(stale)} wz-*.json files are not from these collections (left as they are): {stale[:5]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
