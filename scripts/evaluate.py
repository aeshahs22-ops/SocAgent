"""Evaluate L1 runs against the frozen labels (plan Week 4).

Usage (from the project root):
    python scripts/evaluate.py l1_v1            # one run
    python scripts/evaluate.py l1_v1 l1_v2      # runs side by side (before/after)
    python scripts/evaluate.py l1_v1 l1_v1_r2 l1_v3   # up to three runs, e.g. with a repeat run

Input:
- eval/labels.csv (ground truth, frozen; only read here, never changed)
- eval/results/<run>/decisions_slim.csv and config.json (written by run_pipeline.py). The slim
  file has every field the metrics need and is committed, so anyone can recompute them (D25).
- eval/results/<run>/manual_hallucination.csv, optional (alert_id, hallucinated, note):
  invented claims found by reading the outputs by hand, hallucinated = yes or no.

Output in eval/results/<run>/:
- metrics.json  every metric for all alerts, real alerts only and synthetic alerts only (D6).
- errors.csv    one row per alert where verdict, escalate, technique (malicious alerts only)
                or severity differs from the label. category and explanation are filled in
                by hand during error analysis; a rerun keeps what was written there.

Metrics (the plan's Week 4 table, plus precision/recall/F1):
- missed attacks: malicious alerts not escalated (the headline metric)
- escalated false positives: benign alerts escalated
- escalation accuracy, and escalation precision/recall/F1 ("should escalate" = positive class)
- verdict accuracy, precision/recall/F1 per verdict, macro F1, confusion matrix
- MITRE exact and parent match (T1059.001 ~ T1059), over malicious alerts
- severity accuracy
- hallucination rate (auto flag): unverified_evidence or invalid_technique flag, or manual "yes"
- confirmed hallucination rate: manual "yes" / alerts in manual_hallucination.csv (D36)
- time per alert (mean, median, max latency_s) and cost

Verdicts stay malicious/benign/uncertain everywhere, because the labels use them (D21).
Only for display they get the usual SOC names: malicious = TP, benign = FP,
uncertain = needs_review.

Safety: the run must have used exactly this labels file (sha256 in its config.json) and must
have a decision for every labeled alert. Otherwise nothing is written.

Exit codes: 0 = done, 1 = refused.
"""
import argparse
import json
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # so "scripts" imports work when run as a script

from scripts.check_retrieval import file_sha256, parent  # noqa: E402

LABELS = Path("eval/labels.csv")
RESULTS_DIR = Path("eval/results")
VERDICTS = ["malicious", "benign", "uncertain"]
DISPLAY = {"malicious": "TP", "benign": "FP", "uncertain": "needs_review"}
HALLUCINATION_FLAGS = {"unverified_evidence", "invalid_technique"}
GROUPS = ["all", "real", "synthetic"]
# Alert sources by alert_id prefix. Source groups are added only when a run has more than one
# source (labels-v2, D32), so metrics.json of single-source runs stays as it was. wz-: Wazuh (D56).
SOURCES = {"security-datasets": "sd-", "evtx": "ev-", "wazuh": "wz-"}
HAND_COLUMNS = ["category", "explanation"]
ERROR_COLUMNS = ["alert_id", "synthetic", "differences", "true_verdict", "verdict", "should_escalate",
                 "escalate", "true_technique", "technique", "expected_severity", "severity",
                 "guardrail_flags", "hallucinated"] + HAND_COLUMNS


# ---------- inputs ----------

def read_csv(path):
    """Every column as text; empty cells stay "" instead of NaN."""
    return pd.read_csv(path, dtype=str, keep_default_na=False, encoding="utf-8-sig")


def read_manual(path):
    """{alert_id: True/False} from manual_hallucination.csv, or {} if there is no such file."""
    if not path.exists():
        return {}
    df = read_csv(path)
    answers = df.hallucinated.str.strip().str.lower()
    bad = df.alert_id[~answers.isin(["yes", "no"])]
    if len(bad):
        raise ValueError(f"{path}: hallucinated must be yes or no (alert_id {', '.join(bad)})")
    return dict(zip(df.alert_id.str.strip(), answers.eq("yes")))


def load_run(labels_path, run_dir):
    """Labels joined with one run's decisions: one row per labeled alert.

    Raises ValueError if the run used another labels file or does not cover every labeled alert.
    """
    config = json.loads((run_dir / "config.json").read_text(encoding="utf-8"))
    if config.get("labels_sha256") != file_sha256(labels_path):
        raise ValueError(f"{run_dir.name} was run on a different labels file than {labels_path}")

    labels = read_csv(labels_path)
    preds = read_csv(run_dir / "decisions_slim.csv")
    missing = sorted(set(labels.alert_id) - set(preds.alert_id))
    extra = sorted(set(preds.alert_id) - set(labels.alert_id))
    if missing:
        raise ValueError(f"{run_dir.name} has no decision for {len(missing)} labeled alert(s): "
                         f"{', '.join(missing)} (finish it with run_pipeline.py --resume)")
    if extra:
        raise ValueError(f"{run_dir.name} has decisions for alerts not in {labels_path}: {', '.join(extra)}")

    df = labels.merge(preds, on="alert_id", validate="one_to_one")
    df["gold_esc"] = df.should_escalate.eq("yes")
    df["escalate"] = df.escalate.eq("True")
    df["synthetic"] = df.synthetic.eq("true")
    df["latency_s"] = df.latency_s.astype(float)
    df["cost_usd"] = pd.to_numeric(df.cost_usd, errors="coerce")  # "" (price unknown) -> NaN

    manual = read_manual(run_dir / "manual_hallucination.csv")
    unknown = sorted(set(manual) - set(df.alert_id))
    if unknown:
        raise ValueError(f"manual_hallucination.csv names alerts not in the labels: {', '.join(unknown)}")
    flagged = df.guardrail_flags.str.split().map(lambda flags: bool(HALLUCINATION_FLAGS & set(flags)))
    df["hallucinated"] = flagged | df.alert_id.map(lambda a: manual.get(a, False))
    # D36: the hand review on its own, so auto-flag false alarms are visible
    df["reviewed"] = df.alert_id.isin(manual)
    df["confirmed_hallucinated"] = df.alert_id.map(lambda a: manual.get(a, False))
    return df, config


# ---------- metrics (pure functions, unit-tested) ----------

def ratio(n, d):
    return round(n / d, 4) if d else None


def prf(tp, fp, fn):
    """Precision, recall and F1 from counts. None where the denominator is 0."""
    return {
        "precision": ratio(tp, tp + fp),
        "recall": ratio(tp, tp + fn),
        "f1": ratio(2 * tp, 2 * tp + fp + fn),
        "tp": tp, "fp": fp, "fn": fn,
    }


def count(mask):
    return int(mask.sum())


def compute_metrics(df):
    """Every metric for the rows of df (one group of alerts)."""
    n = len(df)
    mal = df[df.true_verdict == "malicious"]
    ben = df[df.true_verdict == "benign"]

    per_class = {v: prf(count((df.verdict == v) & (df.true_verdict == v)),
                        count((df.verdict == v) & (df.true_verdict != v)),
                        count((df.verdict != v) & (df.true_verdict == v)))
                 for v in VERDICTS}
    present = [v for v in VERDICTS if (df.true_verdict == v).any()]  # macro F1 over labeled classes only
    costs = df.cost_usd.dropna()

    return {
        "alerts": n,
        "malicious_alerts": len(mal),
        "benign_alerts": len(ben),
        "missed_attacks": count(~mal.escalate),
        "missed_attacks_rate": ratio(count(~mal.escalate), len(mal)),
        "escalated_false_positives": count(ben.escalate),
        "escalated_false_positives_rate": ratio(count(ben.escalate), len(ben)),
        "escalation_accuracy": ratio(count(df.escalate == df.gold_esc), n),
        "escalation": prf(count(df.escalate & df.gold_esc),
                          count(df.escalate & ~df.gold_esc),
                          count(~df.escalate & df.gold_esc)),
        "verdict_accuracy": ratio(count(df.verdict == df.true_verdict), n),
        "verdict_per_class": per_class,
        "verdict_macro_f1": (round(sum(per_class[v]["f1"] for v in present) / len(present), 4)
                             if present else None),
        "verdict_confusion": {t: {p: count((df.true_verdict == t) & (df.verdict == p)) for p in VERDICTS}
                              for t in VERDICTS},
        "mitre_exact": ratio(count(mal.technique == mal.true_technique), len(mal)),
        "mitre_parent": ratio(count(mal.technique.map(parent) == mal.true_technique.map(parent)), len(mal)),
        "severity_accuracy": ratio(count(df.severity == df.expected_severity), n),
        "hallucinated_alerts": count(df.hallucinated),
        "hallucination_rate": ratio(count(df.hallucinated), n),
        "reviewed_alerts": count(df.reviewed),
        "confirmed_hallucinated_alerts": count(df.confirmed_hallucinated),
        "confirmed_hallucination_rate": ratio(count(df.confirmed_hallucinated), count(df.reviewed)),
        "latency_mean_s": round(float(df.latency_s.mean()), 3) if n else None,
        "latency_median_s": round(float(df.latency_s.median()), 3) if n else None,
        "latency_max_s": round(float(df.latency_s.max()), 3) if n else None,
        # None if any cost is unknown, so a total is never silently too low
        "cost_usd_total": round(float(costs.sum()), 6) if n and len(costs) == n else None,
        "cost_usd_per_alert": round(float(costs.mean()), 6) if n and len(costs) == n else None,
    }


def group_metrics(df):
    """Metrics for all alerts, real alerts only and synthetic alerts only (D6), and per source
    (Security-Datasets, EVTX) when the run has more than one."""
    groups = {"all": compute_metrics(df),
              "real": compute_metrics(df[~df.synthetic]),
              "synthetic": compute_metrics(df[df.synthetic])}
    by_source = {name: df[df.alert_id.str.startswith(prefix)] for name, prefix in SOURCES.items()}
    present = {name: part for name, part in by_source.items() if len(part)}   # D60: no empty groups
    if len(present) > 1:
        groups.update({name: compute_metrics(part) for name, part in present.items()})
    return groups


def differences(row):
    found = []
    if row.verdict != row.true_verdict:
        found.append("verdict")
    if row.escalate != row.gold_esc:
        found.append("escalate")
    if row.true_verdict == "malicious" and row.technique != row.true_technique:
        found.append("technique")
    if row.severity != row.expected_severity:
        found.append("severity")
    return " ".join(found)


def error_rows(df, previous=None):
    """errors.csv rows. previous: {alert_id: {category, explanation}} written by hand before."""
    previous = previous or {}
    rows = []
    for row in df.itertuples():
        diff = differences(row)
        if not diff:
            continue
        hand = previous.get(row.alert_id, {})
        rows.append({
            "alert_id": row.alert_id, "synthetic": "true" if row.synthetic else "false",
            "differences": diff,
            "true_verdict": row.true_verdict, "verdict": row.verdict,
            "should_escalate": row.should_escalate, "escalate": "yes" if row.escalate else "no",
            "true_technique": row.true_technique, "technique": row.technique,
            "expected_severity": row.expected_severity, "severity": row.severity,
            "guardrail_flags": row.guardrail_flags, "hallucinated": "yes" if row.hallucinated else "no",
            "category": hand.get("category", ""), "explanation": hand.get("explanation", ""),
        })
    return pd.DataFrame(rows, columns=ERROR_COLUMNS)


def read_previous_errors(path):
    """Hand-written category and explanation from an existing errors.csv, by alert_id."""
    if not path.exists():
        return {}
    old = read_csv(path)
    return {r["alert_id"]: {c: r.get(c, "") for c in HAND_COLUMNS} for r in old.to_dict("records")}


# ---------- report ----------

def pct(value):
    return "-" if value is None else f"{value:.0%}"


def num(value, digits=2):
    return "-" if value is None else f"{value:.{digits}f}"


def of(n, total, rate):
    return f"{n}/{total} ({pct(rate)})" if total else "-"


# (label, function: metrics of one group -> text). Missed attacks first: the plan's headline.
TABLE_ROWS = [
    ("Missed attacks", lambda m: of(m["missed_attacks"], m["malicious_alerts"], m["missed_attacks_rate"])),
    ("Escalated false positives",
     lambda m: of(m["escalated_false_positives"], m["benign_alerts"], m["escalated_false_positives_rate"])),
    ("Escalation accuracy", lambda m: pct(m["escalation_accuracy"])),
    ("Escalation precision", lambda m: pct(m["escalation"]["precision"])),
    ("Escalation recall", lambda m: pct(m["escalation"]["recall"])),
    ("Escalation F1", lambda m: num(m["escalation"]["f1"])),
    ("Verdict accuracy", lambda m: pct(m["verdict_accuracy"])),
    ("Verdict macro F1", lambda m: num(m["verdict_macro_f1"])),
    ("MITRE exact (malicious)", lambda m: pct(m["mitre_exact"])),
    ("MITRE parent (malicious)", lambda m: pct(m["mitre_parent"])),
    ("Severity accuracy", lambda m: pct(m["severity_accuracy"])),
    ("Hallucination (auto flag)", lambda m: of(m["hallucinated_alerts"], m["alerts"], m["hallucination_rate"])),
    ("Hallucination (confirmed)", lambda m: of(m["confirmed_hallucinated_alerts"], m["reviewed_alerts"],
                                               m["confirmed_hallucination_rate"])),
    ("Latency mean / median / max (s)",
     lambda m: "/".join(num(m[k], 1) for k in ("latency_mean_s", "latency_median_s", "latency_max_s"))),
    ("Cost total (USD)", lambda m: num(m["cost_usd_total"], 4)),
]
LABEL_WIDTH, COLUMN_WIDTH = 33, 17


def format_table(results, group):
    """One block: metric rows, one column per run. results: [(run, metrics_by_group)]."""
    counts = results[0][1][group]
    lines = [f"{group.capitalize()} alerts ({counts['alerts']}: {counts['malicious_alerts']} malicious, "
             f"{counts['benign_alerts']} benign)",
             " " * LABEL_WIDTH + "".join(f"{run:>{COLUMN_WIDTH}}" for run, _ in results)]
    for label, show in TABLE_ROWS:
        lines.append(f"{label:<{LABEL_WIDTH}}" + "".join(f"{show(m[group]):>{COLUMN_WIDTH}}" for _, m in results))
    return "\n".join(lines)


def format_verdicts(run, m):
    """Per-verdict precision/recall/F1 and the confusion matrix for all alerts of one run."""
    names = [f"{v} ({DISPLAY[v]})" for v in VERDICTS]
    width = max(len(n) for n in names) + 2
    title, corner = f"Verdicts, {run}", "label \\ agent"
    lines = [f"{title:<{width}}{'precision':>10}{'recall':>9}{'F1':>7}{'labeled':>9}"]
    for v, name in zip(VERDICTS, names):
        c = m["verdict_per_class"][v]
        lines.append(f"{name:<{width}}{pct(c['precision']):>10}{pct(c['recall']):>9}{num(c['f1']):>7}"
                     f"{c['tp'] + c['fn']:>9}")
    lines.append("")
    lines.append(f"{corner:<{width}}" + "".join(f"{n:>{width}}" for n in names))
    for v, name in zip(VERDICTS, names):
        lines.append(f"{name:<{width}}" + "".join(f"{m['verdict_confusion'][v][p]:>{width}}" for p in VERDICTS))
    return "\n".join(lines)


def format_report(results):
    groups = [g for g in results[0][1] if all(g in m for _, m in results)]
    blocks = [format_table(results, g) for g in groups if results[0][1][g]["alerts"]]
    blocks += [format_verdicts(run, m["all"]) for run, m in results]
    note = ("Small set: with this many alerts, a difference of one or two alerts between runs is "
            "within noise. Look at the counts, not only the percentages.")
    return "\n\n".join(blocks + [note]) + "\n"


# ---------- main ----------

def write_outputs(run, run_dir, df, config, labels_path, metrics):
    out = {
        "run": run,
        "run_commit": config.get("commit"),
        "labels_file": Path(labels_path).as_posix(),
        "labels_sha256": config.get("labels_sha256"),
        "manual_hallucination_file": (run_dir / "manual_hallucination.csv").exists(),
        "display_names": DISPLAY,
        "groups": metrics,
    }
    (run_dir / "metrics.json").write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    errors_path = run_dir / "errors.csv"
    errors = error_rows(df, read_previous_errors(errors_path))
    errors.to_csv(errors_path, index=False, lineterminator="\n")
    return len(errors)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Compute metrics for one run, or compare up to three runs.")
    parser.add_argument("runs", nargs="+", help="run names under eval/results/ (one to three)")
    parser.add_argument("--labels", type=Path, default=LABELS)
    parser.add_argument("--results", type=Path, default=RESULTS_DIR)
    args = parser.parse_args(argv)
    if len(args.runs) > 3:
        parser.error("give one run, or up to three runs to compare")

    # Load and check every run first, so a refusal writes nothing.
    loaded = []
    for run in args.runs:
        run_dir = args.results / run
        try:
            df, config = load_run(args.labels, run_dir)
        except (ValueError, FileNotFoundError) as exc:
            print(f"REFUSED: {run}: {exc}")
            return 1
        loaded.append((run, run_dir, df, config))

    results = []
    for run, run_dir, df, config in loaded:
        metrics = group_metrics(df)
        n_errors = write_outputs(run, run_dir, df, config, args.labels, metrics)
        results.append((run, metrics))
        print(f"Wrote {run_dir.as_posix()}/metrics.json and errors.csv ({n_errors} alerts with differences)")
    print()
    print(format_report(results))
    return 0


if __name__ == "__main__":
    sys.exit(main())
