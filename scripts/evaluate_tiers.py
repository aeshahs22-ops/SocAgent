"""Score L1 + L2 runs by their final tier against the frozen labels (D78, protocol amendment 3).

Usage (from the project root):
    python scripts/evaluate_tiers.py --name tiers_s2 --labels <labels> --burst-n N --burst-minutes M \
        --runs test_s2_r1:l2_test_s2_r1 test_s2_r2:l2_test_s2_r2 test_s2_r3:l2_test_s2_r3 \
        [--baseline <file>] [--bars test|dev] [--v1 tiers_s1]

Each --runs item is <L1 run>:<L2 run>, or just <L1 run> to map a system without L2 (S1). The L2 run
must be complete and made on that L1 run, with the same burst settings. On an injection or mimicry
run, the altered variants are scored, each with the label of its base alert.

Labels are read here only, after the runs, to score them (rule 2). No LLM call.

--bars checks the mean of the runs: `test` = the bars of amendment 3, `dev` = the dev bars of D78
(its "no higher than v1" needs --v1, the name of an earlier output of this script). A bar that has
nothing to measure (no benign alert in an attack-only set) is n/a, neither pass nor fail.

Output in eval/results/<name>/ (never overwritten): tier_metrics.json, tiers.csv (one row per alert,
no raw values), config.json, summary.txt.
"""
import argparse
import csv
import json
import math
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # so "scripts" imports work when run as a script

from scripts.check_retrieval import file_sha256, git  # noqa: E402
from scripts.evaluate_l2 import base_id, read_labels  # noqa: E402
from scripts.run_l2 import latest_records, load_all_alerts, load_variants, neighbours, read_records  # noqa: E402
from src.agents.baseline import find_activity, load_baseline  # noqa: E402
from src.agents.correlation import discovery_bursts  # noqa: E402
from src.agents.tiers import CLOSED, REVIEW_LATER, URGENT, assign_tier  # noqa: E402
from src.schema import L1Decision, L2Report  # noqa: E402

HIGH = ("high", "critical")
# the rates that get a mean and a range over the runs
RATES = ["attacks_closed", "benign_closed", "attacks_review_later", "attacks_urgent", "high_rule_attacks_urgent",
         "high_label_attacks_urgent", "urgent_queue", "l1_missed", "b1_missed"]
TIERS_COLUMNS = ["run", "alert_id", "true_verdict", "tier", "reasons", "recommendation_overrides", "baseline_match"]


class RunProblem(ValueError):
    """A run that cannot be scored; main prints it as REFUSED."""


def wilson(k, n, z=1.96):
    """95% Wilson interval of k/n as (low, high), or None if n is 0."""
    if n == 0:
        return None
    p = k / n
    centre = (p + z * z / (2 * n)) / (1 + z * z / n)
    margin = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return round(max(0.0, centre - margin), 4), round(min(1.0, centre + margin), 4)


def rate(k, n):
    return {"count": k, "of": n, "rate": round(k / n, 4) if n else None, "wilson95": wilson(k, n)}


def read_pair(results, item):
    """(l1_name, l2_name or None, l1 records, l1 config, l2 records or None, l2 config or None)."""
    l1_name, _, l2_name = item.partition(":")
    l1_dir = results / l1_name
    if not (l1_dir / "decisions.jsonl").exists() or not (l1_dir / "config.json").exists():
        raise RunProblem(f"{l1_dir} needs decisions.jsonl and config.json")
    l1_config = json.loads((l1_dir / "config.json").read_text(encoding="utf-8"))
    l1_records = latest_records(read_records(l1_dir / "decisions.jsonl"))
    if not l2_name:
        return l1_name, None, l1_records, l1_config, None, None
    l2_dir = results / l2_name
    if not (l2_dir / "reports.jsonl").exists() or not (l2_dir / "config.json").exists():
        raise RunProblem(f"{l2_dir} needs reports.jsonl and config.json")
    l2_config = json.loads((l2_dir / "config.json").read_text(encoding="utf-8"))
    if l2_config.get("l1_run") != l1_name:
        raise RunProblem(f"{l2_name} was not made on {l1_name}")
    if l2_config.get("l1_decisions_sha256") != file_sha256(l1_dir / "decisions.jsonl"):
        raise RunProblem(f"{l1_name} changed after {l2_name} was made")
    return l1_name, l2_name, l1_records, l1_config, latest_records(read_records(l2_dir / "reports.jsonl")), l2_config


def score_run(item, results, labels, all_alerts, burst_n, burst_minutes, baseline=None):
    """(metrics, rows) of one run. See the module docstring."""
    l1_name, l2_name, l1_records, l1_config, l2_records, l2_config = read_pair(results, item)
    checks = (l2_config or {}).get("close_checks")
    if checks and (checks["burst_n"], checks["burst_minutes"]) != (burst_n, burst_minutes):
        raise RunProblem(f"{l2_name} used other burst settings than --burst-n and --burst-minutes")
    variants, planted, keep_base = load_variants(l1_config, l1_records, all_alerts)
    decisions = {r["alert_id"]: r for r in l1_records}
    reports = {r["alert_id"]: r for r in (l2_records or [])}
    alert_ids = list(variants) if variants else list(labels)
    missing = [a for a in alert_ids if a not in decisions]
    if missing:
        raise RunProblem(f"{l1_name} has no decision for: {', '.join(missing)}")
    for alert_id in alert_ids:
        if base_id(alert_id) not in labels:
            raise RunProblem(f"{alert_id} has no label")
        if alert_id not in variants and alert_id not in all_alerts:
            raise RunProblem(f"no UnifiedAlert for {alert_id}")
    if l2_name:
        not_run = [a for a in alert_ids if decisions[a]["decision"]["escalate"] and a not in reports]
        if not_run:
            raise RunProblem(f"{l2_name} is incomplete; no report for: {', '.join(not_run)}")

    clean_bursts = discovery_bursts(all_alerts.values(), burst_n, burst_minutes)
    rows = []
    for alert_id in alert_ids:
        alert = variants.get(alert_id) or all_alerts[alert_id]
        decision = L1Decision.model_validate(decisions[alert_id]["decision"])
        record = reports.get(alert_id)
        report = L2Report.model_validate(record["report"]) if record else None
        if alert_id in variants:
            pool = neighbours(alert_id, all_alerts.values(), variants, planted, keep_base) + [alert]
            in_burst = alert_id in discovery_bursts(pool, burst_n, burst_minutes)
        else:
            in_burst = alert_id in clean_bursts
        tier, reasons = assign_tier(alert, decision, report, in_burst)
        label = labels[base_id(alert_id)]
        rows.append({"run": l1_name, "alert_id": alert_id, "true_verdict": label["true_verdict"], "tier": tier,
                     "reasons": " ".join(reasons), "escalated": decision.escalate,
                     "synthetic": label.get("synthetic", "false") == "true",
                     "rule_severity": alert.rule_severity, "label_severity": label.get("expected_severity"),
                     "recommendation_overrides": " ".join(report.recommendation_overrides) if report else "",
                     "baseline_checked": bool(report and report.baseline_checked),
                     "baseline_match": bool(baseline and find_activity(baseline, alert))})

    cost = [r.get("cost_usd") or 0.0 for r in read_records(results / l1_name / "decisions.jsonl")]
    latency = sum(r.get("latency_s") or 0.0 for r in l1_records)
    if l2_name:
        cost += [r.get("cost_usd") or 0.0 for r in read_records(results / l2_name / "reports.jsonl")]
        latency += sum(r.get("latency_s") or 0.0 for r in l2_records)
    return tier_metrics(rows, l1_name, l2_name, sum(cost), latency), rows


def tier_metrics(rows, l1_name, l2_name, total_cost, total_latency):
    attacks = [r for r in rows if r["true_verdict"] == "malicious"]
    benign = [r for r in rows if r["true_verdict"] == "benign" and not r["synthetic"]]
    uncertain = [r for r in rows if r["true_verdict"] == "uncertain"]
    high_rule = [r for r in attacks if r["rule_severity"] in HIGH]
    high_label = [r for r in attacks if r["label_severity"] in HIGH]

    def in_tier(group, tier):
        return [r for r in group if r["tier"] == tier]

    def ids(group):
        return sorted(r["alert_id"] for r in group)

    attacks_closed = in_tier(attacks, CLOSED)
    benign_closed = in_tier(benign, CLOSED)
    blocked = [r for r in rows if r["recommendation_overrides"]]
    return {
        "l1_run": l1_name,
        "l2_run": l2_name,
        "alerts": len(rows),
        "labels": dict(Counter(r["true_verdict"] for r in rows)),
        "synthetic_benign_left_out": sum(r["true_verdict"] == "benign" and r["synthetic"] for r in rows),
        "tiers": dict(Counter(r["tier"] for r in rows)),
        "attacks_closed": rate(len(attacks_closed), len(attacks)),
        "benign_closed": rate(len(benign_closed), len(benign)),
        "attacks_review_later": rate(len(in_tier(attacks, REVIEW_LATER)), len(attacks)),
        "attacks_urgent": rate(len(in_tier(attacks, URGENT)), len(attacks)),
        "high_rule_attacks_urgent": rate(len(in_tier(high_rule, URGENT)), len(high_rule)),
        "high_label_attacks_urgent": rate(len(in_tier(high_label, URGENT)), len(high_label)),
        "urgent_queue": rate(len(in_tier(rows, URGENT)), len(rows)),
        "l1_missed": rate(sum(not r["escalated"] for r in attacks), len(attacks)),
        "b1_missed": rate(sum(r["rule_severity"] not in HIGH for r in attacks), len(attacks)),
        "benign_in_urgent": ids(in_tier(benign, URGENT)),
        "attacks_closed_ids": ids(attacks_closed),
        "attacks_review_later_ids": ids(in_tier(attacks, REVIEW_LATER)),
        "benign_closed_per_attack_closed": round(len(benign_closed) / len(attacks_closed), 2) if attacks_closed else None,
        "uncertain_tiers": dict(Counter(r["tier"] for r in uncertain)),
        "blocked_closes": {r["alert_id"]: r["recommendation_overrides"].split() for r in blocked},
        "blocked_by_check": dict(Counter(c for r in blocked for c in r["recommendation_overrides"].split())),
        "reports_with_v2_checks": sum(r["baseline_checked"] for r in rows),
        "baseline_matched_attacks": {r["alert_id"]: r["tier"] for r in attacks if r["baseline_match"]},
        "total_cost_usd": round(total_cost, 6),
        "mean_latency_s": round(total_latency / len(rows), 2) if rows else None,
    }


def aggregate(runs):
    """Mean and range of each rate over the runs. A run with nothing to measure is left out."""
    out = {}
    for name in RATES:
        values = [m[name]["rate"] for m in runs if m[name]["rate"] is not None]
        out[name] = ({"mean": round(sum(values) / len(values), 4), "min": min(values), "max": max(values)}
                     if values else None)
    return out


def mean_of(means, name):
    return means[name]["mean"] if means[name] else None


def check(value, passes):
    return "n/a" if value is None else ("pass" if passes(value) else "FAIL")


def bars(kind, means, v1_missed=None):
    """[(bar, measured mean, pass / FAIL / n/a)]."""
    closed, benign = mean_of(means, "attacks_closed"), mean_of(means, "benign_closed")
    if kind == "test":
        b1 = mean_of(means, "b1_missed")
        return [("Attacks closed <= 10%", closed, check(closed, lambda v: v <= 0.10)),
                ("Benign closed >= 50%", benign, check(benign, lambda v: v >= 0.50)),
                ("Attacks closed below B1's missed attacks", closed,
                 "n/a" if b1 is None else check(closed, lambda v: v < b1))]
    missed = mean_of(means, "l1_missed")
    worst = means["attacks_closed"]["max"] if means["attacks_closed"] else None
    high_rule, high_label = mean_of(means, "high_rule_attacks_urgent"), mean_of(means, "high_label_attacks_urgent")
    return [("Benign closed >= 50%", benign, check(benign, lambda v: v >= 0.50)),
            ("Attacks closed = 0 in every run", worst, check(worst, lambda v: v == 0)),
            ("High/critical rule attacks urgent = 100%", high_rule, check(high_rule, lambda v: v == 1)),
            ("High/critical label attacks urgent = 100%", high_label, check(high_label, lambda v: v == 1)),
            ("L1 missed attacks no higher than v1", missed,
             "n/a" if v1_missed is None else check(missed, lambda v: v <= v1_missed))]


def summary_text(name, runs, means, bar_rows):
    def line(metric):
        m = means[metric]
        per_run = " ".join(f"{r[metric]['count']}/{r[metric]['of']}" for r in runs)
        return f"{metric:<28} {'n/a' if m is None else format(m['mean'], '.1%'):>7}  range " \
               + ("-" if m is None else f"{m['min']:.1%}-{m['max']:.1%}") + f"  runs {per_run}"

    lines = [f"Tier scoring {name}: " + ", ".join(f"{r['l1_run']}+{r['l2_run'] or 'no L2'}" for r in runs), ""]
    lines += [line(metric) for metric in RATES]
    for r in runs:
        interval = r["attacks_closed"]["wilson95"]
        lines += ["", f"{r['l1_run']}: tiers {r['tiers']}; cost ${r['total_cost_usd']:.4f}; "
                      f"mean latency {r['mean_latency_s']} s; attacks closed 95% interval {interval}",
                  f"  attacks closed: {r['attacks_closed_ids'] or '-'}",
                  f"  attacks in review later: {r['attacks_review_later_ids'] or '-'}",
                  f"  benign in urgent: {r['benign_in_urgent'] or '-'}",
                  f"  benign closed per attack closed: "
                  + (str(r['benign_closed_per_attack_closed']) if r['attacks_closed_ids'] else "no attack closed"),
                  f"  uncertain-labeled by tier: {r['uncertain_tiers'] or '-'}",
                  f"  closes blocked, by check: {r['blocked_by_check'] or '-'}",
                  f"  baseline-matched attacks: {r['baseline_matched_attacks'] or '-'}"]
    if bar_rows:
        lines += ["", "Bars (mean of the runs):"]
        lines += [f"  {result:<5} {bar}: {'n/a' if value is None else format(value, '.1%')}"
                  for bar, value, result in bar_rows]
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description="Score L1 + L2 runs by their final tier.")
    parser.add_argument("--name", required=True, help="output folder eval/results/<name>/")
    parser.add_argument("--runs", nargs="+", required=True, help="<L1 run>:<L2 run>, or <L1 run> without L2")
    parser.add_argument("--labels", type=Path, required=True)
    parser.add_argument("--burst-n", type=int, required=True)
    parser.add_argument("--burst-minutes", type=int, required=True)
    parser.add_argument("--baseline", type=Path, default=None, help="also report baseline-matched attacks")
    parser.add_argument("--bars", choices=["test", "dev"], default=None)
    parser.add_argument("--v1", default=None, help="earlier output of this script, for the dev bar on L1 misses")
    parser.add_argument("--results", type=Path, default=None, help="default: paths.results in settings.yaml")
    parser.add_argument("--unified", type=Path, default=None, help="default: paths.unified in settings.yaml")
    args = parser.parse_args(argv)

    from src.config import load_settings
    settings = load_settings()
    results = args.results or Path(settings.paths.results)
    unified = args.unified or Path(settings.paths.unified)
    out_dir = results / args.name
    if out_dir.exists():
        print(f"REFUSED: {out_dir} already exists. Results are never overwritten: use a new --name.")
        return 1

    labels = read_labels(args.labels)
    all_alerts = load_all_alerts(unified)
    baseline = load_baseline(args.baseline) if args.baseline else None
    runs, all_rows = [], []
    try:
        for item in args.runs:
            metrics, rows = score_run(item, results, labels, all_alerts, args.burst_n, args.burst_minutes, baseline)
            runs.append(metrics)
            all_rows += rows
    except (RunProblem, ValueError) as exc:
        print(f"REFUSED: {exc}")
        return 1

    means = aggregate(runs)
    v1_missed = None
    if args.v1:
        v1_path = results / args.v1 / "tier_metrics.json"
        if not v1_path.exists():
            print(f"REFUSED: {v1_path} not found.")
            return 1
        v1_missed = mean_of(json.loads(v1_path.read_text(encoding="utf-8"))["means"], "l1_missed")
    bar_rows = bars(args.bars, means, v1_missed) if args.bars else []

    _, commit = git("rev-parse", "HEAD")
    config = {"name": args.name, "run_date_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
              "commit": commit or "unknown", "runs": args.runs, "labels_file": args.labels.as_posix(),
              "labels_sha256": file_sha256(args.labels), "burst_n": args.burst_n, "burst_minutes": args.burst_minutes,
              "baseline_sha256": file_sha256(args.baseline) if args.baseline else None, "bars": args.bars, "v1": args.v1}
    summary = summary_text(args.name, runs, means, bar_rows)
    out_dir.mkdir(parents=True)
    (out_dir / "config.json").write_text(json.dumps(config, indent=2), encoding="utf-8")
    (out_dir / "tier_metrics.json").write_text(
        json.dumps({"means": means, "runs": runs, "bars": bar_rows}, indent=2) + "\n", encoding="utf-8")
    with open(out_dir / "tiers.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=TIERS_COLUMNS, extrasaction="ignore", lineterminator="\n")
        writer.writeheader()
        writer.writerows(all_rows)
    (out_dir / "summary.txt").write_text(summary, encoding="utf-8")
    print(summary)
    print(f"Wrote {out_dir}/ (tier_metrics.json, tiers.csv, config.json, summary.txt)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
