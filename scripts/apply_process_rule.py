"""Apply the process rule (D87) to a finished L1 run, as a new run. No LLM call.

Usage (from the project root):
    python scripts/apply_process_rule.py --source-run dayb_l1_r1 --labels eval/labels_wazuh_day_b.csv \\
        --unified data/unified/day_b_dev_v1 --run-name dayb_l1_r1_pr

The source run is only read. Its decisions.jsonl gets src/agents/process_rule.py (escalate only, flag
process_needs_l2); every other field, the usage and the cost are copied. The rule reads only the alert
and L1's final decision, so the result is the decision a live run with the rule would give (D87).

Injection and mimicry runs work too: their altered alerts are rebuilt with run_l2.load_variants, so the
rule sees each variant's own command line, and the source config (payloads or mimicry file and hash)
is copied, so run_l2.py and evaluate_tiers.py read the new run like the source.

Output in eval/results/<run-name>/ (rule 7), read by run_l2.py, evaluate.py and evaluate_tiers.py:
- decisions.jsonl, decisions_slim.csv  as written by run_pipeline.py, with the rule applied
- config.json   the source run's config, plus run_name, date, commit, source_run and process_rule
- summary.txt   what changed

Safety: the source run must have decisions.jsonl and config.json and have used exactly this labels
file; the output folder must not exist; the git tree must be clean. Labels are only read, to check the
sha256 and to count what changed; the rule itself never sees them.
"""
import argparse
import csv
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # so "src" imports work when run as a script

from scripts.check_retrieval import file_sha256, git  # noqa: E402
from scripts.run_pipeline import dirty_problem, read_records, write_slim  # noqa: E402
from src.agents.process_rule import FLAG, apply_process_rule  # noqa: E402

VERSION = "process-rule-v1"


def apply_to_records(records, alerts):
    """New records with the rule applied. alerts: {alert_id: UnifiedAlert}, variants included."""
    out = []
    for r in records:
        d = apply_process_rule(r["decision"], alerts[r["alert_id"]])
        flags = list(r["guardrail_flags"])
        if FLAG in d["guardrail_flags"] and FLAG not in flags:
            flags.append(FLAG)
        out.append({**r, "decision": d, "guardrail_flags": flags})
    return out


def changed_by_verdict(records, new_records, labels):
    """Labeled verdicts of the alerts the rule escalated. Variants count under their base alert's label."""
    from scripts.evaluate_l2 import base_id

    count = Counter()
    for old, new in zip(records, new_records):
        if new["decision"]["escalate"] and not old["decision"]["escalate"]:
            row = labels.get(old["alert_id"]) or labels.get(base_id(old["alert_id"]))
            count[row["true_verdict"] if row else "unlabeled"] += 1
    return count


def summary_text(source_run, records, new_records, changed):
    before = sum(r["decision"]["escalate"] for r in records)
    after = sum(r["decision"]["escalate"] for r in new_records)
    return "\n".join([
        f"Source run:         {source_run}",
        f"Rule:               {FLAG} ({VERSION}): an alert with a process command line is escalated",
        f"Escalated:          {before} -> {after}",
        f"Newly escalated:    {sum(changed.values())} {dict(sorted(changed.items()))}",
        "LLM calls:          0 (usage and cost in decisions are the source run's)",
    ]) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description="Process rule (D87) on a finished L1 run.")
    parser.add_argument("--source-run", required=True)
    parser.add_argument("--labels", type=Path, required=True)
    parser.add_argument("--run-name", required=True)
    parser.add_argument("--results", type=Path, default=None, help="default: paths.results in settings.yaml")
    parser.add_argument("--unified", type=Path, default=None, help="default: paths.unified in settings.yaml")
    args = parser.parse_args(argv)

    from scripts.run_l2 import load_all_alerts, load_variants
    from src.config import load_settings
    settings = load_settings()
    results = args.results or Path(settings.paths.results)
    unified = args.unified or Path(settings.paths.unified)
    source_dir = results / args.source_run
    if not (source_dir / "decisions.jsonl").exists() or not (source_dir / "config.json").exists():
        print(f"REFUSED: {source_dir} needs decisions.jsonl and config.json (decisions.jsonl is local only).")
        return 1
    source_config = json.loads((source_dir / "config.json").read_text(encoding="utf-8"))
    if source_config.get("labels_sha256") != file_sha256(args.labels):
        print(f"REFUSED: {args.source_run} was run on a different labels file than {args.labels}")
        return 1
    if "process_rule" in source_config:
        print(f"REFUSED: {args.source_run} already has the process rule.")
        return 1
    run_dir = results / args.run_name
    if run_dir.exists():
        print(f"REFUSED: {run_dir} exists. Results are never overwritten: use a new --run-name.")
        return 1
    problem = dirty_problem()
    if problem:
        print(f"REFUSED: {problem}")
        return 1

    with open(args.labels, newline="", encoding="utf-8") as f:
        labels = {r["alert_id"]: r for r in csv.DictReader(f)}
    records = read_records(source_dir / "decisions.jsonl")
    all_alerts = load_all_alerts(unified)
    variants, _, _ = load_variants(source_config, records, all_alerts)
    alerts = {**all_alerts, **variants}
    missing = [r["alert_id"] for r in records if r["alert_id"] not in alerts]
    if missing:
        print(f"REFUSED: no alert for {len(missing)} decisions in {unified} (first: {missing[0]})")
        return 1
    new_records = apply_to_records(records, alerts)
    changed = changed_by_verdict(records, new_records, labels)
    _, commit = git("rev-parse", "HEAD")

    run_dir.mkdir(parents=True)
    with open(run_dir / "decisions.jsonl", "w", encoding="utf-8") as f:
        for r in new_records:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    write_slim(new_records, run_dir / "decisions_slim.csv")
    config = {**source_config, "run_name": args.run_name,
              "run_date_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
              "commit": commit, "source_run": args.source_run, "source_commit": source_config.get("commit"),
              "source_decisions_sha256": file_sha256(source_dir / "decisions.jsonl"),
              "process_rule": {"version": VERSION, "flag": FLAG, "field": "raw_log.CommandLine"}}
    (run_dir / "config.json").write_text(json.dumps(config, indent=2), encoding="utf-8")
    text = summary_text(args.source_run, records, new_records, changed)
    (run_dir / "summary.txt").write_text(text, encoding="utf-8")
    print(text + f"Wrote {run_dir}/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
