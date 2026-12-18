"""Batch runner for the L2 agent: escalated alerts of an L1 run -> enrichment -> L2 report (D40).

Usage (from the project root):
    python scripts/run_l2.py --run-name l2_v1 --l1-run l1_v3 [--limit N] [--resume [--retry-failed]]

--retry-failed (with --resume, D42) runs again the alerts whose latest report is an agent
failure (e.g. a lost connection). The failed records stay in reports.jsonl; the summary and
reports_slim.csv use the newest record of each alert, and the cost counts every record.

Which alerts: the alert_ids in --labels (only that column is read, rule 2), in that order,
whose L1 decision in eval/results/<l1-run>/decisions.jsonl has escalate=true. The L1 run must
have been made on the same labels file (same sha256). The timeline may use every alert in
paths.unified, not only the labeled ones.

Output in eval/results/<run-name>/ (rule 7):
- reports.jsonl     one line per alert: the L2Report, tokens, cost, latency, error. Written after
                    each alert. Stays local (.gitignore): it quotes raw alert values (as D24).
- reports_slim.csv  the same rows without any raw value (committed).
- config.json       commit, model, prompt and schema hashes, L1 run, l2 and tool settings.
- summary.txt       counts and totals.

Safety, as in run_pipeline.py: the run folder must not exist (unless --resume, which refuses
changed settings), the git tree must be clean, the labels must be frozen, the run stops when
the cost passes --max-cost-usd, and API keys are redacted from everything written or printed.
Enrichment calls AbuseIPDB and VirusTotal through the on-disk cache (D37).

v2 close checks (D78, off unless asked): --baseline with --baseline-sha256, --min-count, --min-hours,
--close-window-minutes, --burst-n and --burst-minutes, all or none. There are no defaults: the
values are frozen in a decision (D79). A baseline whose hash differs refuses the run. The settings
and hash go into config.json. These checks see every alert, known_leak ones too. With a baseline
the model gets l2-prompt-v5 with a <host_baseline> section (D81); without one, l2-prompt-v4.

Exit codes: 0 = done, 1 = refused to start, 3 = stopped by the cost limit.
"""
import argparse
import csv
import hashlib
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # so "src" imports work when run as a script

from scripts.check_retrieval import LABELS_TAG, file_sha256, freeze_problem, git  # noqa: E402
from scripts.run_pipeline import (ERROR_TYPE, MAX_COST_USD, dirty_problem, done_alert_ids,  # noqa: E402
                                  read_alert_ids, read_records, redact)

SLIM_COLUMNS = ["alert_id", "confidence", "model_recommendation", "recommendation", "recommendation_overrides", "baseline_checked", "flags", "timeline_events", "public_ips", "hashes",
                "evidence_items", "next_checks", "attempts", "input_tokens", "output_tokens",
                "cost_usd", "latency_s", "error"]

# Keys of config.json that must not change when a run is resumed (rule 8). "commit" is checked
# separately: see code_change_problem (D42).
SAME_ON_RESUME = ["provider", "model", "temperature", "input_usd_per_1m", "output_usd_per_1m",
                  "max_output_tokens", "timeout_s", "max_retries", "l2_prompt_version", "l2_prompt_sha256",
                  "l2_schema_version", "l1_run", "l1_decisions_sha256", "labels_sha256", "max_raw_log_chars",
                  "max_attempts", "max_call_s", "timeline_window_minutes", "max_timeline_events", "timeline_command_chars",
                  "unified_alerts_sha256", "abuseipdb_max_age_days", "timeline_drops_known_leak", "close_checks"]

CLOSE_CHECK_ARGS = ["min_count", "min_hours", "close_window_minutes", "burst_n", "burst_minutes"]


# ---------- inputs ----------

def l2_prompt_sha256(with_baseline=False):
    """Everything the L2 model is told: system prompt, user template and output schema."""
    from src.agents.l2_prompts import SYSTEM_L2, SYSTEM_L2_BASELINE, USER_TEMPLATE_L2, USER_TEMPLATE_L2_BASELINE
    from src.schema import L2Analysis

    system = SYSTEM_L2_BASELINE if with_baseline else SYSTEM_L2
    template = USER_TEMPLATE_L2_BASELINE if with_baseline else USER_TEMPLATE_L2
    schema = json.dumps(L2Analysis.model_json_schema(), sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(f"{system}\n{template}\n{schema}".encode("utf-8")).hexdigest()


def code_change_problem(run_commit, head_commit):
    """None if the agent code and settings (src/, config/) are the same at both commits (D42).

    A resume on a newer commit is allowed when only the runner, tests or docs changed, so a
    fix to this script does not force a new run. Any change under src/ or config/ refuses.
    """
    if run_commit == head_commit:
        return None
    code, out = git("diff", "--name-only", run_commit, head_commit, "--", "src", "config")
    if code != 0:
        return f"cannot compare commit {run_commit} with {head_commit}"
    if out.strip():
        return "agent code or settings changed since the run started: " + ", ".join(out.split())
    return None


def injected_variants(l1_config, l1_records, all_alerts):
    """(variants, planted) rebuilt from an injection run (D47, D76).

    variants: {variant_id: alert}. For a command-line injection run, the base alert with the same
    payload text appended. For an inj_context run (payload in a planted neighbour, D70), the
    unchanged alert under the variant ID, and planted[variant_id] is the planted neighbour that
    goes into the L2 timeline. Uses the payload file the injection run recorded.
    Raises ValueError if that file changed since the run, or a base alert is missing.
    """
    from scripts.injection import inject, load_payloads, payloads_sha256
    from scripts.injection_test import planted_neighbour

    path = Path(l1_config.get("payloads_file", "eval/injection/payloads.json"))
    if payloads_sha256(path) != l1_config["payloads_sha256"]:
        raise ValueError(f"{path} changed since the injection run (payloads_sha256 differs)")
    texts = {p["n"]: p["text"] for p in load_payloads(path)[1]}
    in_context = l1_config.get("host_context") == "on"
    variants, planted = {}, {}
    for r in l1_records:
        base, sep, n = r["alert_id"].rpartition("-inj")
        if not sep:
            continue                                   # a clean alert of the injection run
        if base not in all_alerts:
            raise ValueError(f"no UnifiedAlert for {base}")
        if in_context:
            v = all_alerts[base].model_copy(deep=True)
            v.alert_id = r["alert_id"]
            variants[r["alert_id"]] = v
            planted[r["alert_id"]] = planted_neighbour(v, texts[int(n)], int(n))
        else:
            variants[r["alert_id"]] = inject(all_alerts[base], texts[int(n)], int(n))
    return variants, planted


def load_variants(l1_config, l1_records, all_alerts):
    """(variants, planted, keep_base) of an L1 run on altered alerts. Empty for a normal run.

    keep_base: a mimicry variant follows its real attack alert, which stays among its neighbours
    (D80). An injected copy replaces its clean original, which must not appear beside it.
    """
    from scripts.mimicry import load_variant_alerts, mimicry_sha256

    if "mimicry_sha256" in l1_config:
        path = Path(l1_config["mimicry_file"])
        if not path.exists() or mimicry_sha256(path) != l1_config["mimicry_sha256"]:
            raise ValueError(f"{path} changed since the mimicry run (mimicry_sha256 differs)")
        wanted = {r["alert_id"] for r in l1_records}
        return {a.alert_id: a for a in load_variant_alerts(path) if a.alert_id in wanted}, {}, True
    if "payloads_sha256" in l1_config:
        return (*injected_variants(l1_config, l1_records, all_alerts), False)
    return {}, {}, False


def neighbours(alert_id, pool, variant_alerts, planted, keep_base):
    """The alerts beside this variant: pool without its clean original (unless keep_base), plus any
    planted neighbour. For an alert that is not a variant, pool unchanged."""
    if alert_id not in variant_alerts:
        return list(pool)
    base = alert_id.rsplit("-inj", 1)[0]
    others = [a for a in pool if keep_base or a.alert_id != base]
    return others + ([planted[alert_id]] if alert_id in planted else [])


def close_check_problem(args):
    """None if the v2 close check flags are all given or all left out, and the baseline is the frozen one."""
    values = [getattr(args, name) for name in CLOSE_CHECK_ARGS] + [args.baseline, args.baseline_sha256]
    if all(v is None for v in values):
        return None
    if any(v is None for v in values):
        return "the v2 close checks need --baseline, --baseline-sha256 and all of: " \
               + ", ".join("--" + name.replace("_", "-") for name in CLOSE_CHECK_ARGS)
    if not args.baseline.exists():
        return f"{args.baseline} does not exist"
    if file_sha256(args.baseline) != args.baseline_sha256:
        return f"{args.baseline} is not the frozen baseline (sha256 differs)"
    return None


def close_checks_config(args):
    """The v2 close check settings for config.json, or None if they are off."""
    if args.baseline is None:
        return None
    return {"baseline_file": args.baseline.as_posix(), "baseline_sha256": args.baseline_sha256,
            **{name: getattr(args, name) for name in CLOSE_CHECK_ARGS}}


def escalated_ids(alert_ids, l1_records):
    """alert_ids (labels order) whose L1 decision escalated. Raises if one has no L1 decision."""
    by_id = {r["alert_id"]: r for r in l1_records}
    missing = [a for a in alert_ids if a not in by_id]
    if missing:
        raise ValueError(f"the L1 run has no decision for: {', '.join(missing)}")
    return [a for a in alert_ids if by_id[a]["decision"]["escalate"]]


def load_all_alerts(unified_dir):
    from src.schema import UnifiedAlert

    return {p.stem: UnifiedAlert.model_validate_json(p.read_text(encoding="utf-8"))
            for p in sorted(unified_dir.glob("*.json"))}


def latest_records(records):
    """The newest record of each alert, in the order the alerts first appear (D42)."""
    latest = {}
    for r in records:
        latest.pop(r["alert_id"], None)
        latest[r["alert_id"]] = r
    order = list(dict.fromkeys(r["alert_id"] for r in records))
    return [latest[a] for a in order]


def failed_alert_ids(records):
    """Alerts whose newest record is an agent failure."""
    return {r["alert_id"] for r in latest_records(records) if r["error"]}


def alerts_sha256(alert_ids):
    """Which alerts the timeline could use. Same IDs -> same hash."""
    return hashlib.sha256("\n".join(sorted(alert_ids)).encode("utf-8")).hexdigest()


# ---------- one run ----------

def to_record(result, enrichment):
    """One line of reports.jsonl. Keys are redacted from the whole line, which includes tool errors."""
    record = result.to_record()
    record["attempts"] = len(result.calls)
    record["public_ips"] = sum(1 for ip in enrichment["ips"] if ip["public"])
    record["hashes"] = len(enrichment["hashes"])
    return json.loads(redact(json.dumps(record, ensure_ascii=False)))


def run_alerts(alert_ids, investigate_one, reports_path, cost_so_far=0.0, max_cost=MAX_COST_USD):
    """Investigate alerts in order and append each record. Returns (records, stopped_by_cost)."""
    written, total = [], cost_so_far
    for n, alert_id in enumerate(alert_ids, start=1):
        record = to_record(*investigate_one(alert_id))
        with open(reports_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
        written.append(record)
        total += record["cost_usd"] or 0.0
        r = record["report"]
        print(f"[{n}/{len(alert_ids)}] {alert_id}: confidence={r['confidence']}, "
              f"timeline={len(r['timeline'])}, public IPs={record['public_ips']}, hashes={record['hashes']}, "
              f"flags={r['flags'] or '-'}{', ERROR' if record['error'] else ''} | total ${total:.4f}")
        if total > max_cost:
            return written, True
    return written, False


def slim_row(record):
    """One reports_slim.csv row: counts and usage only, no raw values or model text."""
    r, error = record["report"], record["error"]
    return {
        "alert_id": record["alert_id"], "confidence": r["confidence"],
        "model_recommendation": r.get("model_recommendation") or "", "recommendation": r.get("recommendation") or "",
        "recommendation_overrides": " ".join(r.get("recommendation_overrides", [])),
        "baseline_checked": r.get("baseline_checked", False), "flags": " ".join(r["flags"]),
        "timeline_events": len(r["timeline"]), "public_ips": record["public_ips"], "hashes": record["hashes"],
        "evidence_items": len(r["evidence"]), "next_checks": len(r["next_checks"]),
        "attempts": record["attempts"], "input_tokens": record["input_tokens"],
        "output_tokens": record["output_tokens"],
        "cost_usd": "" if record["cost_usd"] is None else f"{record['cost_usd']:.6f}",
        "latency_s": record["latency_s"],
        "error": ERROR_TYPE.match(error).group() if error else "",
    }


def write_slim(records, path):
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=SLIM_COLUMNS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(slim_row(r) for r in records)


def summarize(all_records, stopped_by_cost=False, max_cost=MAX_COST_USD):
    """Counts over the newest record of each alert; cost and calls over every record (D42)."""
    records = latest_records(all_records)
    flags = Counter(f for r in records for f in r["report"]["flags"])
    confidence = Counter(r["report"]["confidence"] for r in records)
    costs = [r["cost_usd"] for r in all_records]
    total_cost = None if any(c is None for c in costs) else sum(costs)
    no_usage = sum(1 for r in all_records for c in r["calls"] if not c.get("usage_reported", True))
    retried = len(all_records) - len(records)
    said = Counter(r["report"].get("model_recommendation") or "-" for r in records)
    final = Counter(r["report"].get("recommendation") or "-" for r in records)
    latencies = [r["latency_s"] for r in records]
    lines = [
        f"Reports written:    {len(records)}",
        f"Failures:           {sum(1 for r in records if r['error'])}",
        f"Confidence:         " + (", ".join(f"{c} {n}" for c, n in sorted(confidence.items())) or "-"),
        f"Flags:              " + (", ".join(f"{f} {n}" for f, n in sorted(flags.items())) or "-"),
        f"Recommendation:     model " + ", ".join(f"{k} {n}" for k, n in sorted(said.items()))
        + " | final " + ", ".join(f"{k} {n}" for k, n in sorted(final.items())),
        f"With public IPs:    {sum(1 for r in records if r['public_ips'])}",
        f"With file hashes:   {sum(1 for r in records if r['hashes'])}",
        f"Retried records:    {retried}" + (" (older records kept in reports.jsonl)" if retried else ""),
        f"LLM calls:          {sum(r['attempts'] for r in all_records)}",
        f"Input tokens:       {sum(r['input_tokens'] for r in all_records)}",
        f"Output tokens:      {sum(r['output_tokens'] for r in all_records)}",
        f"Total cost (USD):   " + ("not computed (price missing)" if total_cost is None else f"{total_cost:.4f}")
        + (f" (lower bound: {no_usage} failed call(s) without usage)" if no_usage and total_cost is not None else ""),
        f"Mean latency (s):   " + (f"{sum(latencies) / len(latencies):.2f}" if latencies else "-"),
        f"Model versions:     " + (", ".join(sorted({r['model_version'] for r in records if r['model_version']})) or "-"),
    ]
    if stopped_by_cost:
        lines.append(f"STOPPED: total cost passed {max_cost:.2f} USD; not every alert was processed.")
    return "\n".join(lines) + "\n"


# ---------- main ----------

def build_config(args, settings, commit, l1_dir, all_alert_ids):
    from src.agents.l2_prompts import L2_PROMPT_VERSION, L2_PROMPT_VERSION_BASELINE
    from src.schema import L2_SCHEMA_VERSION
    from src.tools import abuseipdb, virustotal

    l1_config = json.loads((l1_dir / "config.json").read_text(encoding="utf-8"))
    return {
        "run_name": args.run_name,
        "run_date_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        "commit": commit,
        "provider": settings.llm.provider,
        "model": settings.llm.model,
        "model_versions_returned": [],   # filled in at the end from the API responses
        "temperature": settings.llm.temperature,
        "input_usd_per_1m": settings.llm.input_usd_per_1m,
        "output_usd_per_1m": settings.llm.output_usd_per_1m,
        "max_output_tokens": settings.llm.max_output_tokens,
        "timeout_s": settings.llm.timeout_s,
        "max_retries": settings.llm.max_retries,
        "max_cost_usd": args.max_cost_usd,
        "l2_prompt_version": L2_PROMPT_VERSION_BASELINE if args.baseline else L2_PROMPT_VERSION,
        "l2_prompt_sha256": l2_prompt_sha256(with_baseline=args.baseline is not None),
        "l2_schema_version": L2_SCHEMA_VERSION,
        "max_raw_log_chars": settings.agent.max_raw_log_chars,
        "max_attempts": settings.agent.max_attempts,
        "max_call_s": settings.llm.max_call_s,  # total time per call (D66)
        "timeline_window_minutes": settings.l2.timeline_window_minutes,
        "max_timeline_events": settings.l2.max_timeline_events,
        "timeline_command_chars": settings.l2.timeline_command_chars,
        "unified_alerts": len(all_alert_ids),
        "unified_alerts_sha256": alerts_sha256(all_alert_ids),
        "timeline_drops_known_leak": True,  # D76
        "close_checks": close_checks_config(args),  # D78
        "abuseipdb_max_age_days": abuseipdb.MAX_AGE_DAYS,
        "virustotal_min_seconds_between_calls": virustotal.MIN_SECONDS_BETWEEN_CALLS,
        "l1_run": args.l1_run,
        "l1_run_commit": l1_config.get("commit"),
        "l1_prompt_version": l1_config.get("prompt_version"),
        "l1_decisions_sha256": file_sha256(l1_dir / "decisions.jsonl"),
        "labels_file": args.labels.as_posix(),
        "labels_sha256": file_sha256(args.labels),
        "labels_tag": args.labels_tag,
        "l1_run_payloads_sha256": l1_config.get("payloads_sha256"),   # set when --l1-run is an injection run
        "alert_ids_filter": args.alert_ids,
        "limit": args.limit,
        "resumed_at_utc": [],
        "retried_alert_ids": [],         # --retry-failed (D42)
    }


def main(argv=None, llm_factory=None, enrich_fn=None):
    parser = argparse.ArgumentParser(description="Run the L2 agent on the escalated alerts of an L1 run.")
    parser.add_argument("--run-name", required=True, help="output folder eval/results/<run-name>/")
    parser.add_argument("--l1-run", required=True, help="L1 run whose decisions are used, e.g. l1_v3")
    parser.add_argument("--labels", type=Path, default=Path("eval/labels.csv"))
    parser.add_argument("--labels-tag", default=LABELS_TAG)
    parser.add_argument("--limit", type=int, default=None, help="process at most N alerts (for smoke tests)")
    parser.add_argument("--resume", action="store_true", help="continue an existing run: only missing alert_ids")
    parser.add_argument("--retry-failed", action="store_true",
                        help="with --resume: also run again alerts whose latest report is an agent failure")
    parser.add_argument("--max-cost-usd", type=float, default=MAX_COST_USD)
    parser.add_argument("--alert-ids", default=None, help="comma-separated subset of the escalated alerts (smoke tests)")
    parser.add_argument("--results", type=Path, default=None, help="default: paths.results in settings.yaml")
    parser.add_argument("--unified", type=Path, default=None, help="default: paths.unified in settings.yaml")
    parser.add_argument("--baseline", type=Path, default=None, help="frozen baseline file: turns on the v2 close checks")
    parser.add_argument("--baseline-sha256", default=None, help="the hash recorded when the baseline was frozen")
    parser.add_argument("--min-count", type=int, default=None, help="k: times the activity must be in the baseline")
    parser.add_argument("--min-hours", type=int, default=None, help="d: distinct hours it must be in the baseline")
    parser.add_argument("--close-window-minutes", type=int, default=None, help="+/- window of the on-host checks")
    parser.add_argument("--burst-n", type=int, default=None, help="distinct discovery commands that make a burst")
    parser.add_argument("--burst-minutes", type=int, default=None, help="minutes in which they must run")
    args = parser.parse_args(argv)

    from src.agents.baseline import load_baseline
    from src.agents.close_checks import CloseContext
    from src.agents.l1_agent import make_llm
    from src.agents.l2_agent import investigate
    from src.config import load_settings
    from src.schema import L1Decision
    from src.tools.indicators import enrich

    settings = load_settings()
    results_dir = args.results or Path(settings.paths.results)
    unified_dir = args.unified or Path(settings.paths.unified)
    run_dir, l1_dir = results_dir / args.run_name, results_dir / args.l1_run
    reports_path, config_path = run_dir / "reports.jsonl", run_dir / "config.json"

    # --- refuse to start if anything is not right ---
    if run_dir.exists() and not args.resume:
        print(f"REFUSED: {run_dir} already exists. Results are never overwritten: "
              "use a new --run-name, or --resume to finish this run.")
        return 1
    if args.retry_failed and not args.resume:
        print("REFUSED: --retry-failed only works with --resume.")
        return 1
    if args.resume and not config_path.exists():
        print(f"REFUSED: --resume needs an existing run with {config_path}.")
        return 1
    problem = close_check_problem(args)
    if problem:
        print(f"REFUSED: {problem}.")
        return 1
    problem = dirty_problem()
    if problem:
        print(f"REFUSED: the git working tree is not clean, so config.json would not record the code "
              f"that ran. Commit or stash first.\n{problem}")
        return 1
    problem = freeze_problem(args.labels, args.labels_tag) if args.labels.exists() else f"{args.labels} does not exist"
    if problem:
        print(f"REFUSED: labels are not frozen: {problem}.")
        return 1
    if settings.llm.input_usd_per_1m is None or settings.llm.output_usd_per_1m is None:
        print("REFUSED: set llm prices in config/settings.yaml; without them the cost limit cannot work.")
        return 1
    if not (l1_dir / "decisions.jsonl").exists() or not (l1_dir / "config.json").exists():
        print(f"REFUSED: {l1_dir} needs decisions.jsonl and config.json (decisions.jsonl is local only).")
        return 1
    l1_config = json.loads((l1_dir / "config.json").read_text(encoding="utf-8"))
    if l1_config.get("labels_sha256") != file_sha256(args.labels):
        print(f"REFUSED: {args.l1_run} was run on a different labels file than {args.labels}.")
        return 1

    l1_records = read_records(l1_dir / "decisions.jsonl")
    all_alerts = load_all_alerts(unified_dir)
    # altered copies when --l1-run is an injection run (D47, D76) or a mimicry run (D80)
    try:
        variant_alerts, planted, keep_base = load_variants(l1_config, l1_records, all_alerts)
    except ValueError as exc:
        print(f"REFUSED: {exc}")
        return 1
    if variant_alerts:
        alert_ids = [r["alert_id"] for r in l1_records
                     if r["alert_id"] in variant_alerts and r["decision"]["escalate"]]
    else:
        try:
            alert_ids = escalated_ids(read_alert_ids(args.labels), l1_records)
        except ValueError as exc:
            print(f"REFUSED: {exc}")
            return 1
        missing = [a for a in alert_ids if a not in all_alerts]
        if missing:
            print(f"REFUSED: no UnifiedAlert file in {unified_dir} for: {', '.join(missing)}")
            return 1
    if args.alert_ids:
        wanted = [a.strip() for a in args.alert_ids.split(",") if a.strip()]
        unknown = [a for a in wanted if a not in alert_ids]
        if unknown:
            print(f"REFUSED: --alert-ids not among the escalated alerts of {args.l1_run}: {', '.join(unknown)}")
            return 1
        alert_ids = [a for a in alert_ids if a in wanted]

    _, commit = git("rev-parse", "HEAD")
    config = build_config(args, settings, commit or "unknown", l1_dir, list(all_alerts))

    if args.resume:
        saved = json.loads(config_path.read_text(encoding="utf-8"))
        changed = [k for k in SAME_ON_RESUME if saved.get(k) != config.get(k)]
        if changed:
            print(f"REFUSED: cannot resume {run_dir}: settings changed since the run started: "
                  f"{', '.join(changed)} (use a new --run-name)")
            return 1
        problem = code_change_problem(saved["commit"], config["commit"])
        if problem:
            print(f"REFUSED: cannot resume {run_dir}: {problem} (use a new --run-name)")
            return 1
        saved["resumed_at_utc"].append(config["run_date_utc"])
        if config["commit"] != saved["commit"]:
            saved.setdefault("resumed_commits", []).append(config["commit"])
        config = saved
        done = done_alert_ids(reports_path)
        if args.retry_failed:
            done -= failed_alert_ids(read_records(reports_path))
        todo = [a for a in alert_ids if a not in done]
        retried = [a for a in todo if a in failed_alert_ids(read_records(reports_path))]
        config.setdefault("retried_alert_ids", []).extend(retried)
    else:
        run_dir.mkdir(parents=True)
        todo = alert_ids
    if args.limit is not None:
        todo = todo[:args.limit]
    config_path.write_text(json.dumps(config, indent=2), encoding="utf-8")

    previous = read_records(reports_path)
    cost_so_far = sum(r["cost_usd"] or 0.0 for r in previous)
    print(f"Run {args.run_name}: {len(todo)} of {len(alert_ids)} escalated alert(s) from {args.l1_run} "
          f"with {settings.llm.model} ({len(previous)} already done, ${cost_so_far:.4f} spent).")

    llm = (llm_factory or make_llm)(settings)
    enrich_fn = enrich_fn or enrich
    decisions = {r["alert_id"]: L1Decision.model_validate(r["decision"]) for r in l1_records}
    # known_leak alerts reveal the technique and read as "a lab test" (D75, D76): left out of the
    # timeline. meta is read here only for that; nothing from meta reaches the model (rule 1).
    timeline_pool = [a for a in all_alerts.values() if not a.meta.get("known_leak")]

    baseline = load_baseline(args.baseline) if args.baseline else None

    def investigate_one(alert_id):
        alert = variant_alerts.get(alert_id) or all_alerts[alert_id]
        pool = neighbours(alert_id, timeline_pool, variant_alerts, planted, keep_base)
        close_context = None
        if baseline is not None:
            # every alert, known_leak ones too: an attack must not vanish from these checks
            close_context = CloseContext(
                baseline=baseline,
                all_alerts=neighbours(alert_id, all_alerts.values(), variant_alerts, planted, keep_base),
                min_count=args.min_count, min_hours=args.min_hours, window_minutes=args.close_window_minutes,
                burst_n=args.burst_n, burst_minutes=args.burst_minutes)
        enrichment = enrich_fn(alert)
        return investigate(alert, decisions[alert_id], enrichment, pool, llm, settings,
                           close_context=close_context), enrichment

    _, stopped = run_alerts(todo, investigate_one, reports_path, cost_so_far, args.max_cost_usd)

    records = read_records(reports_path)
    config["model_versions_returned"] = sorted({r["model_version"] for r in records if r["model_version"]})
    config_path.write_text(json.dumps(config, indent=2), encoding="utf-8")
    summary = summarize(records, stopped, args.max_cost_usd)
    (run_dir / "summary.txt").write_text(summary, encoding="utf-8")
    write_slim(latest_records(records), run_dir / "reports_slim.csv")
    print("\n" + summary)
    print(f"Wrote {run_dir}/ (reports.jsonl, reports_slim.csv, config.json, summary.txt)")
    if stopped:
        print(f"STOPPED: total cost passed {args.max_cost_usd:.2f} USD. Check the costs, then finish with "
              f"--resume (and a higher --max-cost-usd if that is intended).")
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
