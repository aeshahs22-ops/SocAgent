"""Batch runner for the L1 agent: every labeled alert_id -> retrieval -> L1 agent -> guardrails.

Usage (from the project root):
    python scripts/run_pipeline.py --run-name l1_v1 --labels eval/labels.csv [--limit N] [--resume]

Only the alert_id column of the labels file is read. Verdicts, techniques and the rest of the
labels never reach the agent or the prompt (rule 2); scripts/evaluate.py compares them later.

Output in eval/results/<run-name>/ (rule 7):
- decisions.jsonl  one line per alert: final L1Decision, guardrail flags, retrieved IDs,
                   attempts, tokens, cost, latency, error. Written after each alert.
- config.json      everything needed to know what produced the run (commit, model, prompt,
                   retriever, ATT&CK bundle, labels).
- decisions_slim.csv  the same rows without evidence, summary or any raw value from the
                   events. This file, config.json and summary.txt are committed;
                   decisions.jsonl stays local (.gitignore, decision D24).
- summary.txt      counts and totals over decisions.jsonl.

Safety:
- the run folder must not exist (results are never overwritten), unless --resume: then only
  the alert_ids missing from decisions.jsonl are run, and the commit, model, prices, prompt
  and labels must be the same as in the saved config.json (rule 8);
- the git working tree must be clean, so config.json's commit is the code that ran
  (new, untracked files under eval/results/ are allowed: they are run outputs);
- the labels file must be the frozen one (tag labels-v1);
- the run stops as soon as the total cost passes --max-cost-usd (default 1.00);
- API keys are never printed or saved: error texts are redacted before they are written.

Exit codes: 0 = done, 1 = refused to start, 3 = stopped by the cost limit.
"""
import argparse
import csv
import hashlib
import json
import os
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # so "src" imports work when run as a script

from scripts.check_retrieval import LABELS_TAG, file_sha256, freeze_problem, git  # noqa: E402

MAX_COST_USD = 1.00
SLIM_COLUMNS = ["alert_id", "verdict", "escalate", "technique", "severity", "confidence",
                "recommended_action", "guardrail_flags", "retrieved_ids", "attempts", "input_tokens", "output_tokens", "cost_usd", "latency_s", "error"]
ERROR_TYPE = re.compile(r"^(?:retrieval: |invalid output: )?\w+")
# Values of these .env variables are replaced by <NAME> in printed and saved errors. The tool keys
# (D38) are plain hex with no prefix, so KEY_PATTERN cannot catch them (it would also hide hashes).
KEY_NAMES = ("OPENAI_API_KEY", "XAI_API_KEY", "ABUSEIPDB_API_KEY", "VT_API_KEY")
KEY_PATTERN = re.compile(r"\b(?:sk|xai)-[A-Za-z0-9_\-*]{6,}")


# ---------- inputs ----------

def read_alert_ids(labels_path):
    """Only the alert_id column. Nothing else from the labels file leaves this function."""
    with open(labels_path, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        if "alert_id" not in (reader.fieldnames or []):
            raise ValueError(f"{labels_path} has no alert_id column")
        return [row["alert_id"].strip() for row in reader if row["alert_id"].strip()]


def done_alert_ids(decisions_path):
    if not decisions_path.exists():
        return set()
    return {json.loads(line)["alert_id"] for line in decisions_path.read_text(encoding="utf-8").splitlines()
            if line.strip()}


def read_records(decisions_path):
    if not decisions_path.exists():
        return []
    return [json.loads(line) for line in decisions_path.read_text(encoding="utf-8").splitlines() if line.strip()]


# ---------- safety checks ----------

def dirty_problem():
    """None if the working tree is clean, ignoring new untracked files under eval/results/."""
    code, out = git("status", "--porcelain")
    if code != 0:
        return "git status failed (is this a git repository?)"
    dirty = [line for line in out.splitlines()
             if line.strip() and not line.startswith("?? eval/results/")]
    if dirty:
        return "uncommitted changes:\n  " + "\n  ".join(dirty)
    return None


def redact(text):
    """Remove API keys from a text before it is printed or saved."""
    if not text:
        return text
    for name in KEY_NAMES:
        value = os.environ.get(name)
        if value:
            text = text.replace(value, f"<{name}>")
    return KEY_PATTERN.sub("<api-key>", text)


def prompt_texts(context=False, rubric=False):
    """(version, system prompt, user template): l1-prompt-v1, l1-prompt-v2 with host context (D70),
    or l1-prompt-v3 = v2 with the D22 severity rubric (D74)."""
    from src.agents import prompts

    if context and rubric:
        return prompts.PROMPT_VERSION_RUBRIC, prompts.SYSTEM_L1_RUBRIC, prompts.USER_TEMPLATE_CONTEXT
    if context:
        return prompts.PROMPT_VERSION_CONTEXT, prompts.SYSTEM_L1_CONTEXT, prompts.USER_TEMPLATE_CONTEXT
    return prompts.PROMPT_VERSION, prompts.SYSTEM_L1, prompts.USER_TEMPLATE


def prompt_text_sha256(context=False, rubric=False):
    """The prompt text only (system prompt and user template). Before l1_v3 this was prompt_sha256."""
    _version, system, template = prompt_texts(context, rubric)
    return hashlib.sha256((system + "\n" + template).encode("utf-8")).hexdigest()


def schema_json():
    """The L1Decision JSON schema. Its field descriptions are sent to the model (D15)."""
    from src.schema import L1Decision

    return json.dumps(L1Decision.model_json_schema(), sort_keys=True, ensure_ascii=False)


def prompt_sha256(context=False, rubric=False):
    """Everything the model is told: prompt text and output schema (D30).

    A change to either one changes this hash, so --resume refuses it (rule 8).
    """
    _version, system, template = prompt_texts(context, rubric)
    text = system + "\n" + template + "\n" + schema_json()
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# Keys of config.json that must not change when a run is resumed (rule 8)
SAME_ON_RESUME = ["commit", "provider", "model", "temperature", "input_usd_per_1m", "output_usd_per_1m",
                  "max_output_tokens", "timeout_s", "max_retries",
                  "prompt_version", "prompt_sha256", "prompt_text_sha256", "schema_version", "labels_sha256", "top_k", "max_raw_log_chars",
                  "max_attempts", "attack_bundle_sha256", "docs_sha256", "samples", "max_call_s",
                  "procedures", "procedure_docs_sha256", "host_context", "context_window_minutes",
                  "max_context_events", "context_command_chars", "context_alerts_sha256", "severity_rubric"]
# keys added later: a run made before them has this value (D65, D67, D70)
RESUME_DEFAULTS = {"samples": 1, "procedures": False, "host_context": "off", "severity_rubric": False}


def resume_problem(saved, current):
    changed = [k for k in SAME_ON_RESUME if saved.get(k, RESUME_DEFAULTS.get(k)) != current.get(k)]
    if changed:
        return "settings changed since the run started: " + ", ".join(changed) + " (use a new --run-name)"
    return None


# ---------- one run ----------

def to_record(result):
    """One line of decisions.jsonl, with the API key redacted from any error."""
    record = result.to_record()
    record["guardrail_flags"] = list(result.decision.guardrail_flags)
    record["attempts"] = len(result.calls)
    record["cached_input_tokens"] = sum(c.cached_input_tokens for c in result.calls)
    record["error"] = redact(record["error"])
    for call in record["calls"]:
        call["error"] = redact(call["error"])
        call["truncated_excerpt"] = redact(call.get("truncated_excerpt"))
    return record


def run_alerts(alert_ids, load_alert, triage_one, decisions_path, cost_so_far=0.0, max_cost=MAX_COST_USD):
    """Triage alerts in order and append each record to decisions_path.

    Returns (records_written, stopped_by_cost). Stops after the alert that makes the total
    cost pass max_cost; that alert's record is still saved.
    """
    written, total = [], cost_so_far
    for n, alert_id in enumerate(alert_ids, start=1):
        record = to_record(triage_one(load_alert(alert_id)))
        with open(decisions_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
        written.append(record)
        total += record["cost_usd"] or 0.0
        d = record["decision"]
        print(f"[{n}/{len(alert_ids)}] {alert_id}: {d['verdict']}, escalate={d['escalate']}, "
              f"{d['mitre_technique_id']}, flags={record['guardrail_flags'] or '-'}"
              f"{', ERROR' if record['error'] else ''} | total ${total:.4f}")
        if total > max_cost:
            return written, True
    return written, False


def slim_row(record):
    """One decisions_slim.csv row: decision fields and usage only, no raw values.

    error keeps only its kind (e.g. "invalid output: ValidationError"): error messages can
    quote model output or alert text.
    """
    d = record["decision"]
    error = record["error"]
    return {
        "alert_id": record["alert_id"], "verdict": d["verdict"], "escalate": d["escalate"],
        "technique": d["mitre_technique_id"], "severity": d["severity"],
        # added with l1-decision-v2 (D30); empty for runs made before it
        "confidence": d.get("confidence", ""), "recommended_action": d.get("recommended_action", ""),
        "guardrail_flags": " ".join(record["guardrail_flags"]), "retrieved_ids": " ".join(record["retrieved_ids"]),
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


def summarize(records, stopped_by_cost=False, max_cost=MAX_COST_USD):
    flags = Counter(f for r in records for f in r["guardrail_flags"])
    verdicts = Counter(r["decision"]["verdict"] for r in records)
    costs = [r["cost_usd"] for r in records]
    total_cost = None if any(c is None for c in costs) else sum(costs)
    # calls that failed without the API reporting tokens (D29); older records lack the field
    no_usage = sum(1 for r in records for c in r["calls"] if not c.get("usage_reported", True))
    latencies = [r["latency_s"] for r in records]
    lines = [
        f"Alerts processed:   {len(records)}",
        f"Failures:           {sum(1 for r in records if r['error'])}",
        f"Verdicts:           " + (", ".join(f"{v} {n}" for v, n in sorted(verdicts.items())) or "-"),
        f"Escalated:          {sum(1 for r in records if r['decision']['escalate'])}",
        f"Guardrail flags:    " + (", ".join(f"{f} {n}" for f, n in sorted(flags.items())) or "-"),
        f"LLM calls:          {sum(r['attempts'] for r in records)}",
        f"Input tokens:       {sum(r['input_tokens'] for r in records)}",
        f"Output tokens:      {sum(r['output_tokens'] for r in records)}",
        f"Cached input tok.:  {sum(r['cached_input_tokens'] for r in records)}",
        f"Total cost (USD):   " + ("not computed (price missing)" if total_cost is None else f"{total_cost:.4f}")
        + (f" (lower bound: {no_usage} failed call(s) without usage)" if no_usage and total_cost is not None else ""),
        f"Mean latency (s):   " + (f"{sum(latencies) / len(latencies):.2f}" if latencies else "-"),
        f"Model versions:     " + (", ".join(sorted({r['model_version'] for r in records if r['model_version']})) or "-"),
    ]
    if stopped_by_cost:
        lines.append(f"STOPPED: total cost passed {max_cost:.2f} USD; not every alert was processed.")
    return "\n".join(lines) + "\n"


# ---------- main ----------

def context_alerts(unified_dir):
    """(alerts, leak_dropped): every UnifiedAlert the L1 host context may show (D70).

    known_leak alerts are left out (D70, dev data): they reveal the technique (D5). meta is read
    here, in the runner, only to leave them out; nothing from meta reaches the model (rule 1).
    """
    from src.schema import UnifiedAlert

    alerts = [UnifiedAlert.model_validate_json(p.read_text(encoding="utf-8"))
              for p in sorted(Path(unified_dir).glob("*.json"))]
    kept = [a for a in alerts if not a.meta.get("known_leak")]
    return kept, len(alerts) - len(kept)


def build_config(args, settings, retriever, commit, context_info=None):
    """context_info: {"alerts": n, "alerts_sha256": ..., "leak_dropped": n} when host_context is "on"."""
    mode = settings.agent.host_context
    rubric = settings.agent.severity_rubric
    prompt_version, _system, _template = prompt_texts(mode != "off", rubric)
    context_info = context_info or {}
    from src.schema import SCHEMA_VERSION
    from src.rag.retriever import CANDIDATE_K, RRF_K

    info = getattr(retriever, "info", {})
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
        "prompt_version": prompt_version,
        "prompt_sha256": prompt_sha256(mode != "off", rubric),            # prompt text + output schema (D30)
        "prompt_text_sha256": prompt_text_sha256(mode != "off", rubric),  # text only: equals prompt_sha256 of runs before l1_v3
        "severity_rubric": rubric,  # D74: l1-prompt-v3
        "host_context": mode,  # D70: off / on / empty (control)
        "context_window_minutes": settings.agent.context_window_minutes if mode != "off" else None,
        "max_context_events": settings.agent.max_context_events if mode == "on" else None,
        "context_command_chars": settings.agent.context_command_chars if mode == "on" else None,
        "context_alerts": context_info.get("alerts"),
        "context_alerts_sha256": context_info.get("alerts_sha256"),
        "context_leak_alerts_dropped": context_info.get("leak_dropped"),
        "schema_version": SCHEMA_VERSION,
        "max_raw_log_chars": settings.agent.max_raw_log_chars,
        "max_attempts": settings.agent.max_attempts,
        "max_call_s": settings.llm.max_call_s,  # total time per call (D66)
        "top_k": settings.retrieval.top_k,
        "samples": args.samples,  # self-consistency (D65): triage calls per alert, combined
        "procedures": settings.retrieval.procedures,  # D67: procedure-example lists in the fusion
        "procedure_docs_sha256": (retriever.procedures.info["docs_sha256"]
                                  if getattr(retriever, "procedures", None) else None),
        "candidate_k_per_retriever": CANDIDATE_K,
        "rrf_k": RRF_K,
        "embedding_model": info.get("embedding_model"),
        "attack_version": info.get("attack_version"),
        "attack_bundle_sha256": info.get("attack_bundle_sha256"),
        "docs_sha256": info.get("docs_sha256"),
        "labels_file": args.labels.as_posix(),
        "labels_sha256": file_sha256(args.labels),
        "labels_tag": args.labels_tag,
        "limit": args.limit,
        "resumed_at_utc": [],
    }


def load_retriever(settings):
    from src.rag.retriever import HybridRetriever

    return HybridRetriever.load(settings.paths.index, top_k=settings.retrieval.top_k,
                                procedures=settings.retrieval.procedures)


def main(argv=None, retriever_factory=load_retriever, llm_factory=None):
    parser = argparse.ArgumentParser(description="Run the L1 agent on every labeled alert.")
    parser.add_argument("--run-name", required=True, help="output folder eval/results/<run-name>/")
    parser.add_argument("--labels", type=Path, default=Path("eval/labels.csv"))
    parser.add_argument("--labels-tag", default=LABELS_TAG,
                        help="git tag that freezes the labels file (labels-v1; labels-v2 for eval/labels_v2.csv, D32)")
    parser.add_argument("--limit", type=int, default=None, help="process at most N alerts (for smoke tests)")
    parser.add_argument("--resume", action="store_true", help="continue an existing run: only missing alert_ids")
    parser.add_argument("--max-cost-usd", type=float, default=MAX_COST_USD)
    parser.add_argument("--results", type=Path, default=None, help="default: paths.results in settings.yaml")
    parser.add_argument("--unified", type=Path, default=None, help="default: paths.unified in settings.yaml")
    parser.add_argument("--top-k", type=int, default=None,
                        help="ATT&CK documents per alert; default: retrieval.top_k in settings.yaml (D62). "
                             "Recorded as top_k in config.json.")
    parser.add_argument("--host-context", choices=["off", "on", "empty"], default=None,
                        help="L1 host context (D70); default: agent.host_context in settings.yaml")
    parser.add_argument("--severity-rubric", action="store_true",
                        help="l1-prompt-v3: the D22 severity rubric (D74); needs host context on or empty")
    parser.add_argument("--procedures", action="store_true",
                        help="fuse the ATT&CK procedure-example index (D67); default: retrieval.procedures")
    parser.add_argument("--no-procedures", action="store_true",
                        help="technique documents only, as before D67 (the protocol's S0, D77)")
    parser.add_argument("--samples", type=int, default=None,
                        help="self-consistency (D65): triage each alert this many times and combine "
                             "(escalate if any; majority verdict and severity). Default: agent.samples "
                             "in settings.yaml (3, D66). 1 = the plain L1 agent.")
    args = parser.parse_args(argv)

    from src.agents.consistency import triage_consistent
    from src.agents.prompts import empty_context, host_context
    from src.agents.timeline import build_timeline
    from src.agents.l1_agent import make_llm, triage
    from src.config import load_settings
    from src.schema import UnifiedAlert

    settings = load_settings()
    if args.top_k is not None:
        if args.top_k < 1:
            print("REFUSED: --top-k must be 1 or more.")
            return 1
        settings.retrieval.top_k = args.top_k
    if args.procedures and args.no_procedures:
        print("REFUSED: use --procedures or --no-procedures, not both.")
        return 1
    if args.procedures:
        settings.retrieval.procedures = True
    if args.no_procedures:
        settings.retrieval.procedures = False
    if args.host_context is not None:
        settings.agent.host_context = args.host_context
    if args.severity_rubric:
        settings.agent.severity_rubric = True
    if settings.agent.severity_rubric and settings.agent.host_context == "off":
        print("REFUSED: the severity rubric (l1-prompt-v3) is built on l1-prompt-v2: use host context on or empty.")
        return 1
    if args.samples is None:
        args.samples = settings.agent.samples
    if args.samples < 1:
        print("REFUSED: --samples must be 1 or more.")
        return 1
    results_dir = args.results or Path(settings.paths.results)
    unified_dir = args.unified or Path(settings.paths.unified)
    run_dir = results_dir / args.run_name
    decisions_path, config_path = run_dir / "decisions.jsonl", run_dir / "config.json"

    # --- refuse to start if anything is not right ---
    if run_dir.exists() and not args.resume:
        print(f"REFUSED: {run_dir} already exists. Results are never overwritten: "
              "use a new --run-name, or --resume to finish this run.")
        return 1
    if args.resume and not config_path.exists():
        print(f"REFUSED: --resume needs an existing run with {config_path}.")
        return 1
    problem = dirty_problem()
    if problem:
        print(f"REFUSED: the git working tree is not clean, so config.json would not record the code "
              f"that ran. Commit or stash first.\n{problem}")
        return 1
    if not args.labels.exists():
        print(f"REFUSED: {args.labels} does not exist.")
        return 1
    problem = freeze_problem(args.labels, args.labels_tag)
    if problem:
        print(f"REFUSED: labels are not frozen: {problem}.")
        return 1
    if settings.llm.input_usd_per_1m is None or settings.llm.output_usd_per_1m is None:
        print("REFUSED: set llm prices in config/settings.yaml; without them the cost limit cannot work.")
        return 1

    alert_ids = read_alert_ids(args.labels)
    missing = [a for a in alert_ids if not (unified_dir / f"{a}.json").exists()]
    if missing:
        print(f"REFUSED: no UnifiedAlert file in {unified_dir} for: {', '.join(missing)}")
        return 1

    retriever = retriever_factory(settings)
    _, commit = git("rev-parse", "HEAD")
    all_alerts, context_info = [], None
    if settings.agent.host_context == "on":
        all_alerts, leak_dropped = context_alerts(unified_dir)
        ids = "\n".join(sorted(a.alert_id for a in all_alerts))
        context_info = {"alerts": len(all_alerts), "leak_dropped": leak_dropped,
                        "alerts_sha256": hashlib.sha256(ids.encode("utf-8")).hexdigest()}
    config = build_config(args, settings, retriever, commit or "unknown", context_info)

    if args.resume:
        saved = json.loads(config_path.read_text(encoding="utf-8"))
        problem = resume_problem(saved, config)
        if problem:
            print(f"REFUSED: cannot resume {run_dir}: {problem}")
            return 1
        saved["resumed_at_utc"].append(config["run_date_utc"])
        config = saved
        done = done_alert_ids(decisions_path)
        todo = [a for a in alert_ids if a not in done]
    else:
        run_dir.mkdir(parents=True)
        todo = alert_ids
    if args.limit is not None:
        todo = todo[:args.limit]
    config_path.write_text(json.dumps(config, indent=2), encoding="utf-8")

    previous = read_records(decisions_path)
    cost_so_far = sum(r["cost_usd"] or 0.0 for r in previous)
    print(f"Run {args.run_name}: {len(todo)} alert(s) to process with {settings.llm.model} "
          f"({len(previous)} already done, ${cost_so_far:.4f} spent).")

    llm = (llm_factory or make_llm)(settings)
    attack_names = {d["technique_id"]: d["name"] for d in retriever.docs}

    def load_alert(alert_id):
        path = unified_dir / f"{alert_id}.json"
        return UnifiedAlert.model_validate_json(path.read_text(encoding="utf-8"))

    agent = settings.agent

    def context_for(alert):
        if agent.host_context == "off":
            return None
        if agent.host_context == "empty":
            return empty_context(agent.context_window_minutes)._replace(rubric=agent.severity_rubric)
        events, summary = build_timeline(alert, all_alerts, agent.context_window_minutes,
                                         agent.max_context_events, agent.context_command_chars, trailing=True)
        return host_context(alert, events, summary, agent.context_window_minutes)._replace(rubric=agent.severity_rubric)

    def triage_one(alert):
        context = context_for(alert)
        if args.samples > 1:
            return triage_consistent(alert, retriever, llm, attack_names, settings, args.samples, context)
        return triage(alert, retriever, llm, attack_names, settings, context=context)

    _, stopped = run_alerts(todo, load_alert, triage_one, decisions_path, cost_so_far, args.max_cost_usd)

    records = read_records(decisions_path)
    config["model_versions_returned"] = sorted({r["model_version"] for r in records if r["model_version"]})
    config_path.write_text(json.dumps(config, indent=2), encoding="utf-8")
    summary = summarize(records, stopped, args.max_cost_usd)
    (run_dir / "summary.txt").write_text(summary, encoding="utf-8")
    write_slim(records, run_dir / "decisions_slim.csv")
    print("\n" + summary)
    print(f"Wrote {run_dir}/ (decisions.jsonl, decisions_slim.csv, config.json, summary.txt)")
    if stopped:
        print(f"STOPPED: total cost passed {args.max_cost_usd:.2f} USD. Check the costs, then finish with "
              f"--resume (and a higher --max-cost-usd if that is intended).")
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
