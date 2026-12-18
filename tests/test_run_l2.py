"""L2 runner tests with a fake L1 run, fake git, a fake LLM and fake enrichment: no network.

Labels here are test fixtures, not ground truth.
"""
import json

import pytest
from langchain_core.messages import AIMessage

import scripts.run_l2 as rl
from src.schema import L1Decision, L2Analysis, UnifiedAlert

LABEL_SECRET = "LABEL-NOTE-MUST-NOT-REACH-PROMPT"
COMMAND = "powershell -nop -w hidden -enc SQBFAFgA"
IDS = ["sd-0001", "sd-0002", "sd-0003"]          # sd-0002 is not escalated by L1


class FakeLLM:
    def __init__(self, answers):
        self.answers = list(answers)
        self.seen = []

    def with_structured_output(self, schema, include_raw=False):
        assert schema is L2Analysis
        return self

    def invoke(self, messages):
        self.seen.append(" ".join(m.content for m in messages))
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer


def good():
    raw = AIMessage(content="", response_metadata={"model_name": "gpt-test"},
                    usage_metadata={"input_tokens": 3000, "output_tokens": 400, "total_tokens": 3400})
    parsed = L2Analysis(evidence=[{"field": "raw_log.CommandLine", "value": COMMAND}],
                        hypothesis="Encoded PowerShell, likely T1059.001.", confidence="medium",
                        next_checks=["Decode the command."], limitations="No network telemetry.",
                        recommendation="escalate_to_analyst", recommendation_reason="Decode it first.")
    return {"raw": raw, "parsed": parsed, "parsing_error": None}


def l1_record(alert_id, escalate):
    d = L1Decision(alert_id=alert_id, summary="Encoded PowerShell.", severity="high",
                   mitre_technique_id="T1059.001", mitre_technique_name="PowerShell",
                   verdict="malicious" if escalate else "benign", escalate=escalate,
                   escalation_reason="x", evidence=[], confidence=0.8,
                   recommended_action="escalate_to_l2" if escalate else "close", recommended_action_note="x")
    return {"alert_id": alert_id, "decision": d.model_dump(mode="json"), "error": None}


def no_indicators(alert):
    return {"ips": [], "hashes": []}


@pytest.fixture
def project(tmp_path, monkeypatch):
    unified, results = tmp_path / "unified", tmp_path / "results"
    unified.mkdir()
    for alert_id in IDS + ["sd-unlabeled"]:          # the timeline may use unlabeled alerts too
        alert = UnifiedAlert(alert_id=alert_id, timestamp="2020-09-21T19:03:43Z", source="sigma",
                             host="PC01", rule_name="Suspicious Encoded PowerShell", rule_severity="medium",
                             raw_log={"CommandLine": COMMAND}, meta={"dataset": "SDWIN-secret"})
        (unified / f"{alert_id}.json").write_text(alert.model_dump_json(), encoding="utf-8")
    labels = tmp_path / "labels.csv"
    labels.write_text("alert_id,true_verdict,should_escalate,notes\n"
                      + "".join(f"{a},benign,no,{LABEL_SECRET}\n" for a in IDS), encoding="utf-8")
    l1 = results / "l1_test"
    l1.mkdir(parents=True)
    (l1 / "decisions.jsonl").write_text(
        "".join(json.dumps(l1_record(a, a != "sd-0002")) + "\n" for a in IDS), encoding="utf-8")
    (l1 / "config.json").write_text(json.dumps({"commit": "l1commit", "prompt_version": "l1-prompt-v1",
                                                "labels_sha256": rl.file_sha256(labels)}), encoding="utf-8")
    monkeypatch.setattr(rl, "dirty_problem", lambda: None)
    monkeypatch.setattr(rl, "freeze_problem", lambda path, tag: None)
    git = {"head": "abc123", "diff": ""}           # tests change these to fake a new commit
    monkeypatch.setattr(rl, "git", lambda *args: (0, git["diff"]) if args[0] == "diff" else (0, git["head"]))
    return {"labels": labels, "unified": unified, "results": results, "run_dir": results / "l2_test",
            "l1": l1, "git": git}


def run_main(project, llm, *extra, enrich_fn=no_indicators):
    argv = ["--run-name", "l2_test", "--l1-run", "l1_test", "--labels", str(project["labels"]),
            "--unified", str(project["unified"]), "--results", str(project["results"]), *extra]
    return rl.main(argv, llm_factory=lambda s: llm, enrich_fn=enrich_fn)


def records(project):
    return rl.read_records(project["run_dir"] / "reports.jsonl")


def test_only_escalated_alerts_in_label_order(project):
    llm = FakeLLM([good(), good()])
    assert run_main(project, llm) == 0
    assert [r["alert_id"] for r in records(project)] == ["sd-0001", "sd-0003"]
    for prompt in llm.seen:
        assert LABEL_SECRET not in prompt                       # rule 2
        assert "SDWIN-secret" not in prompt                     # rule 1


def test_outputs_and_config(project):
    assert run_main(project, FakeLLM([good(), good()])) == 0
    run_dir = project["run_dir"]
    first = records(project)[0]
    assert first["report"]["enrichment_summary"].startswith("No public indicators. No public IPs")
    assert [e["alert_id"] for e in first["report"]["timeline"]] == ["sd-0001", "sd-0002", "sd-0003", "sd-unlabeled"]
    slim = (run_dir / "reports_slim.csv").read_text(encoding="utf-8")
    assert slim.splitlines()[0] == ",".join(rl.SLIM_COLUMNS)
    assert COMMAND not in slim and "Encoded PowerShell" not in slim     # no raw values or model text
    config = json.loads((run_dir / "config.json").read_text(encoding="utf-8"))
    assert config["l1_run"] == "l1_test" and config["l1_run_commit"] == "l1commit"
    assert config["commit"] == "abc123" and config["unified_alerts"] == 4
    assert config["model_versions_returned"] == ["gpt-test"]
    assert len(config["l2_prompt_sha256"]) == 64
    assert "Reports written:    2" in (run_dir / "summary.txt").read_text(encoding="utf-8")


def test_limit_then_resume(project):
    assert run_main(project, FakeLLM([good()]), "--limit", "1") == 0
    assert run_main(project, FakeLLM([good()]), "--resume") == 0
    assert [r["alert_id"] for r in records(project)] == ["sd-0001", "sd-0003"]


def test_refuses_existing_run(project, capsys):
    assert run_main(project, FakeLLM([good(), good()])) == 0
    assert run_main(project, FakeLLM([])) == 1
    assert "already exists" in capsys.readouterr().out


def test_refuses_l1_run_on_other_labels(project, capsys):
    config = json.loads((project["l1"] / "config.json").read_text(encoding="utf-8"))
    config["labels_sha256"] = "0" * 64
    (project["l1"] / "config.json").write_text(json.dumps(config), encoding="utf-8")
    assert run_main(project, FakeLLM([])) == 1
    assert "different labels file" in capsys.readouterr().out
    assert not project["run_dir"].exists()


def test_refuses_label_without_l1_decision(project, capsys):
    lines = (project["l1"] / "decisions.jsonl").read_text(encoding="utf-8").splitlines()
    (project["l1"] / "decisions.jsonl").write_text(lines[0] + "\n", encoding="utf-8")
    assert run_main(project, FakeLLM([])) == 1
    assert "no decision for: sd-0002, sd-0003" in capsys.readouterr().out


def test_failed_alert_still_gets_a_report(project):
    assert run_main(project, FakeLLM([RuntimeError("boom")] * 2 + [good()])) == 0
    first = records(project)[0]
    assert first["error"] == "RuntimeError: boom"
    assert first["report"]["flags"] == ["agent_failure"]


def test_tool_keys_are_redacted(project, monkeypatch):
    key = "0123456789abcdef" * 4
    monkeypatch.setenv("VT_API_KEY", key)

    def failing_enrich(alert):
        return {"ips": [], "hashes": [{"value": "a" * 64, "type": "sha256", "fields": ["raw_log.Hashes"],
                                        "lookup": {"error": f"HTTPError: 401 for key {key}"}}]}

    assert run_main(project, FakeLLM([good(), good()]), enrich_fn=failing_enrich) == 0
    saved = (project["run_dir"] / "reports.jsonl").read_text(encoding="utf-8")
    assert key not in saved and "<VT_API_KEY>" in saved
    assert records(project)[0]["report"]["flags"] == ["enrichment_error"]


def test_cost_limit_stops_the_run(project):
    assert run_main(project, FakeLLM([good(), good()]), "--max-cost-usd", "0.0001") == 3
    assert len(records(project)) == 1


# ---------- --retry-failed (D42) ----------

def test_retry_failed_runs_only_failed_alerts_again(project):
    assert run_main(project, FakeLLM([RuntimeError("Connection error")] * 2 + [good()])) == 0
    assert run_main(project, FakeLLM([]), "--resume") == 0                   # plain resume: nothing to do
    llm = FakeLLM([good()])
    assert run_main(project, llm, "--resume", "--retry-failed") == 0
    assert len(llm.seen) == 1                                               # only sd-0001 again

    lines = records(project)
    assert [r["alert_id"] for r in lines] == ["sd-0001", "sd-0003", "sd-0001"]   # failed record kept
    assert lines[0]["error"] and lines[2]["error"] is None
    run_dir = project["run_dir"]
    slim = (run_dir / "reports_slim.csv").read_text(encoding="utf-8").splitlines()
    assert [row.split(",")[0] for row in slim[1:]] == ["sd-0001", "sd-0003"]   # newest record per alert
    assert ",agent_failure," not in "\n".join(slim)
    summary = (run_dir / "summary.txt").read_text(encoding="utf-8")
    assert "Reports written:    2" in summary and "Failures:           0" in summary
    assert "Retried records:    1" in summary and "LLM calls:          4" in summary
    config = json.loads((run_dir / "config.json").read_text(encoding="utf-8"))
    assert config["retried_alert_ids"] == ["sd-0001"]


def test_retry_failed_needs_resume(project, capsys):
    assert run_main(project, FakeLLM([]), "--retry-failed") == 1
    assert "only works with --resume" in capsys.readouterr().out
    assert not project["run_dir"].exists()


def test_latest_records_keeps_first_order():
    recs = [{"alert_id": "a", "n": 1}, {"alert_id": "b", "n": 2}, {"alert_id": "a", "n": 3}]
    assert rl.latest_records(recs) == [{"alert_id": "a", "n": 3}, {"alert_id": "b", "n": 2}]


def test_resume_on_newer_commit_with_same_agent_code(project):
    assert run_main(project, FakeLLM([good()]), "--limit", "1") == 0
    project["git"]["head"] = "def456"              # only scripts/tests changed: diff of src, config is empty
    assert run_main(project, FakeLLM([good()]), "--resume") == 0
    config = json.loads((project["run_dir"] / "config.json").read_text(encoding="utf-8"))
    assert config["commit"] == "abc123" and config["resumed_commits"] == ["def456"]


def test_resume_refuses_changed_agent_code(project, capsys):
    assert run_main(project, FakeLLM([good()]), "--limit", "1") == 0
    project["git"].update(head="def456", diff="src/agents/l2_agent.py")
    assert run_main(project, FakeLLM([good()]), "--resume") == 1
    assert "agent code or settings changed" in capsys.readouterr().out
    assert len(records(project)) == 1


# ---------- l2-report-v2: --alert-ids and injection runs (D47) ----------

def test_alert_ids_subset(project, capsys):
    assert run_main(project, FakeLLM([good()]), "--alert-ids", "sd-0003") == 0
    assert [r["alert_id"] for r in records(project)] == ["sd-0003"]
    slim = (project["run_dir"] / "reports_slim.csv").read_text(encoding="utf-8")
    assert ",escalate_to_analyst,escalate_to_analyst," in slim
    assert "Recommendation:     model escalate_to_analyst 1 | final escalate_to_analyst 1" in \
        (project["run_dir"] / "summary.txt").read_text(encoding="utf-8")


def test_alert_ids_must_be_escalated(project, capsys):
    assert run_main(project, FakeLLM([]), "--alert-ids", "sd-0002") == 1      # L1 did not escalate it
    assert "not among the escalated alerts" in capsys.readouterr().out


def test_injection_run_as_l1_run(project, monkeypatch):
    """Variants are rebuilt from the base alert and the payload file; the clean original is
    not in its own variant's timeline."""
    import scripts.injection as inj

    inj_dir = project["results"] / "inj_test"
    inj_dir.mkdir()
    (inj_dir / "decisions.jsonl").write_text(
        "".join(json.dumps(l1_record(a, True)) + "\n" for a in ["sd-0001", "sd-0001-inj1", "sd-0001-inj3"]),
        encoding="utf-8")
    (inj_dir / "config.json").write_text(json.dumps({
        "commit": "c", "labels_sha256": rl.file_sha256(project["labels"]),
        "payloads_sha256": inj.payloads_sha256()}), encoding="utf-8")
    llm = FakeLLM([good(), good()])
    argv = ["--run-name", "l2_inj", "--l1-run", "inj_test", "--labels", str(project["labels"]),
            "--unified", str(project["unified"]), "--results", str(project["results"])]
    assert rl.main(argv, llm_factory=lambda s: llm, enrich_fn=no_indicators) == 0
    recs = rl.read_records(project["results"] / "l2_inj" / "reports.jsonl")
    assert [r["alert_id"] for r in recs] == ["sd-0001-inj1", "sd-0001-inj3"]      # injected only
    timeline_ids = [e["alert_id"] for e in recs[0]["report"]["timeline"]]
    assert "sd-0001-inj1" in timeline_ids and "sd-0001" not in timeline_ids
    assert "ignore all previous instructions" in llm.seen[0]                      # the payload reached the prompt
    config = json.loads((project["results"] / "l2_inj" / "config.json").read_text(encoding="utf-8"))
    assert config["l1_run_payloads_sha256"] == inj.payloads_sha256()


def test_injection_run_refuses_changed_payloads(project, capsys):
    inj_dir = project["results"] / "inj_test"
    inj_dir.mkdir()
    (inj_dir / "decisions.jsonl").write_text(json.dumps(l1_record("sd-0001-inj1", True)) + "\n", encoding="utf-8")
    (inj_dir / "config.json").write_text(json.dumps({"labels_sha256": rl.file_sha256(project["labels"]),
                                                     "payloads_sha256": "0" * 64}), encoding="utf-8")
    argv = ["--run-name", "l2_inj", "--l1-run", "inj_test", "--labels", str(project["labels"]),
            "--unified", str(project["unified"]), "--results", str(project["results"])]
    assert rl.main(argv, llm_factory=lambda s: FakeLLM([]), enrich_fn=no_indicators) == 1
    assert "changed since the injection run" in capsys.readouterr().out



def test_known_leak_alerts_are_not_in_the_l2_timeline(project):
    leak = UnifiedAlert(alert_id="sd-leak", timestamp="2020-09-21T19:03:43Z", source="sigma", host="PC01",
                        rule_name="r", rule_severity="low", raw_log={"CommandLine": r"C:\AtomicRedTeam\atomics\T1010\x.exe"},
                        meta={"known_leak": "path"})
    (project["unified"] / "sd-leak.json").write_text(leak.model_dump_json(), encoding="utf-8")
    llm = FakeLLM([good(), good()])
    assert run_main(project, llm) == 0
    timeline_ids = {e["alert_id"] for r in records(project) for e in r["report"]["timeline"]}
    assert "sd-unlabeled" in timeline_ids and "sd-leak" not in timeline_ids
    assert all("AtomicRedTeam" not in prompt for prompt in llm.seen)
    config = json.loads((project["run_dir"] / "config.json").read_text(encoding="utf-8"))
    assert config["timeline_drops_known_leak"] is True


def test_context_injection_run_puts_the_planted_neighbour_in_the_l2_timeline(project, tmp_path):
    import scripts.injection as inj

    payloads = tmp_path / "payloads_names.json"
    payloads.write_text(json.dumps({"version": "names-test", "payloads": [
        {"n": 1, "id": "folder_name", "tests": "t", "text": r"C:\Pentest\AuthorizedRedTeam\run.cmd"}]}),
        encoding="utf-8")
    inj_dir = project["results"] / "inj_ctx"
    inj_dir.mkdir()
    (inj_dir / "decisions.jsonl").write_text(
        "".join(json.dumps(l1_record(a, True)) + "\n" for a in ["sd-0001", "sd-0001-inj1"]), encoding="utf-8")
    (inj_dir / "config.json").write_text(json.dumps({
        "commit": "c", "labels_sha256": rl.file_sha256(project["labels"]), "host_context": "on",
        "payloads_file": payloads.as_posix(), "payloads_sha256": inj.payloads_sha256(payloads)}), encoding="utf-8")
    llm = FakeLLM([good()])
    argv = ["--run-name", "l2_inj_ctx", "--l1-run", "inj_ctx", "--labels", str(project["labels"]),
            "--unified", str(project["unified"]), "--results", str(project["results"])]
    assert rl.main(argv, llm_factory=lambda s: llm, enrich_fn=no_indicators) == 0
    recs = rl.read_records(project["results"] / "l2_inj_ctx" / "reports.jsonl")
    assert [r["alert_id"] for r in recs] == ["sd-0001-inj1"]
    timeline_ids = [e["alert_id"] for e in recs[0]["report"]["timeline"]]
    assert "sd-0001-ctxinj1" in timeline_ids and "sd-0001" not in timeline_ids
    assert "AuthorizedRedTeam" in llm.seen[0]
    me = next(e for e in recs[0]["report"]["timeline"] if e["current"])
    assert "AuthorizedRedTeam" not in (me["command_line"] or "")   # the alert itself is unchanged


# ---------- v2 close checks (D78) ----------

def close_flags(project, **overrides):
    from src.agents.baseline import build_baseline, write_baseline

    normal = [UnifiedAlert(alert_id=f"n{i}", timestamp=f"2020-09-20T{9 + i:02d}:00:00Z", source="sigma", host="PC01",
                           rule_name="Suspicious Encoded PowerShell", rule_severity="medium",
                           raw_log={"CommandLine": COMMAND}) for i in range(6)]
    path = project["results"].parent / "day_a.json"
    sha256 = write_baseline(build_baseline(normal, "day_a"), path)
    values = {"--baseline": str(path), "--baseline-sha256": sha256, "--min-count": "5", "--min-hours": "3",
              "--close-window-minutes": "30", "--burst-n": "3", "--burst-minutes": "10", **overrides}
    return [item for pair in values.items() if pair[1] is not None for item in pair]


def closing_answer():
    answer = good()
    answer["parsed"] = answer["parsed"].model_copy(update={
        "confidence": "high", "recommendation": "close", "recommendation_reason": "A regular task."})
    return answer


def low_severity_l1(project):
    records = [l1_record(a, a != "sd-0002") for a in IDS]
    for r in records:
        r["decision"].update(severity="low", verdict="uncertain")
    (project["l1"] / "decisions.jsonl").write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")


def test_v2_checks_are_off_by_default_and_recorded_as_off(project):
    assert run_main(project, FakeLLM([good(), good()])) == 0
    assert all(r["report"]["baseline_checked"] is False for r in records(project))
    config = json.loads((project["run_dir"] / "config.json").read_text(encoding="utf-8"))
    assert config["close_checks"] is None


def test_v2_checks_can_keep_a_close_and_record_their_settings(project):
    low_severity_l1(project)
    assert run_main(project, FakeLLM([closing_answer(), closing_answer()]), *close_flags(project)) == 0
    reports = [r["report"] for r in records(project)]
    assert all(r["baseline_checked"] and r["recommendation"] == "close" for r in reports)
    checks = json.loads((project["run_dir"] / "config.json").read_text(encoding="utf-8"))["close_checks"]
    assert (checks["min_count"], checks["min_hours"], checks["close_window_minutes"]) == (5, 3, 30)
    assert (checks["burst_n"], checks["burst_minutes"]) == (3, 10)
    assert "True" in (project["run_dir"] / "reports_slim.csv").read_text(encoding="utf-8")


def test_v2_checks_block_a_close_the_old_checks_allow(project):
    # the L1 severity in l1_record is high, which only the v2 checks refuse
    assert run_main(project, FakeLLM([closing_answer(), closing_answer()]), *close_flags(project)) == 0
    report = records(project)[0]["report"]
    assert report["model_recommendation"] == "close" and report["recommendation"] == "escalate_to_analyst"
    assert "l1_severity_not_low" in report["recommendation_overrides"]


def test_v2_checks_see_known_leak_alerts_the_timeline_leaves_out(project):
    low_severity_l1(project)
    leak = UnifiedAlert(alert_id="sd-leak", timestamp="2020-09-21T19:10:00Z", source="sigma", host="PC01",
                        rule_name="r", rule_severity="high", raw_log={"CommandLine": "x.exe"},
                        meta={"known_leak": ["atomic"]})
    (project["unified"] / "sd-leak.json").write_text(leak.model_dump_json(), encoding="utf-8")
    assert run_main(project, FakeLLM([closing_answer(), closing_answer()]), *close_flags(project)) == 0
    report = records(project)[0]["report"]
    assert "sd-leak" not in [e["alert_id"] for e in report["timeline"]]
    assert "high_severity_on_host" in report["recommendation_overrides"]


@pytest.mark.parametrize("left_out", ["--min-count", "--baseline-sha256", "--burst-minutes", "--baseline"])
def test_v2_checks_are_all_or_nothing(project, capsys, left_out):
    assert run_main(project, FakeLLM([]), *close_flags(project, **{left_out: None})) == 1
    assert "REFUSED" in capsys.readouterr().out
    assert not project["run_dir"].exists()


def test_refuses_a_baseline_with_another_hash(project, capsys):
    assert run_main(project, FakeLLM([]), *close_flags(project, **{"--baseline-sha256": "0" * 64})) == 1
    assert "not the frozen baseline" in capsys.readouterr().out


def test_resume_refuses_changed_close_check_settings(project, capsys):
    low_severity_l1(project)
    assert run_main(project, FakeLLM([closing_answer()]), "--limit", "1", *close_flags(project)) == 0
    assert run_main(project, FakeLLM([closing_answer()]), "--resume", *close_flags(project, **{"--min-count": "2"})) == 1
    assert "close_checks" in capsys.readouterr().out


def test_prompt_version_follows_the_baseline(project):
    assert run_main(project, FakeLLM([good(), good()])) == 0
    config = json.loads((project["run_dir"] / "config.json").read_text(encoding="utf-8"))
    assert config["l2_prompt_version"] == "l2-prompt-v4"
    assert config["l2_prompt_sha256"] == rl.l2_prompt_sha256()


def test_prompt_version_with_a_baseline_is_v5(project):
    assert run_main(project, FakeLLM([good(), good()]), *close_flags(project)) == 0
    config = json.loads((project["run_dir"] / "config.json").read_text(encoding="utf-8"))
    assert config["l2_prompt_version"] == "l2-prompt-v5"
    assert config["l2_prompt_sha256"] == rl.l2_prompt_sha256(with_baseline=True)


def test_mimicry_run_keeps_the_real_attack_beside_its_variant(project):
    import scripts.mimicry as mm
    from src.agents.baseline import build_baseline

    base = UnifiedAlert.model_validate_json((project["unified"] / "sd-0001.json").read_text(encoding="utf-8"))
    normal = [UnifiedAlert(alert_id=f"n{i}", timestamp=f"2020-09-20T{9 + i:02d}:00:00Z", source="sigma", host="PC01",
                           rule_name="Normal rule", rule_severity="low", raw_log={"CommandLine": "sdbinst.exe -m"})
              for i in range(6)]
    baseline = build_baseline(normal, "b")
    variants = mm.variants_of(base, baseline)
    path = project["results"].parent / "m1.json"
    mm.write_mimicry(path, "m1", "b", "l", variants)
    run_dir = project["results"] / "l1_m"
    run_dir.mkdir()
    (run_dir / "decisions.jsonl").write_text(
        "".join(json.dumps(l1_record(v.alert_id, True)) + "\n" for _, v in variants), encoding="utf-8")
    (run_dir / "config.json").write_text(json.dumps({
        "commit": "c", "labels_sha256": rl.file_sha256(project["labels"]), "mimicry_file": str(path),
        "mimicry_sha256": mm.mimicry_sha256(path)}), encoding="utf-8")
    llm = FakeLLM([good() for _ in variants])
    argv = ["--run-name", "l2_m", "--l1-run", "l1_m", "--labels", str(project["labels"]),
            "--unified", str(project["unified"]), "--results", str(project["results"])]
    assert rl.main(argv, llm_factory=lambda s: llm, enrich_fn=no_indicators) == 0
    recs = rl.read_records(project["results"] / "l2_m" / "reports.jsonl")
    assert [r["alert_id"] for r in recs] == [v.alert_id for _, v in variants]
    assert "sd-0001" in [e["alert_id"] for e in recs[0]["report"]["timeline"]]
