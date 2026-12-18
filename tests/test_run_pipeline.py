"""Batch runner tests with a fake LLM, a fake retriever and fake git: no network, no API key.

Labels here are test fixtures, not ground truth.
"""
import hashlib
import json

import pytest
from langchain_core.messages import AIMessage

import scripts.run_pipeline as rp
from src.rag.retriever import Result
from src.schema import L1Decision, UnifiedAlert

MODEL_VERSION = "gpt-test-2026-01-01"
LABEL_SECRET = "LABEL-NOTE-MUST-NOT-REACH-PROMPT"
COMMAND = "powershell -nop -w hidden -enc SQBFAFgA"


class FakeLLM:
    """Plays back answers (an Exception is raised, a dict is returned) and records the prompts."""

    def __init__(self, answers):
        self.answers = list(answers)
        self.seen = []

    def with_structured_output(self, schema, include_raw=False):
        return self

    def invoke(self, messages):
        self.seen.append(" ".join(m.content for m in messages))
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer


class FakeRetriever:
    docs = [{"technique_id": "T1059.001", "name": "PowerShell"}]
    info = {"embedding_model": "fake", "attack_version": "19.2", "attack_bundle_sha256": "b" * 64,
            "docs_sha256": "d" * 64}

    def search(self, query):
        return [Result("T1059.001", "PowerShell", "T1059.001 doc", 0.1, 0, 0)]


def good(alert_id, input_tokens=1000, output_tokens=200):
    raw = AIMessage(content="", response_metadata={"model_name": MODEL_VERSION},
                    usage_metadata={"input_tokens": input_tokens, "output_tokens": output_tokens,
                                    "total_tokens": input_tokens + output_tokens,
                                    "input_token_details": {"cache_read": 100}})
    decision = L1Decision(alert_id=alert_id, summary="Hidden encoded PowerShell.", severity="high",
                          mitre_technique_id="T1059.001", mitre_technique_name="PowerShell",
                          verdict="malicious", escalate=True, escalation_reason="encoded PowerShell",
                          evidence=[{"field": "raw_log.CommandLine", "value": COMMAND}],
                          confidence=0.9, recommended_action="escalate_to_l2",
                          recommended_action_note="Check what started PowerShell.")
    return {"raw": raw, "parsed": decision, "parsing_error": None}


@pytest.fixture
def project(tmp_path, monkeypatch):
    """Labels, alert files and an empty results folder; git checks pass."""
    unified, results = tmp_path / "unified", tmp_path / "results"
    unified.mkdir()
    ids = ["sd-0001", "sd-0002", "sd-0003"]
    for alert_id in ids:
        alert = UnifiedAlert(alert_id=alert_id, timestamp="2020-09-21T19:03:43Z", source="sigma",
                             rule_name="Suspicious Encoded PowerShell", rule_severity="medium",
                             raw_log={"CommandLine": COMMAND}, meta={"dataset": "SDWIN-secret"})
        (unified / f"{alert_id}.json").write_text(alert.model_dump_json(), encoding="utf-8")
    labels = tmp_path / "labels.csv"
    labels.write_text("alert_id,true_verdict,should_escalate,true_technique,expected_severity,"
                      "source_dataset,synthetic,notes\n"
                      + "".join(f"{a},benign,no,T9999,low,SDWIN-x,false,{LABEL_SECRET}\n" for a in ids),
                      encoding="utf-8")
    monkeypatch.setattr(rp, "dirty_problem", lambda: None)
    monkeypatch.setattr(rp, "freeze_problem", lambda path, tag: None)
    monkeypatch.setattr(rp, "git", lambda *args: (0, "abc123"))
    return {"ids": ids, "labels": labels, "unified": unified, "results": results,
            "run_dir": results / "test_run"}


def run_main(project, llm, *extra):
    argv = ["--run-name", "test_run", "--labels", str(project["labels"]), "--unified", str(project["unified"]),
            "--results", str(project["results"]), "--samples", "1", "--host-context", "off", *extra]  # one v1 call per alert unless a test says otherwise
    return rp.main(argv, retriever_factory=lambda s: FakeRetriever(), llm_factory=lambda s: llm)


def records(project):
    return rp.read_records(project["run_dir"] / "decisions.jsonl")


# ---------- inputs ----------

def test_read_alert_ids_returns_only_ids(project):
    assert rp.read_alert_ids(project["labels"]) == project["ids"]


def test_labels_never_reach_the_prompt(project):
    llm = FakeLLM([good(a) for a in project["ids"]])
    assert run_main(project, llm) == 0
    assert len(llm.seen) == 3
    for prompt in llm.seen:
        assert LABEL_SECRET not in prompt and "T9999" not in prompt
        assert "SDWIN-secret" not in prompt  # meta stays hidden (rule 1)


# ---------- outputs ----------

def test_full_run_writes_decisions_config_and_summary(project):
    assert run_main(project, FakeLLM([good(a) for a in project["ids"]])) == 0
    rows = records(project)
    assert [r["alert_id"] for r in rows] == project["ids"]
    first = rows[0]
    assert L1Decision(**first["decision"]).verdict == "malicious"
    assert first["retrieved_ids"] == ["T1059.001"]
    assert first["attempts"] == 1 and first["error"] is None
    assert (first["input_tokens"], first["output_tokens"], first["cached_input_tokens"]) == (1000, 200, 100)
    assert first["cost_usd"] == pytest.approx((1000 * 0.20 + 200 * 1.20) / 1e6)  # prices in settings.yaml
    assert first["guardrail_flags"] == first["decision"]["guardrail_flags"]

    config = json.loads((project["run_dir"] / "config.json").read_text(encoding="utf-8"))
    assert config["commit"] == "abc123" and config["labels_tag"] == "labels-v1"
    assert config["model_versions_returned"] == [MODEL_VERSION]
    assert config["prompt_version"] and len(config["prompt_sha256"]) == 64
    assert config["attack_bundle_sha256"] == "b" * 64 and len(config["labels_sha256"]) == 64

    summary = (project["run_dir"] / "summary.txt").read_text(encoding="utf-8")
    assert "Alerts processed:   3" in summary and "Failures:           0" in summary


def test_slim_csv_has_decisions_but_no_raw_values(project):
    assert run_main(project, FakeLLM([good(a) for a in project["ids"]])) == 0
    lines = (project["run_dir"] / "decisions_slim.csv").read_text(encoding="utf-8").splitlines()
    assert lines[0] == ",".join(rp.SLIM_COLUMNS)
    assert lines[1].startswith("sd-0001,malicious,True,T1059.001,high,0.9,escalate_to_l2,,T1059.001,1,1000,200,")
    assert len(lines) == 4
    # free text (summary, reason, action note) can quote raw values, so it stays out (D24, D30)
    for raw in (COMMAND, "SQBFAFgA", "Hidden encoded PowerShell", "encoded PowerShell",
                "Check what started PowerShell"):
        assert raw not in "\n".join(lines)


def test_slim_error_keeps_only_the_error_kind(project):
    llm = FakeLLM([RuntimeError(f"failed on {COMMAND}")] * 2)
    assert run_main(project, llm, "--limit", "1") == 0
    lines = (project["run_dir"] / "decisions_slim.csv").read_text(encoding="utf-8").splitlines()
    assert lines[1].endswith(",RuntimeError")
    assert "SQBFAFgA" not in "\n".join(lines)


def test_limit_processes_only_n_alerts(project):
    assert run_main(project, FakeLLM([good(a) for a in project["ids"]]), "--limit", "2") == 0
    assert [r["alert_id"] for r in records(project)] == ["sd-0001", "sd-0002"]


def test_agent_failure_is_saved_as_uncertain_and_escalated(project):
    llm = FakeLLM([RuntimeError("boom"), RuntimeError("boom again")])
    assert run_main(project, llm, "--limit", "1") == 0
    row = records(project)[0]
    assert row["decision"]["verdict"] == "uncertain" and row["decision"]["escalate"] is True
    assert row["error"] and row["attempts"] == 2
    assert "agent_failure" in row["guardrail_flags"]
    assert "Failures:           1" in (project["run_dir"] / "summary.txt").read_text(encoding="utf-8")


# ---------- safety ----------

def test_refuses_to_overwrite_an_existing_run(project, capsys):
    project["run_dir"].mkdir(parents=True)
    assert run_main(project, FakeLLM([])) == 1
    assert "already exists" in capsys.readouterr().out


def test_refuses_dirty_working_tree(project, monkeypatch, capsys):
    monkeypatch.setattr(rp, "dirty_problem", lambda: "uncommitted changes:\n   M src/x.py")
    assert run_main(project, FakeLLM([])) == 1
    assert "not clean" in capsys.readouterr().out
    assert not project["run_dir"].exists()


def test_dirty_check_ignores_only_new_run_outputs(monkeypatch):
    monkeypatch.setattr(rp, "git", lambda *args: (0, "?? eval/results/smoke_runner/"))
    assert rp.dirty_problem() is None
    monkeypatch.setattr(rp, "git", lambda *args: (0, "?? eval/results/x/\n M scripts/run_pipeline.py"))
    assert "run_pipeline.py" in rp.dirty_problem()
    monkeypatch.setattr(rp, "git", lambda *args: (0, " M eval/results/retrieval_v1.txt"))
    assert rp.dirty_problem() is not None  # a changed committed result is not allowed


def test_refuses_labels_that_are_not_frozen(project, monkeypatch, capsys):
    monkeypatch.setattr(rp, "freeze_problem", lambda path, tag: f"labels changed since the tag {tag}")
    assert run_main(project, FakeLLM([])) == 1
    assert "not frozen" in capsys.readouterr().out


def test_resume_processes_only_missing_alerts(project):
    assert run_main(project, FakeLLM([good("sd-0001")]), "--limit", "1") == 0
    llm = FakeLLM([good("sd-0002"), good("sd-0003")])
    assert run_main(project, llm, "--resume") == 0
    assert len(llm.seen) == 2
    assert [r["alert_id"] for r in records(project)] == project["ids"]
    config = json.loads((project["run_dir"] / "config.json").read_text(encoding="utf-8"))
    assert len(config["resumed_at_utc"]) == 1
    assert "Alerts processed:   3" in (project["run_dir"] / "summary.txt").read_text(encoding="utf-8")


def test_resume_refuses_changed_code(project, monkeypatch, capsys):
    assert run_main(project, FakeLLM([good("sd-0001")]), "--limit", "1") == 0
    monkeypatch.setattr(rp, "git", lambda *args: (0, "def456"))
    assert run_main(project, FakeLLM([]), "--resume") == 1
    assert "commit" in capsys.readouterr().out
    assert len(records(project)) == 1


def test_stops_when_total_cost_passes_the_limit(project, capsys):
    # each answer costs (1e6 * 0.20 + 0) / 1e6 = 0.20 USD with the settings.yaml prices
    llm = FakeLLM([good(a, input_tokens=1_000_000, output_tokens=0) for a in project["ids"]])
    assert run_main(project, llm, "--max-cost-usd", "0.30") == 3
    assert len(records(project)) == 2  # the alert that passed the limit is still saved
    out = capsys.readouterr().out
    assert "STOPPED" in out
    assert "STOPPED" in (project["run_dir"] / "summary.txt").read_text(encoding="utf-8")


def test_api_key_is_never_printed_or_saved(project, monkeypatch, capsys):
    key = "sk-proj-THISISAFAKEKEY1234567890"
    monkeypatch.setenv("OPENAI_API_KEY", key)
    llm = FakeLLM([RuntimeError(f"401 Incorrect API key provided: {key}")] * 2)
    assert run_main(project, llm, "--limit", "1") == 0
    saved = (project["run_dir"] / "decisions.jsonl").read_text(encoding="utf-8")
    assert key not in saved and "<OPENAI_API_KEY>" in saved
    assert key not in capsys.readouterr().out


@pytest.mark.parametrize("name", ["ABUSEIPDB_API_KEY", "VT_API_KEY"])
def test_redact_masks_tool_keys(monkeypatch, name):
    key = "0123456789abcdef" * 4                 # tool keys are hex, no sk- prefix
    monkeypatch.setenv(name, key)
    assert rp.redact(f"request failed with key {key}") == f"request failed with key <{name}>"


def test_redact_keeps_hashes():
    """A SHA-256 looks like a VirusTotal key but is evidence, not a secret."""
    sha256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
    assert rp.redact(f"hash {sha256}") == f"hash {sha256}"


def test_redact_masks_key_like_strings_without_env():
    assert rp.redact("bad key sk-proj-abc*****wxyz here") == "bad key <api-key> here"
    assert rp.redact(None) is None


# ---------- request limits (D29) ----------

def test_config_records_request_limits_and_resume_checks_them(project, capsys):
    from src.config import load_settings

    llm_settings = load_settings().llm
    assert run_main(project, FakeLLM([good("sd-0001")]), "--limit", "1") == 0
    config_path = project["run_dir"] / "config.json"
    config = json.loads(config_path.read_text(encoding="utf-8"))
    assert (config["max_output_tokens"], config["timeout_s"], config["max_retries"]) == (
        llm_settings.max_output_tokens, llm_settings.timeout_s, llm_settings.max_retries)

    config["max_output_tokens"] = llm_settings.max_output_tokens + 1  # the run started with another cap
    config_path.write_text(json.dumps(config), encoding="utf-8")
    assert run_main(project, FakeLLM([]), "--resume") == 1
    assert "max_output_tokens" in capsys.readouterr().out


def test_summary_says_cost_is_a_lower_bound_when_usage_is_missing(project):
    llm = FakeLLM([TimeoutError("request timed out"), good("sd-0001")])
    assert run_main(project, llm, "--limit", "1") == 0
    row = records(project)[0]
    assert row["calls"][0]["usage_reported"] is False
    summary = (project["run_dir"] / "summary.txt").read_text(encoding="utf-8")
    assert "lower bound: 1 failed call(s) without usage" in summary


def test_summary_has_no_lower_bound_note_when_usage_is_complete(project):
    assert run_main(project, FakeLLM([good("sd-0001")]), "--limit", "1") == 0
    assert "lower bound" not in (project["run_dir"] / "summary.txt").read_text(encoding="utf-8")


# ---------- prompt and schema hash (D30) ----------

def test_config_hashes_prompt_text_and_schema(project, monkeypatch):
    from src.agents.prompts import SYSTEM_L1, USER_TEMPLATE
    from src.schema import SCHEMA_VERSION

    assert run_main(project, FakeLLM([good("sd-0001")]), "--limit", "1") == 0
    config = json.loads((project["run_dir"] / "config.json").read_text(encoding="utf-8"))
    text_only = hashlib.sha256((SYSTEM_L1 + "\n" + USER_TEMPLATE).encode("utf-8")).hexdigest()
    assert config["prompt_text_sha256"] == text_only          # same definition as before l1_v3
    assert config["prompt_sha256"] != text_only               # now also covers the schema
    assert config["schema_version"] == SCHEMA_VERSION

    before = rp.prompt_sha256()
    monkeypatch.setattr(rp, "schema_json", lambda: '{"changed": true}')
    assert rp.prompt_sha256() != before                       # a schema change changes the hash
    assert rp.prompt_text_sha256() == text_only               # the text hash does not


def test_labels_tag_is_passed_to_the_freeze_check_and_saved(project, monkeypatch):
    seen = []
    monkeypatch.setattr(rp, "freeze_problem", lambda path, tag: seen.append(tag))
    assert run_main(project, FakeLLM([good("sd-0001")]), "--limit", "1", "--labels-tag", "labels-v2") == 0
    config = json.loads((project["run_dir"] / "config.json").read_text(encoding="utf-8"))
    assert seen == ["labels-v2"] and config["labels_tag"] == "labels-v2"


def test_top_k_override_reaches_retriever_and_config(project):
    seen = []
    argv = ["--run-name", "test_run", "--labels", str(project["labels"]), "--unified", str(project["unified"]),
            "--results", str(project["results"]), "--limit", "1", "--top-k", "10", "--samples", "1"]
    llm = FakeLLM([good("sd-0001")])
    assert rp.main(argv, retriever_factory=lambda s: seen.append(s.retrieval.top_k) or FakeRetriever(),
                   llm_factory=lambda s: llm) == 0
    config = json.loads((project["run_dir"] / "config.json").read_text(encoding="utf-8"))
    assert seen == [10] and config["top_k"] == 10


def test_samples_combines_triage_calls_and_is_recorded(project):
    llm = FakeLLM([good("sd-0001"), good("sd-0001"), good("sd-0001")])
    assert run_main(project, llm, "--limit", "1", "--samples", "3") == 0
    rec = records(project)[0]
    assert len(rec["samples"]) == 3 and rec["attempts"] == 3 and rec["decision"]["escalate"] is True
    config = json.loads((project["run_dir"] / "config.json").read_text(encoding="utf-8"))
    assert config["samples"] == 3


def test_resume_of_a_run_without_samples_key_is_allowed():
    saved = {k: None for k in rp.SAME_ON_RESUME if k != "samples"}
    assert rp.resume_problem(saved, {**saved, "samples": 1}) is None
    assert "samples" in rp.resume_problem(saved, {**saved, "samples": 3})


def test_samples_default_comes_from_settings(project):
    from src.config import load_settings
    n = load_settings().agent.samples
    llm = FakeLLM([good("sd-0001")] * n)
    argv = ["--run-name", "test_run", "--labels", str(project["labels"]), "--unified", str(project["unified"]),
            "--results", str(project["results"]), "--limit", "1"]
    assert rp.main(argv, retriever_factory=lambda s: FakeRetriever(), llm_factory=lambda s: llm) == 0
    config = json.loads((project["run_dir"] / "config.json").read_text(encoding="utf-8"))
    assert config["samples"] == n and config["max_call_s"] == load_settings().llm.max_call_s


def test_host_context_on_shows_earlier_neighbours_but_never_leak_alerts(project):
    def put(alert_id, ts, command, meta=None):
        a = UnifiedAlert(alert_id=alert_id, timestamp=ts, source="wazuh", host="HOST-A",
                         rule_name="Suspicious Windows cmd shell execution", rule_severity="low",
                         raw_log={"CommandLine": command}, meta=meta or {})
        (project["unified"] / f"{alert_id}.json").write_text(a.model_dump_json(), encoding="utf-8")
    put("sd-0001", "2020-09-21T19:03:43Z", "cmd /c systeminfo")
    put("wz-near", "2020-09-21T19:00:00Z", "cmd /c ipconfig /all")
    put("wz-leak", "2020-09-21T19:01:00Z", r"C:\AtomicRedTeam\atomics\T1010\x.exe", {"known_leak": "path"})
    put("wz-later", "2020-09-21T19:10:00Z", "cmd /c net user")
    llm = FakeLLM([good("sd-0001")])
    assert run_main(project, llm, "--limit", "1", "--host-context", "on") == 0
    prompt = llm.seen[0]
    assert "<host_context>" in prompt and "ipconfig /all" in prompt and "minutes_before" in prompt
    assert "AtomicRedTeam" not in prompt and "net user" not in prompt
    config = json.loads((project["run_dir"] / "config.json").read_text(encoding="utf-8"))
    assert config["prompt_version"] == "l1-prompt-v2" and config["host_context"] == "on"
    assert config["context_leak_alerts_dropped"] == 1 and config["context_alerts"] == 5
    assert config["prompt_sha256"] == rp.prompt_sha256(True) != rp.prompt_sha256()


def test_host_context_empty_is_the_v2_prompt_without_events(project):
    from src.agents.prompts import EMPTY_CONTEXT

    llm = FakeLLM([good("sd-0001")])
    assert run_main(project, llm, "--limit", "1", "--host-context", "empty") == 0
    assert EMPTY_CONTEXT in llm.seen[0]
    config = json.loads((project["run_dir"] / "config.json").read_text(encoding="utf-8"))
    assert config["prompt_version"] == "l1-prompt-v2" and config["context_alerts"] is None


def test_host_context_off_keeps_prompt_v1(project):
    llm = FakeLLM([good("sd-0001")])
    assert run_main(project, llm, "--limit", "1", "--host-context", "off") == 0
    assert "<host_context>" not in llm.seen[0]
    config = json.loads((project["run_dir"] / "config.json").read_text(encoding="utf-8"))
    assert config["prompt_version"] == "l1-prompt-v1" and config["host_context"] == "off"


def test_host_context_default_comes_from_settings(project):
    from src.config import load_settings

    mode = load_settings().agent.host_context
    llm = FakeLLM([good("sd-0001")])
    argv = ["--run-name", "test_run", "--labels", str(project["labels"]), "--unified", str(project["unified"]),
            "--results", str(project["results"]), "--limit", "1", "--samples", "1"]
    assert rp.main(argv, retriever_factory=lambda s: FakeRetriever(), llm_factory=lambda s: llm) == 0
    config = json.loads((project["run_dir"] / "config.json").read_text(encoding="utf-8"))
    assert config["host_context"] == mode
    assert config["prompt_version"] == ("l1-prompt-v1" if mode == "off" else "l1-prompt-v2")


def test_severity_rubric_is_prompt_v3_and_needs_host_context(project, capsys):
    llm = FakeLLM([good("sd-0001")])
    assert run_main(project, llm, "--limit", "1", "--host-context", "on", "--severity-rubric") == 0
    from src.agents.prompts import RULE6_RUBRIC
    assert RULE6_RUBRIC in llm.seen[0]
    config = json.loads((project["run_dir"] / "config.json").read_text(encoding="utf-8"))
    assert config["prompt_version"] == "l1-prompt-v3" and config["severity_rubric"] is True
    assert config["prompt_sha256"] == rp.prompt_sha256(True, True) != rp.prompt_sha256(True)
    other = dict(project, run_dir=project["results"] / "x")
    argv = ["--run-name", "x", "--labels", str(project["labels"]), "--unified", str(project["unified"]),
            "--results", str(project["results"]), "--samples", "1", "--host-context", "off", "--severity-rubric"]
    assert rp.main(argv, retriever_factory=lambda s: FakeRetriever(), llm_factory=lambda s: llm) == 1
    assert "REFUSED" in capsys.readouterr().out and not other["run_dir"].exists()


def test_no_procedures_switches_procedures_off(project):
    seen = []
    llm = FakeLLM([good("sd-0001")])
    argv = ["--run-name", "test_run", "--labels", str(project["labels"]), "--unified", str(project["unified"]),
            "--results", str(project["results"]), "--limit", "1", "--samples", "1", "--host-context", "off",
            "--no-procedures"]
    assert rp.main(argv, retriever_factory=lambda s: seen.append(s.retrieval.procedures) or FakeRetriever(),
                   llm_factory=lambda s: llm) == 0
    config = json.loads((project["run_dir"] / "config.json").read_text(encoding="utf-8"))
    assert seen == [False] and config["procedures"] is False and config["prompt_version"] == "l1-prompt-v1"
