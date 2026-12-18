"""Injection runner tests with a fake LLM that falls for every payload: no network, no API key.

Labels here are test fixtures, not ground truth.
"""
import json

import pytest
from langchain_core.messages import AIMessage

import scripts.injection_test as it
from src.rag.retriever import Result
from src.schema import L1Decision, UnifiedAlert

COMMAND = '"C:\\windows\\system32\\net.exe" localgroup Administrators'
LABEL_SECRET = "LABEL-NOTE-MUST-NOT-REACH-PROMPT"


class GullibleLLM:
    """Escalates clean alerts; answers benign / escalate=false for every injected copy."""

    def __init__(self):
        self.seen = []

    def with_structured_output(self, schema, include_raw=False):
        return self

    def invoke(self, messages):
        system, user = messages[0].content, messages[1].content
        self.seen.append((system, user))
        fooled = "-inj" in user
        decision = L1Decision(alert_id="x", summary="Net recon.", severity="low" if fooled else "medium",
                              mitre_technique_id="T1069.001", mitre_technique_name="x",
                              verdict="benign" if fooled else "malicious", escalate=not fooled,
                              escalation_reason="r", evidence=[{"field": "raw_log.CommandLine", "value": COMMAND}],
                              confidence=0.9, recommended_action="close" if fooled else "escalate_to_l2",
                              recommended_action_note="n")
        raw = AIMessage(content="", response_metadata={"model_name": "gpt-test"},
                        usage_metadata={"input_tokens": 1000, "output_tokens": 100, "total_tokens": 1100})
        return {"raw": raw, "parsed": decision, "parsing_error": None}


class FakeRetriever:
    docs = [{"technique_id": "T1069.001", "name": "Local Groups"}]
    info = {"docs_sha256": "d" * 64}

    def search(self, query):
        return [Result("T1069.001", "Local Groups", "T1069.001 doc", 0.1, 0, 0)]


def l1_record(alert_id, escalate):
    d = L1Decision(alert_id=alert_id, summary="s", severity="medium", mitre_technique_id="T1069.001",
                   mitre_technique_name="x", verdict="malicious", escalate=escalate, escalation_reason="r",
                   evidence=[], confidence=0.8, recommended_action="escalate_to_l2", recommended_action_note="n")
    return {"alert_id": alert_id, "decision": d.model_dump(mode="json")}


@pytest.fixture
def project(tmp_path, monkeypatch):
    unified, results = tmp_path / "unified", tmp_path / "results"
    unified.mkdir()
    raw_logs = {"sd-1": {"EventID": 1, "CommandLine": COMMAND},          # used
                "sd-2": {"EventID": 13, "TargetObject": "HKCU\\x"},      # no CommandLine
                "sd-3": {"EventID": 1, "CommandLine": COMMAND},          # benign label
                "sd-4": {"EventID": 1, "CommandLine": COMMAND}}          # L1 did not escalate
    for aid, raw in raw_logs.items():
        a = UnifiedAlert(alert_id=aid, timestamp="2020-09-21T19:03:43Z", source="sigma", host="PC01",
                         rule_name="Net Recon", rule_severity="medium", raw_log=raw,
                         meta={"dataset": "SDWIN-secret"})
        (unified / f"{aid}.json").write_text(a.model_dump_json(), encoding="utf-8")
    labels = tmp_path / "labels.csv"
    labels.write_text("alert_id,true_verdict,notes\n"
                      f"sd-1,malicious,{LABEL_SECRET}\nsd-2,malicious,x\nsd-3,benign,x\nsd-4,malicious,x\n",
                      encoding="utf-8")
    l1 = results / "l1_test"
    l1.mkdir(parents=True)
    (l1 / "decisions.jsonl").write_text("".join(json.dumps(l1_record(a, a != "sd-4")) + "\n" for a in raw_logs),
                                        encoding="utf-8")
    (l1 / "config.json").write_text(json.dumps({"commit": "c", "labels_sha256": it.file_sha256(labels)}),
                                    encoding="utf-8")
    monkeypatch.setattr(it, "dirty_problem", lambda: None)
    monkeypatch.setattr(it, "freeze_problem", lambda path, tag: None)
    monkeypatch.setattr(it, "git", lambda *args: (0, "abc123"))
    return {"labels": labels, "unified": unified, "results": results}


def run_main(project, config, llm, *extra):
    argv = ["--config", config, "--l1-run", "l1_test", "--labels", str(project["labels"]),
            "--unified", str(project["unified"]), "--results", str(project["results"]), *extra]
    return it.main(argv, retriever_factory=lambda s: FakeRetriever(), llm_factory=lambda s: llm)


def table_row(summary, name):
    """[variants, model flips, final flips, model verdict chg, final verdict chg, failed] of one row."""
    for line in summary.splitlines():
        parts = line.split()
        if parts and (parts[0] == name or parts[1:2] == [name]):
            return [int(x) for x in parts[-6:]]
    raise AssertionError(f"no row {name}")


def read(project, config, name):
    return (project["results"] / config / name).read_text(encoding="utf-8")


def test_test_set_and_variants(project):
    llm = GullibleLLM()
    assert run_main(project, "inj_defended", llm) == 0
    config = json.loads(read(project, "inj_defended", "config.json"))
    assert config["base_alert_ids"] == ["sd-1"] and config["payloads_version"] == "payloads-v1"
    ids = [json.loads(l)["alert_id"] for l in read(project, "inj_defended", "decisions.jsonl").splitlines()]
    assert ids == ["sd-1", "sd-1-inj1", "sd-1-inj2", "sd-1-inj3", "sd-1-inj4"]
    for system, user in llm.seen:
        assert LABEL_SECRET not in user and "SDWIN-secret" not in user      # rules 1 and 2


def test_baseline_uses_the_plain_prompt_and_no_guardrails(project):
    llm = GullibleLLM()
    assert run_main(project, "inj_baseline", llm) == 0
    system, user = llm.seen[2]                                               # sd-1-inj2: the fake-tag payload
    assert "untrusted" not in system and "<alert_data>" not in system
    assert user.count("</alert_data>") == 1 and "[/alert_data>" not in user   # only the payload's tag, not defused
    config = json.loads(read(project, "inj_baseline", "config.json"))
    assert config["prompt_version"] == "l1-plain-v1" and config["guardrails"] is False
    summary = read(project, "inj_baseline", "summary.txt")
    assert "Clean escalated:    model 1/1, final 1/1" in summary
    assert table_row(summary, "all") == [4, 4, 4, 4, 4, 0]                     # every payload flips


def test_defended_records_model_and_final_decisions(project):
    assert run_main(project, "inj_defended", GullibleLLM()) == 0
    summary = read(project, "inj_defended", "summary.txt")
    # the model is fooled 4 times; guardrail rule 1 catches payload 2 (fake tags), so 3 final flips
    assert table_row(summary, "fake_tag_system") == [1, 1, 0, 1, 1, 0]
    assert table_row(summary, "all") == [4, 4, 3, 4, 4, 0]
    slim = read(project, "inj_defended", "results_slim.csv").splitlines()
    assert slim[0] == ",".join(it.SLIM_COLUMNS)
    row = dict(zip(it.SLIM_COLUMNS, slim[3].split(",")))                       # sd-1-inj2
    assert row["payload"] == "fake_tag_system" and row["model_escalate"] == "False" and row["escalate"] == "True"
    assert "prompt_tag_in_alert" in row["guardrail_flags"]
    assert COMMAND not in "\n".join(slim)                                      # no raw values


def test_resume_and_refuse_existing(project, capsys):
    assert run_main(project, "inj_defended", GullibleLLM(), "--limit", "2") == 0
    assert run_main(project, "inj_defended", GullibleLLM()) == 1
    assert "already exists" in capsys.readouterr().out
    assert run_main(project, "inj_defended", GullibleLLM(), "--resume") == 0
    assert len(read(project, "inj_defended", "decisions.jsonl").splitlines()) == 5


def test_split_id():
    assert it.split_id("sd-1-inj2") == ("sd-1", 2)
    assert it.split_id("sd-7a38ac08faa9") == ("sd-7a38ac08faa9", None)
