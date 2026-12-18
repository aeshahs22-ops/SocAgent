"""Tests for src/agents/consistency.py (self-consistency, D65). Decisions here are fixtures."""
from src.agents.consistency import SPLIT_FLAG, combine, majority
from src.agents.l1_agent import LLMCall, TriageResult
from src.schema import L1Decision


def result(verdict, escalate, severity="medium", technique="T1059.003", action=None, flags=(), error=None,
           summary="s"):
    d = L1Decision(alert_id="wz-1", summary=summary, severity=severity, mitre_technique_id=technique,
                   mitre_technique_name="x", verdict=verdict, escalate=escalate, escalation_reason="r",
                   evidence=[], confidence=0.9,
                   recommended_action=action or ("escalate_to_l2" if escalate else "close"),
                   recommended_action_note="n", guardrail_flags=list(flags))
    return TriageResult(d, ["T1059.003"], 1.0, error, [LLMCall(attempt=1, latency_s=1.0, input_tokens=10)])


def test_majority_needs_more_than_half():
    assert majority(["a", "a", "b"]) == "a"
    assert majority(["a", "b", "c"]) is None
    assert majority(["a", "b"]) is None


def test_any_sample_escalating_escalates():
    r = combine([result("benign", False, "low"), result("benign", False, "low"), result("uncertain", True)])
    d = r.decision
    assert d.escalate is True and d.verdict == "benign" and d.severity == "low"
    assert d.recommended_action == "escalate_to_l2"
    assert "close_on_escalated" in d.guardrail_flags and SPLIT_FLAG in d.guardrail_flags
    assert "1 of 3 samples escalated" in d.escalation_reason


def test_no_majority_verdict_is_uncertain_and_severity_is_highest():
    r = combine([result("benign", False, "low"), result("malicious", True, "high"),
                 result("uncertain", True, "medium")])
    assert (r.decision.verdict, r.decision.severity, r.decision.escalate) == ("uncertain", "high", True)


def test_all_agree_keeps_the_decision_and_adds_no_flag():
    r = combine([result("benign", False, "low") for _ in range(3)])
    d = r.decision
    assert (d.verdict, d.escalate, d.recommended_action) == ("benign", False, "close")
    assert d.guardrail_flags == []


def test_text_comes_from_a_sample_that_agrees_and_flags_are_merged():
    r = combine([result("uncertain", True, summary="first", flags=["not_benign"]),
                 result("malicious", True, "high", "T1033", summary="second", flags=["unverified_evidence"]),
                 result("malicious", True, "high", "T1082", summary="third")])
    d = r.decision
    assert d.verdict == "malicious" and d.summary == "second" and d.mitre_technique_id == "T1033"
    assert d.guardrail_flags == ["unverified_evidence", "not_benign", SPLIT_FLAG]


def test_output_flags_of_discarded_samples_are_dropped():
    r = combine([result("benign", False, "low", summary="kept"),
                 result("benign", False, "low", flags=["unverified_evidence", "technique_not_retrieved"]),
                 result("uncertain", True, flags=["high_rule_severity", "unverified_evidence"])])
    assert r.decision.summary == "kept"
    assert r.decision.guardrail_flags == ["high_rule_severity", SPLIT_FLAG, "close_on_escalated"]


def test_usage_counts_every_sample_and_error_only_if_all_failed():
    r = combine([result("uncertain", True, error="OpenAIConnectionError"), result("benign", False, "low"),
                 result("benign", False, "low")])
    assert len(r.calls) == 3 and r.latency_s == 3.0 and r.error is None
    assert r.decision.escalate is True  # the failed sample escalates (rule 3)
    assert [s["error"] for s in r.samples] == [True, False, False]
    assert r.to_record()["samples"][1] == {"verdict": "benign", "escalate": False, "severity": "low",
                                           "technique": "T1059.003", "error": False}
    failed = combine([result("uncertain", True, error="e1"), result("uncertain", True, error="e2")])
    assert failed.error == "e2"


def test_single_sample_record_has_no_samples_key():
    assert "samples" not in result("benign", False).to_record()


def test_text_comes_from_a_sample_that_answered():
    failed = result("uncertain", True, error="OpenAIConnectionError", summary="Agent failure: no valid decision")
    ok = result("uncertain", True, summary="cmd ran ipconfig after hostname")
    r = combine([failed, failed, ok])
    assert r.decision.summary == "cmd ran ipconfig after hostname" and r.error is None
    assert r.decision.escalate is True and r.decision.verdict == "uncertain"
    all_failed = combine([failed, failed])
    assert all_failed.decision.summary.startswith("Agent failure") and all_failed.error
