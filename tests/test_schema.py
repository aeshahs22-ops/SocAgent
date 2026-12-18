import pytest
from pydantic import ValidationError

from src.schema import UnifiedAlert


def make_alert(**overrides):
    fields = {
        "alert_id": "sd-0001",
        "timestamp": "2020-09-21T19:03:43Z",
        "source": "security-datasets/sigma",
        "rule_name": "Suspicious Encoded PowerShell Command Line",
        "rule_severity": "high",
        "raw_log": {"CommandLine": "powershell.exe -nop -w hidden -enc SQBFAFgA"},
    }
    fields.update(overrides)
    return UnifiedAlert(**fields)


def test_valid_alert():
    alert = make_alert()
    assert alert.alert_id == "sd-0001"
    assert alert.timestamp.year == 2020  # string was parsed into a datetime
    assert alert.host is None
    assert alert.meta == {}


def test_bad_severity_rejected():
    with pytest.raises(ValidationError):
        make_alert(rule_severity="severe")


def test_unknown_field_rejected():
    with pytest.raises(ValidationError):
        make_alert(src_Ip="10.0.0.5")  # typo of src_ip


# ----- L1Decision -----

from src.schema import L1Decision  # noqa: E402


def make_decision(**overrides):
    fields = {
        "alert_id": "sd-0001",
        "summary": "Hidden encoded PowerShell started.",
        "severity": "high",
        "mitre_technique_id": "T1059.001",
        "mitre_technique_name": "Command and Scripting Interpreter: PowerShell",
        "verdict": "malicious",
        "escalate": True,
        "escalation_reason": "encoded hidden PowerShell is a common attacker pattern",
        "evidence": [{"field": "raw_log.CommandLine", "value": "-nop -w hidden -enc"}],
        "confidence": 0.9, "recommended_action": "escalate_to_l2",
        "recommended_action_note": "Check what started the process.",
    }
    fields.update(overrides)
    return L1Decision(**fields)


def test_valid_decision():
    d = make_decision()
    assert d.evidence[0].field == "raw_log.CommandLine"
    assert d.guardrail_flags == []


def test_bad_verdict_rejected():
    with pytest.raises(ValidationError):
        make_decision(verdict="suspicious")


def test_bad_decision_severity_rejected():
    with pytest.raises(ValidationError):
        make_decision(severity="info")


def test_unknown_decision_field_rejected():
    with pytest.raises(ValidationError):
        make_decision(risk_score=0.9)


def test_evidence_needs_field_and_value():
    with pytest.raises(ValidationError):
        make_decision(evidence=[{"value": "-enc"}])


# ----- l1-decision-v2 fields (D30) -----

@pytest.mark.parametrize("bad", [-0.1, 1.1])
def test_confidence_must_be_between_0_and_1(bad):
    with pytest.raises(ValidationError):
        make_decision(confidence=bad)


def test_recommended_action_is_a_fixed_set():
    for action in ("close", "escalate_to_l2", "investigate_manually"):
        assert make_decision(recommended_action=action).recommended_action == action
    with pytest.raises(ValidationError):
        make_decision(recommended_action="isolate_host")  # never a response action (rule 5)


def test_new_fields_are_required():
    for name in ("confidence", "recommended_action", "recommended_action_note"):
        fields = make_decision().model_dump()
        fields.pop(name)
        with pytest.raises(ValidationError):
            L1Decision(**fields)
