"""Tier mapping tests (D78) with hand-made objects: no network, no API key, no data/."""
from datetime import datetime, timezone

import pytest

from src.agents.tiers import CLOSED, REVIEW_LATER, URGENT, assign_tier
from src.schema import L1Decision, L2Report, UnifiedAlert

T0 = datetime(2026, 11, 3, 9, 0, tzinfo=timezone.utc)


def make_alert(rule_severity="low", alert_id="wz-1"):
    return UnifiedAlert(alert_id=alert_id, timestamp=T0, source="wazuh", host="PC1", rule_name="r",
                        rule_severity=rule_severity, raw_log={})


def make_decision(verdict="uncertain", severity="low", escalate=True, flags=(), alert_id="wz-1"):
    return L1Decision(alert_id=alert_id, summary="s", severity=severity, mitre_technique_id="unknown",
                      mitre_technique_name="unknown", verdict=verdict, escalate=escalate, escalation_reason="r",
                      evidence=[], confidence=0.5, recommended_action="escalate_to_l2",
                      recommended_action_note="n", guardrail_flags=list(flags))


def make_report(recommendation="close", baseline_checked=True, flags=(), alert_id="wz-1"):
    return L2Report(alert_id=alert_id, timeline=[], timeline_summary="t", evidence=[], enrichment_summary="e",
                    hypothesis="h", confidence="high", next_checks=[], limitations="l", flags=list(flags),
                    model_recommendation="close", recommendation=recommendation, baseline_checked=baseline_checked)


def tier(alert=None, decision=None, report=None, in_burst=False):
    return assign_tier(alert or make_alert(), decision or make_decision(), report, in_burst)


# ---------- urgent ----------

@pytest.mark.parametrize("kwargs, reason", [
    ({"decision": make_decision(verdict="malicious")}, "l1_malicious"),
    ({"decision": make_decision(severity="high")}, "l1_high_severity"),
    ({"decision": make_decision(severity="critical")}, "l1_high_severity"),
    ({"alert": make_alert(rule_severity="high")}, "rule_high_severity"),
    ({"alert": make_alert(rule_severity="critical")}, "rule_high_severity"),
    ({"decision": make_decision(flags=["prompt_tag_in_alert"])}, "prompt_tag"),
    ({"decision": make_decision(flags=["prompt_tag_in_context"])}, "prompt_tag"),
    ({"report": make_report("escalate_to_analyst", flags=["prompt_tag_in_data"])}, "prompt_tag"),
    ({"in_burst": True}, "discovery_burst"),
    ({"decision": make_decision(flags=["discovery_burst"])}, "discovery_burst"),
    ({"decision": make_decision(flags=["agent_failure"])}, "agent_failure"),
    ({"report": make_report("escalate_to_analyst", flags=["agent_failure"])}, "agent_failure"),
])
def test_each_urgent_rule(kwargs, reason):
    result, reasons = tier(**kwargs)
    assert result == URGENT
    assert reason in reasons


@pytest.mark.parametrize("kwargs", [
    {"decision": make_decision(verdict="malicious")},
    {"decision": make_decision(severity="high")},
    {"alert": make_alert(rule_severity="high")},
    {"decision": make_decision(flags=["prompt_tag_in_alert"])},
    {"in_burst": True},
    {"decision": make_decision(flags=["agent_failure"])},
])
def test_urgent_wins_over_an_l2_close(kwargs):
    assert tier(report=make_report("close"), **kwargs)[0] == URGENT


def test_urgent_wins_over_an_l1_close():
    assert tier(decision=make_decision("benign", "high", escalate=False))[0] == URGENT
    assert tier(alert=make_alert("critical"), decision=make_decision("benign", escalate=False))[0] == URGENT
    assert tier(decision=make_decision("benign", escalate=False), in_burst=True)[0] == URGENT


def test_all_urgent_reasons_are_listed():
    _, reasons = tier(make_alert("high"), make_decision("malicious", "critical", flags=["agent_failure"]), in_burst=True)
    assert reasons == ["l1_malicious", "l1_high_severity", "rule_high_severity", "discovery_burst", "agent_failure"]


# ---------- closed ----------

def test_l1_closed_is_closed():
    assert tier(decision=make_decision("benign", escalate=False)) == (CLOSED, ["l1_closed"])


def test_medium_severity_l1_close_stays_closed():
    assert tier(decision=make_decision("benign", "medium", escalate=False))[0] == CLOSED


def test_l2_close_after_the_v2_checks_is_closed():
    assert tier(report=make_report("close")) == (CLOSED, ["l2_close_passed_checks"])


# ---------- review later ----------

def test_escalated_without_a_report_is_review_later():
    assert tier() == (REVIEW_LATER, ["escalated"])


def test_l2_escalate_is_review_later():
    assert tier(report=make_report("escalate_to_analyst"))[0] == REVIEW_LATER


def test_l2_close_without_the_v2_checks_is_not_closed():
    assert tier(report=make_report("close", baseline_checked=False))[0] == REVIEW_LATER


def test_old_report_without_a_recommendation_is_review_later():
    assert tier(report=make_report(None))[0] == REVIEW_LATER


def test_not_escalated_but_not_benign_is_never_closed():
    assert tier(decision=make_decision("uncertain", escalate=False))[0] == REVIEW_LATER


def test_medium_uncertain_alert_is_review_later():
    assert tier(decision=make_decision("uncertain", "medium"))[0] == REVIEW_LATER


# ---------- wrong joins ----------

def test_decision_or_report_of_another_alert_is_refused():
    with pytest.raises(ValueError):
        tier(decision=make_decision(alert_id="wz-other"))
    with pytest.raises(ValueError):
        tier(report=make_report(alert_id="wz-other"))
