"""Tests for the process rule (D87): src/agents/process_rule.py and scripts/apply_process_rule.py."""
from datetime import datetime, timezone

from scripts.apply_process_rule import apply_to_records, changed_by_verdict
from src.agents.process_rule import FLAG, apply_process_rule
from src.schema import UnifiedAlert


def alert(alert_id, command_line=None):
    raw = {"Image": "C:\\Windows\\System32\\cmd.exe"}
    if command_line is not None:
        raw["CommandLine"] = command_line
    return UnifiedAlert(alert_id=alert_id, timestamp=datetime(2026, 11, 12, 10, 0, tzinfo=timezone.utc),
                        source="wazuh", host="DESKTOP-1", rule_name="test rule", rule_severity="low", raw_log=raw)


def decision(escalate=False, verdict="benign", action="close", reason=""):
    return {"alert_id": "a", "verdict": verdict, "escalate": escalate, "severity": "low",
            "mitre_technique_id": "unknown", "recommended_action": action,
            "escalation_reason": reason, "guardrail_flags": []}


def test_a_closed_alert_with_a_command_line_is_escalated():
    d = apply_process_rule(decision(), alert("a", 'cmd.exe /c del "C:\\x"'))
    assert d["escalate"] is True
    assert d["guardrail_flags"] == [FLAG]
    assert d["recommended_action"] == "escalate_to_l2"
    assert FLAG in d["escalation_reason"]
    assert (d["verdict"], d["severity"], d["mitre_technique_id"]) == ("benign", "low", "unknown")


def test_an_alert_without_a_command_line_is_left_as_it_is():
    for a in (alert("a"), alert("a", ""), alert("a", "   ")):
        assert apply_process_rule(decision(), a) == decision()


def test_an_escalated_decision_is_never_changed_or_de_escalated():
    d = decision(escalate=True, verdict="uncertain", action="escalate_to_l2", reason="model")
    assert apply_process_rule(d, alert("a", "whoami")) == d
    assert apply_process_rule(d, alert("a")) == d


def test_the_input_decision_is_not_changed():
    d = decision()
    apply_process_rule(d, alert("a", "whoami"))
    assert d == decision()


def test_an_existing_reason_is_kept():
    d = apply_process_rule(decision(reason="note"), alert("a", "whoami"))
    assert d["escalation_reason"] == f"note (process rule: {FLAG})"


def record(alert_id, escalate):
    return {"alert_id": alert_id, "guardrail_flags": [], "cost_usd": 0.01, "decision": decision(escalate)}


def test_apply_to_records_uses_each_alert_and_keeps_the_source():
    alerts = {"cmd": alert("cmd", "whoami"), "reg": alert("reg"), "esc": alert("esc", "ipconfig")}
    records = [record("cmd", False), record("reg", False), record("esc", True)]
    new = apply_to_records(records, alerts)
    assert [r["decision"]["escalate"] for r in new] == [True, False, True]
    assert [r["guardrail_flags"] for r in new] == [[FLAG], [], []]
    assert new[0]["cost_usd"] == 0.01                     # usage and cost are copied
    assert records[0]["decision"]["escalate"] is False    # the source run is only read


def test_changed_by_verdict_counts_variants_under_their_base_label():
    alerts = {"m1": alert("m1", "whoami"), "m1-inj1": alert("m1-inj1", "whoami"), "b1": alert("b1", "hostname")}
    records = [record("m1", False), record("m1-inj1", False), record("b1", True)]
    labels = {"m1": {"true_verdict": "malicious"}, "b1": {"true_verdict": "benign"}}
    assert changed_by_verdict(records, apply_to_records(records, alerts), labels) == {"malicious": 2}
