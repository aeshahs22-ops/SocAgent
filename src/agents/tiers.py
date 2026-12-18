"""Triage tiers for system-final-v2: urgent / review later / closed (D78). Code only, no LLM call.

Checked in this order, so a reason for urgent always wins over a close:
1. urgent: L1 verdict malicious; L1 or rule severity high or critical; a prompt tag in the data; a
   discovery burst; an agent failure in L1 or L2.
2. closed: L1 closed the alert (benign and not escalated), or L2 recommended close after the v2
   close checks ran and passed (close_checks.py; a report without them can never close).
3. review later: everything else, including an escalated alert with no L2 report.

The tier decides what the analyst sees first. Like everything in this repo it is a recommendation:
nothing closes an alert on a real system (rule 5).
"""
URGENT = "urgent"
REVIEW_LATER = "review_later"
CLOSED = "closed"

PROMPT_TAG_FLAGS = ("prompt_tag_in_alert", "prompt_tag_in_context", "prompt_tag_in_data")


def urgent_reasons(alert, decision, report, in_burst):
    flags = set(decision.guardrail_flags) | set(report.flags if report else [])
    reasons = []
    if decision.verdict == "malicious":
        reasons.append("l1_malicious")
    if decision.severity in ("high", "critical"):
        reasons.append("l1_high_severity")
    if alert.rule_severity in ("high", "critical"):
        reasons.append("rule_high_severity")
    if flags.intersection(PROMPT_TAG_FLAGS):
        reasons.append("prompt_tag")
    if in_burst or "discovery_burst" in flags:
        reasons.append("discovery_burst")
    if "agent_failure" in flags:
        reasons.append("agent_failure")
    return reasons


def assign_tier(alert, decision, report, in_burst):
    """(tier, reasons) for one alert.

    decision: its L1Decision. report: its L2Report, or None if L2 did not run on it.
    in_burst: whether it is in src.agents.correlation.discovery_bursts. Required, because the final
    L1 does not apply the burst rule itself, so the flag alone would miss bursts.
    """
    if decision.alert_id != alert.alert_id or (report is not None and report.alert_id != alert.alert_id):
        raise ValueError(f"decision or report does not belong to alert {alert.alert_id}")
    reasons = urgent_reasons(alert, decision, report, in_burst)
    if reasons:
        return URGENT, reasons
    if not decision.escalate and decision.verdict == "benign":
        return CLOSED, ["l1_closed"]
    if report is not None and report.baseline_checked and report.recommendation == "close":
        return CLOSED, ["l2_close_passed_checks"]
    return REVIEW_LATER, ["escalated"]
