"""Process rule for system-final-v2.1 (D87): an alert with a process command line is never closed by
L1 alone. Code only, no LLM call.

It runs after L1's final decision (after self-consistency), as a separate step like the burst rule
(correlation.apply_burst), so S1's L1 and guardrails stay as frozen in system-final-v1. If the alert
has a command line and L1 did not escalate it, the decision is escalated, so only L2 can close it,
with baseline evidence and the close checks (D78, D86).

Like a guardrail it can only make a decision safer (rule 3): it never de-escalates and never changes
the verdict, severity or technique. Only raw_log.CommandLine is read (the same field as the baseline
and the burst rule), never meta and never labels.
"""
from src.agents.correlation import alert_command_line

FLAG = "process_needs_l2"


def has_process_command_line(alert):
    return bool(alert_command_line(alert).strip())


def apply_process_rule(decision, alert):
    """Return a copy of an L1Decision (as a dict), escalated if the alert has a process command line.

    The flag is added only when the rule changes escalate, as guardrail rules 2 and 3 do: an alert
    L1 already escalated keeps its decision unchanged.
    """
    d = dict(decision)
    d["guardrail_flags"] = list(d.get("guardrail_flags") or [])
    if d["escalate"] or not has_process_command_line(alert):
        return d
    d["escalate"] = True
    d["guardrail_flags"].append(FLAG)
    note = f"process rule: {FLAG}"
    reason = d.get("escalation_reason")
    d["escalation_reason"] = f"{reason} ({note})" if reason else note
    if d.get("recommended_action") == "close":  # same as guardrail rule 7
        d["recommended_action"] = "escalate_to_l2"
    return d
