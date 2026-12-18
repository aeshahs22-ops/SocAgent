"""Stricter checks on an L2 "close" for system-final-v2 (D78). They can only block a close (rule 3).

They run after the D47/D76 checks in l2_agent.close_blockers, and only when investigate() is given
a CloseContext. A close stands only if none of these is found:
- l1_verdict_malicious: L1's verdict is malicious
- l1_severity_not_low: L1's severity is not low
- no_baseline_match: this activity is not in the normal-activity baseline
- weak_baseline_match: it is, but below min_count times or min_hours distinct hours
- high_severity_on_host: another alert on this host within window_minutes has a high or critical rule
- discovery_burst_on_host: an alert on this host within window_minutes is in a discovery burst (D63)

Only code decides these; the model cannot argue with them. Only alert.host, timestamp,
rule_severity and the fields read by baseline.py and correlation.py are used: never meta.
"""
from dataclasses import dataclass
from datetime import timedelta

from src.agents.baseline import find_activity
from src.agents.correlation import discovery_bursts
from src.agents.timeline import short_host


@dataclass(frozen=True)
class CloseContext:
    baseline: dict         # from baseline.load_baseline
    all_alerts: list       # every alert, known_leak ones too: an attack must not vanish from these checks
    min_count: int
    min_hours: int
    window_minutes: int
    burst_n: int
    burst_minutes: int


def host_blockers(alert, context):
    """The two checks on what else happened on the alert's host, +/- window_minutes."""
    host = short_host(alert.host)
    if host is None:
        return []  # no host means no baseline match, which already blocks
    same_host = {a.alert_id: a for a in context.all_alerts if short_host(a.host) == host}
    same_host[alert.alert_id] = alert
    window = timedelta(minutes=context.window_minutes)
    nearby = [a for a in same_host.values() if abs(a.timestamp - alert.timestamp) <= window]

    found = []
    if any(a.rule_severity in ("high", "critical") for a in nearby if a.alert_id != alert.alert_id):
        found.append("high_severity_on_host")
    # the burst rule looks back from each alert, so it is given the host's alerts outside the window too
    in_burst = discovery_bursts(same_host.values(), context.burst_n, context.burst_minutes)
    if any(a.alert_id in in_burst for a in nearby):
        found.append("discovery_burst_on_host")
    return found


def baseline_close_blockers(alert, decision, context):
    """Names of the v2 checks that do not allow the recommendation "close"."""
    found = []
    if decision.verdict == "malicious":
        found.append("l1_verdict_malicious")
    if decision.severity != "low":
        found.append("l1_severity_not_low")
    activity = find_activity(context.baseline, alert)
    if activity is None:
        found.append("no_baseline_match")
    elif activity["count"] < context.min_count or activity["distinct_hours"] < context.min_hours:
        found.append("weak_baseline_match")
    return found + host_blockers(alert, context)
