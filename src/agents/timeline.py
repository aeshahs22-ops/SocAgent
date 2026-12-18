"""Alerts on the same host near an alert, built by code (L2 timeline D39; L1 host context D70).

build_timeline(alert, all_alerts, window_minutes, max_events, command_chars, trailing=False):
- trailing=False (L2): other alerts within +/- window_minutes.
- trailing=True (L1): only alerts at or before the alert's time, within window_minutes; an L1
  analyst triages an alert when it arrives and cannot see later alerts.
If there are more than max_events other alerts, the closest in time are kept. Events are
returned oldest first, with the alert itself marked current=True.

Only alert_id, timestamp, host, rule_name, rule_severity and raw_log Image/CommandLine are
read: never meta, never labels.
"""
from datetime import timedelta

from src.schema import TimelineEvent


def short_host(host):
    """'WORKSTATION5.theshire.local' and 'workstation5' are the same host in our data."""
    return host.strip().split(".")[0].casefold() if host and host.strip() else None


def cut(value, max_chars):
    if value is None:
        return None
    value = str(value)
    return value if len(value) <= max_chars else value[:max_chars] + f" ... [truncated {len(value) - max_chars} chars]"


def timeline_event(alert, current, command_chars):
    return TimelineEvent(timestamp=alert.timestamp, alert_id=alert.alert_id, rule_name=alert.rule_name,
                         rule_severity=alert.rule_severity, image=cut(alert.raw_log.get("Image"), command_chars),
                         command_line=cut(alert.raw_log.get("CommandLine"), command_chars),
                         current=current)


def build_timeline(alert, all_alerts, window_minutes, max_events, command_chars, trailing=False):
    """(events, summary); see the module docstring."""
    window = timedelta(minutes=window_minutes)
    me = timeline_event(alert, True, command_chars)
    host = short_host(alert.host)
    if host is None:
        return [me], "No timeline: the alert has no host name."

    def near(other):
        delta = other.timestamp - alert.timestamp
        return -window <= delta <= (timedelta(0) if trailing else window)

    others = [a for a in all_alerts
              if a.alert_id != alert.alert_id and short_host(a.host) == host and near(a)]
    others.sort(key=lambda a: (abs(a.timestamp - alert.timestamp), a.alert_id))
    shown = others[:max_events]
    events = [me] + [timeline_event(a, False, command_chars) for a in shown]
    events.sort(key=lambda e: (e.timestamp, e.alert_id))

    span = f"in the {window_minutes} minutes before this alert" if trailing else f"within +/-{window_minutes} minutes"
    where = f"on host {alert.host} {span}"
    if not others:
        summary = f"No other alerts {where}."
    elif len(shown) == len(others):
        summary = f"{len(others)} other alert(s) {where}; all are shown."
    else:
        summary = (f"{len(others)} other alerts {where}; the {len(shown)} closest in time are shown "
                   f"and {len(others) - len(shown)} are left out.")
    return events, summary
