"""Discovery-burst correlation: escalate a discovery alert when its host had a burst (D63).

Rule: an alert is in a burst when its own command line runs a discovery command and, on the
same host, at least `n` DISTINCT discovery commands ran in the `minutes` up to and including the
alert's time (trailing window: only alerts that already happened count). Every alert passed in
counts, labeled or not, as in the L2 timeline.

Like the guardrails (rule 3), the rule can only make a decision safer: it sets escalate=True and
adds the flag discovery_burst. It never closes an alert and never changes the verdict, severity
or technique. Applied after the L1 run by scripts/apply_correlation.py; no LLM call.

What counts as a discovery command (DISCOVERY_COMMANDS) was fixed from ATT&CK, not from our
alerts: the built-in Windows commands named in at least 2 procedure examples of the Windows
Discovery-tactic techniques (ATT&CK 19.2). Interpreters (cmd, powershell), Linux/macOS tools
and API names are left out. The list was written after the Wazuh alerts had been seen (D63).

Only alert.host, alert.timestamp and raw_log CommandLine are read: never meta, never labels.
"""
import re
from datetime import timedelta

# command, or "tool subcommand" for net and reg (D63)
DISCOVERY_COMMANDS = frozenset({
    "ipconfig", "netstat", "tasklist", "whoami", "systeminfo", "dir", "arp", "nbtstat", "nltest",
    "netsh", "ping", "ver", "hostname", "route", "tracert", "set", "gpresult", "time", "query",
    "net group", "net user", "net users", "net view", "net localgroup", "net start", "net use",
    "net accounts", "net time", "net share", "net config", "net session",
    "reg query",
})
SUBCOMMAND_TOOLS = {"net": "net", "net1": "net", "reg": "reg"}
# leading tokens that only start another command: cmd /c whoami -> whoami
WRAPPERS = {"cmd", "powershell", "pwsh"}
SEGMENT_SPLIT = re.compile(r"&&|\|\||[&|;]")
FLAG = "discovery_burst"


def _command_name(token):
    """'"C:\\Windows\\System32\\NET.EXE"' -> 'net'."""
    name = re.split(r"[\\/]", token.strip("\"'").lower())[-1]
    return name[:-4] if name.endswith(".exe") else name


def discovery_commands(command_line):
    """The discovery commands in one command line, normalized ('whoami /all'), in order.

    The line is split at &, &&, |, || and ;. In each part, wrapper programs (cmd, powershell)
    and the switches right after them are skipped; the next word is the command.
    """
    found = []
    for segment in SEGMENT_SPLIT.split(str(command_line or "")):
        tokens = segment.split()
        while tokens and (_command_name(tokens[0]) in WRAPPERS or tokens[0].startswith(("/", "-"))):
            tokens = tokens[1:]
        if not tokens:
            continue
        name = _command_name(tokens[0])
        rest = [t.strip("\"'").lower() for t in tokens[1:]]
        key = name
        if name in SUBCOMMAND_TOOLS and rest:
            key = f"{SUBCOMMAND_TOOLS[name]} {rest[0]}"
            rest = rest[1:]
        if key in DISCOVERY_COMMANDS:
            found.append(" ".join([key] + rest))
    return found


def alert_command_line(alert):
    raw = alert.raw_log or {}
    return raw.get("CommandLine") or ""


def discovery_bursts(alerts, n, minutes):
    """alert_ids of the alerts that are in a burst (see the module docstring)."""
    window = timedelta(minutes=minutes)
    by_host = {}
    for a in alerts:
        commands = discovery_commands(alert_command_line(a))
        if commands and a.host:
            by_host.setdefault(a.host.lower(), []).append((a.timestamp, a.alert_id, commands))
    in_burst = set()
    for events in by_host.values():
        for time, alert_id, _commands in events:
            distinct = {c for t, _, cs in events if time - window <= t <= time for c in cs}
            if len(distinct) >= n:
                in_burst.add(alert_id)
    return in_burst


def apply_burst(decision, in_burst):
    """Return a copy of an L1Decision (as a dict) escalated if in_burst. Never de-escalates."""
    d = dict(decision)
    d["guardrail_flags"] = list(d.get("guardrail_flags") or [])
    if not in_burst:
        return d
    if FLAG not in d["guardrail_flags"]:
        d["guardrail_flags"].append(FLAG)
    if not d["escalate"]:
        d["escalate"] = True
        note = f"correlation: {FLAG}"
        reason = d.get("escalation_reason")
        d["escalation_reason"] = f"{reason} ({note})" if reason else note
    if d.get("recommended_action") == "close":  # same as guardrail rule 7
        d["recommended_action"] = "escalate_to_l2"
    return d
