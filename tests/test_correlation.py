"""Tests for src/agents/correlation.py (discovery-burst rule, D63). Alerts here are fixtures."""
from datetime import datetime, timedelta, timezone
from pathlib import Path

from src.agents.correlation import FLAG, apply_burst, discovery_bursts, discovery_commands
from src.schema import UnifiedAlert

T0 = datetime(2026, 10, 23, 10, 0, tzinfo=timezone.utc)


def alert(alert_id, minute, command_line, host="HOST-A"):
    return UnifiedAlert(alert_id=alert_id, timestamp=T0 + timedelta(minutes=minute), source="wazuh",
                        host=host, user="u", rule_name="r", rule_severity="low",
                        raw_log={"CommandLine": command_line}, meta={})


def test_discovery_commands_unwraps_and_normalizes():
    assert discovery_commands('"cmd.exe" /c whoami /all') == ["whoami /all"]
    assert discovery_commands("whoami  /all") == ["whoami /all"]  # the child event: same command
    assert discovery_commands(r'"C:\Windows\System32\NET.EXE" localgroup Administrators') == \
        ["net localgroup administrators"]
    assert discovery_commands("net1 user bob") == ["net user bob"]
    assert discovery_commands("cmd /c ipconfig /all & arp -a && net view") == ["ipconfig /all", "arp -a", "net view"]
    assert discovery_commands('powershell.exe -NoProfile -c "hostname"') == ["hostname"]


def test_discovery_commands_ignores_other_commands():
    for line in ("net stop spooler", r"reg add HKCU\Run /v x", "auditpol.exe /set /category:x",
                 "Set-ItemProperty -Path x", "powershell.exe -e AAAA", "", None):
        assert discovery_commands(line) == []


def test_burst_needs_n_distinct_commands_in_trailing_window():
    alerts = [alert("a1", 0, "cmd /c whoami"), alert("a1c", 0, "whoami"),   # same command twice
              alert("a2", 3, "cmd /c hostname"), alert("a3", 6, "cmd /c ipconfig")]
    assert discovery_bursts(alerts, n=3, minutes=10) == {"a3"}  # only a3 has 3 distinct behind it
    assert discovery_bursts(alerts, n=2, minutes=10) == {"a2", "a3"}
    assert discovery_bursts(alerts, n=3, minutes=5) == set()     # a1 is 6 minutes before a3


def test_burst_counts_only_the_same_host_and_unlabeled_alerts():
    alerts = [alert("x1", 0, "whoami", host="HOST-B"), alert("x2", 1, "hostname", host="HOST-B"),
              alert("y1", 2, "ipconfig")]
    assert discovery_bursts(alerts, n=2, minutes=10) == {"x2"}


def test_non_discovery_alert_is_never_in_a_burst():
    alerts = [alert("a1", 0, "whoami"), alert("a2", 1, "hostname"), alert("p", 2, "notepad.exe")]
    assert "p" not in discovery_bursts(alerts, n=2, minutes=10)


def test_apply_burst_only_makes_decisions_safer():
    closed = {"verdict": "benign", "escalate": False, "severity": "low", "mitre_technique_id": "T1059.003",
              "recommended_action": "close", "escalation_reason": "", "guardrail_flags": []}
    d = apply_burst(closed, in_burst=True)
    assert d["escalate"] is True and d["recommended_action"] == "escalate_to_l2" and FLAG in d["guardrail_flags"]
    assert (d["verdict"], d["severity"], d["mitre_technique_id"]) == ("benign", "low", "T1059.003")
    assert closed["escalate"] is False and closed["guardrail_flags"] == []  # input not changed
    assert apply_burst(closed, in_burst=False) == closed
    escalated = {**closed, "escalate": True, "recommended_action": "escalate_to_l2"}
    assert apply_burst(escalated, in_burst=True)["escalate"] is True


def test_correlation_never_imports_adapters_or_reads_meta():
    text = Path("src/agents/correlation.py").read_text(encoding="utf-8")
    assert "src.adapters" not in text and ".meta" not in text
