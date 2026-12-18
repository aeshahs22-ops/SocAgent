"""Wazuh Adapter tests on real alerts from the lab (tests/fixtures/wazuh_alerts_sample.jsonl, D51-D53)."""
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from src.adapters.base import Adapter
from src.adapters.wazuh_adapter import (WazuhAdapter, build_raw_log, convert_wazuh_alerts, decode_value,
                                        level_to_severity, sysmon_name)
from src.schema import UnifiedAlert

SAMPLE = Path(__file__).parent / "fixtures" / "wazuh_alerts_sample.jsonl"


def hits():
    return {json.loads(line)["_source"]["id"]: json.loads(line) for line in SAMPLE.read_text(encoding="utf-8").splitlines()}


def convert(wazuh_id):
    return WazuhAdapter("s1_s20").convert(hits()[wazuh_id], 0)


def test_is_an_adapter_and_outputs_valid_unified_alerts():
    assert isinstance(WazuhAdapter(), Adapter)
    for alert in WazuhAdapter("s1_s20").convert_all(list(hits().values())):
        UnifiedAlert.model_validate_json(alert.model_dump_json())   # round trip, extra="forbid"


def test_windows_event_fields_get_sysmon_names_and_original_values():
    a = convert("1792750091.1119859")   # S3: ipconfig /all
    raw = a.raw_log
    assert raw["Image"] == "C:\\Windows\\System32\\ipconfig.exe"   # Wazuh wrote C:\\\\Windows\\\\...
    assert raw["CommandLine"] == "ipconfig  /all"
    assert raw["ParentCommandLine"] == ('"cmd.exe" /c ipconfig /all & netsh interface show interface & arp -a & '
                                        'nbtstat -n & net config')
    assert raw["User"] == "DESKTOP-2O4T682\\WazuhLab"
    assert raw["EventID"] == "1" and raw["Channel"] == "Microsoft-Windows-Sysmon/Operational"
    assert raw["Hostname"] == "DESKTOP-2O4T682" and raw["SourceName"] == "Microsoft-Windows-Sysmon"
    assert "Message" not in raw and "message" not in raw   # system.message repeats the fields


def test_top_level_fields():
    a = convert("1792747929.1030117")   # S1, rule 92057 level 12
    assert a.alert_id == "wz-1792747929.1030117" and a.source == "wazuh"
    assert a.rule_name == "Powershell.exe spawned a powershell process which executed a base64 encoded command"
    assert a.rule_severity == "high"
    assert a.host == "DESKTOP-2O4T682"   # Windows computer name, not the agent name (D53)
    assert a.user == "DESKTOP-2O4T682\\WazuhLab"
    assert a.src_ip is None and a.dst_ip is None
    # Sysmon UtcTime (D2), not the Wazuh timestamp 09:32:09.930
    assert a.timestamp == datetime(2026, 10, 23, 9, 32, 9, 15000, tzinfo=timezone.utc)


def test_mitre_rule_and_agent_go_to_meta_only():
    a = convert("1792747929.1030117")
    assert a.meta["wazuh_mitre"]["id"] == ["T1059.001"]
    assert a.meta["wazuh_rule"]["id"] == "92057" and a.meta["wazuh_rule"]["level"] == 12
    assert a.meta["agent_name"] == "Wazuh-Windows-Victim" and a.meta["agent_id"] == "002"
    assert a.meta["index"] == "wazuh-alerts-4.x-2026.10.23" and a.meta["document_id"]
    assert a.meta["wazuh_timestamp"] == "2026-10-23T09:32:09.930+0000"
    visible = a.model_dump_json(exclude={"meta"})
    assert "T1059" not in visible and "Victim" not in visible and "92057" not in visible   # rule 1, D53


def test_escaped_quotes_and_entities_are_decoded_once():
    a = convert("1792754079.1345196")   # S15 prerequisite check
    assert a.raw_log["CommandLine"] == ('"powershell.exe" & {if (Test-Path \\""C:\\AtomicRedTeam\\atomics\\T1010\\src\\T1010.cs\\"") '
                                        '{exit 0} else {exit 1}}')
    assert decode_value("a &amp;amp; b") == "a &amp; b"     # one pass only
    assert decode_value("&copy; &#65; &#x42; &lt;x&gt;") == "&copy; A B <x>"
    assert decode_value('\\\\\\"') == '\\"'
    assert decode_value(5) == 5


def test_atomic_red_team_path_is_flagged_as_known_leak():
    a = convert("1792754079.1345196")
    assert "atomics\\T1010" in a.meta["known_leak"] and "T1010" in a.meta["known_leak"]
    assert convert("1792750091.1119859").meta["known_leak"] == ""


def test_vulnerability_alert_keeps_its_data_and_uses_the_agent_name():
    a = convert("1792748293.1050400")
    assert a.raw_log["vulnerability"]["cve"] == "CVE-2023-29330"
    assert a.rule_severity == "medium"   # level 10
    assert a.host == "Wazuh-Windows-Victim"   # no Windows event: the only host name there is
    assert a.timestamp == datetime(2026, 10, 23, 9, 38, 13, 51000, tzinfo=timezone.utc)   # Wazuh timestamp


@pytest.mark.parametrize("level,severity", [(0, "low"), (6, "low"), (7, "medium"), (11, "medium"),
                                            (12, "high"), (14, "high"), (15, "critical"), ("10", "medium")])
def test_level_to_severity_d51(level, severity):
    assert level_to_severity(level) == severity


@pytest.mark.parametrize("level", [-1, 16])
def test_level_out_of_range_is_rejected(level):
    with pytest.raises(ValueError):
        level_to_severity(level)


def test_sysmon_name():
    assert sysmon_name("commandLine") == "CommandLine" and sysmon_name("utcTime") == "UtcTime"


def test_event_field_is_never_overwritten_by_a_system_field():
    raw = build_raw_log({"data": {"win": {"eventdata": {"channel": "from-event"}, "system": {"channel": "sys"}}}})
    assert raw["Channel"] == "from-event"


def test_full_log_when_there_is_no_data():
    assert build_raw_log({"full_log": "line"}) == {"full_log": "line"}


def test_malformed_records_are_rejected_not_dropped_or_half_filled():
    good = hits()["1792750091.1119859"]
    no_rule = json.loads(json.dumps(good)); del no_rule["_source"]["rule"]
    no_id = json.loads(json.dumps(good)); del no_id["_source"]["id"]
    bad_level = json.loads(json.dumps(good)); bad_level["_source"]["rule"]["level"] = 99
    bad_time = json.loads(json.dumps(good)); bad_time["_source"]["id"] = "x"
    bad_time["_source"]["data"]["win"]["eventdata"]["utcTime"] = "not a time"
    alerts, rejected, duplicates = convert_wazuh_alerts([good, no_rule, no_id, bad_level, "text", bad_time])
    assert [a.alert_id for a in alerts] == ["wz-1792750091.1119859"]
    assert [line for line, _ in rejected] == [2, 3, 4, 5, 6] and duplicates == 0
    assert "missing rule" in rejected[0][1] and "missing id" in rejected[1][1]


def test_exact_duplicate_kept_once_and_collision_raises():
    good = hits()["1792750091.1119859"]
    alerts, rejected, duplicates = convert_wazuh_alerts([good, json.loads(json.dumps(good))])
    assert len(alerts) == 1 and duplicates == 1 and not rejected
    other = json.loads(json.dumps(good)); other["_source"]["rule"]["level"] = 4
    with pytest.raises(ValueError, match="collision"):
        convert_wazuh_alerts([good, other])


def test_bare_alert_without_the_hit_wrapper():
    a = WazuhAdapter().convert(hits()["1792750091.1119859"]["_source"], 0)
    assert a.alert_id == "wz-1792750091.1119859" and a.meta["index"] is None


def test_adapters_are_not_imported_by_agents_or_rag():
    root = Path(__file__).resolve().parent.parent / "src"
    for folder in ("agents", "rag"):
        for path in (root / folder).glob("*.py"):
            assert "adapters" not in path.read_text(encoding="utf-8"), path
