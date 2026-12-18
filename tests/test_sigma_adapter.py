import copy
import json
import re

import pytest

from src.adapters import sigma_adapter
from src.adapters.sigma_adapter import (SigmaAdapter, convert_detections, find_leaks, first_value,
                                        load_detections)

# Trimmed copy of a real Chainsaw detection (data/detections/SDWIN-201018195009.jsonl)
DETECTION = {
    "group": "Sigma",
    "kind": "individual",
    "document": {
        "kind": "json",
        "path": "data/raw/chainsaw_json/SDWIN-201018195009.json",
        "data": {"Event": {
            "System": {"Provider": "Microsoft-Windows-Sysmon", "EventID": 1, "Computer": "WORKSTATION5",
                       "Channel": "Microsoft-Windows-Sysmon/Operational",
                       "TimeCreated": "2020-10-18T23:50:05.910000Z"},
            "EventData": {
                "EventID": 1,
                "Channel": "Microsoft-Windows-Sysmon/Operational",
                "SourceName": "Microsoft-Windows-Sysmon",
                "Hostname": "WORKSTATION5",
                "User": "WORKSTATION5\\wardog",
                "Image": "C:\\Windows\\System32\\rundll32.exe",
                "CommandLine": "\"C:\\Windows\\System32\\rundll32.exe\" C:\\windows\\System32\\comsvcs.dll "
                               "MiniDump 756 C:\\Users\\wardog\\AppData\\Local\\Temp\\lsass.dmp full",
                "ParentImage": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "RuleName": "-",
                "UtcTime": "2020-10-18 23:50:05.910",
                "TimeCreated": "2020-10-18 07:50:05.917",
            },
        }},
    },
    "name": "Process Memory Dump Via Comsvcs.DLL",
    "timestamp": "2020-10-18T23:50:05.910+00:00",
    "level": "high",
    "source": "sigma",
    "status": "experimental",
    "id": "646ea171-dded-4578-8a4d-65e9822892e3",
    "logsource": {"category": "process_creation", "product": "windows"},
    "tags": ["attack.credential-access", "attack.stealth", "attack.t1036", "attack.t1003.001",
             "car.2013-05-009"],
}


def detection(**event_changes):
    """A copy of DETECTION with some raw event fields changed (None removes a field)."""
    d = copy.deepcopy(DETECTION)
    event = d["document"]["data"]["Event"]["EventData"]
    for key, value in event_changes.items():
        if value is None:
            event.pop(key, None)
        else:
            event[key] = value
    return d


def test_fields_are_mapped():
    alert = SigmaAdapter().convert(DETECTION, 1)
    assert alert.source == "sigma"
    assert alert.rule_name == "Process Memory Dump Via Comsvcs.DLL"
    assert alert.rule_severity == "high"
    assert alert.timestamp.isoformat() == "2020-10-18T23:50:05.910000+00:00"
    assert alert.host == "WORKSTATION5"
    assert alert.user == "WORKSTATION5\\wardog"
    assert alert.src_ip is None and alert.dst_ip is None
    assert alert.raw_log == DETECTION["document"]["data"]["Event"]["EventData"]  # unchanged


def test_sigma_tags_only_in_meta():
    alert = SigmaAdapter().convert(DETECTION, 1)
    assert alert.meta["sigma_tags"] == DETECTION["tags"]
    assert alert.meta["dataset"] == "SDWIN-201018195009"
    visible = alert.model_dump_json(exclude={"meta"})  # what the LLM may see
    for secret in ["attack.", "t1003", "T1003", "SDWIN-", DETECTION["id"]]:
        assert secret not in visible


def test_alert_id_is_stable_and_opaque():
    a = SigmaAdapter().convert(DETECTION, 1)
    b = SigmaAdapter().convert(copy.deepcopy(DETECTION), 99)  # position does not matter
    assert a.alert_id == b.alert_id
    assert re.fullmatch(r"sd-[0-9a-f]{12}", a.alert_id)
    assert "201018195009" not in a.alert_id


def test_alert_id_ignores_timestamp_but_not_rule_or_event():
    base = SigmaAdapter().convert(DETECTION, 1).alert_id
    new_time = dict(copy.deepcopy(DETECTION), timestamp="2020-10-18T23:50:06.000+00:00")
    other_rule = dict(copy.deepcopy(DETECTION), id="00000000-0000-0000-0000-000000000000")
    assert SigmaAdapter().convert(new_time, 1).alert_id == base
    assert SigmaAdapter().convert(other_rule, 1).alert_id != base
    assert SigmaAdapter().convert(detection(Image="C:\\other.exe"), 1).alert_id != base


def test_sysmon_account_name_is_not_used_as_user():
    alert = SigmaAdapter().convert(detection(User=None, AccountName="SYSTEM", UserID="S-1-5-18"), 1)
    assert alert.user is None


def test_powershell_account_name_is_the_user():
    # Shape of a real PowerShell 4103 event (other fields removed)
    ps = detection(SourceName="Microsoft-Windows-PowerShell", EventID=4103,
                   Channel="Microsoft-Windows-PowerShell/Operational", User=None,
                   Domain="THESHIRE", AccountName="pgustavo", AccountType="User",
                   UserID="S-1-5-21-3125456671-949036322-3048627137-1104")
    assert SigmaAdapter().convert(ps, 1).user == "THESHIRE\\pgustavo"


def test_security_user_fields_and_dash_is_missing():
    event = {"SubjectDomainName": "THESHIRE", "SubjectUserName": "pgustavo",
             "TargetDomainName": "-", "TargetUserName": "-"}
    assert first_value(event, sigma_adapter.EVENT_FIELDS["user"]) == "THESHIRE\\pgustavo"
    logoff = {"TargetDomainName": "-", "TargetUserName": "pgustavo"}
    assert first_value(logoff, sigma_adapter.EVENT_FIELDS["user"]) == "pgustavo"
    assert first_value({"SourceIp": "-"}, sigma_adapter.EVENT_FIELDS["src_ip"]) is None


def test_known_leak_flag():
    clean = SigmaAdapter().convert(DETECTION, 1)
    assert clean.meta["known_leak"] == ""
    url = "bitsadmin.exe /transfer /Download https://raw.githubusercontent.com/redcanaryco/" \
          "atomic-red-team/master/atomics/T1197/T1197.md C:\\Users\\wardog\\T1197.md"
    leaked = SigmaAdapter().convert(detection(CommandLine=url), 1)
    reason = leaked.meta["known_leak"]
    assert "atomic-red-team path" in reason and "technique ID 'T1197'" in reason
    assert "raw_log.CommandLine" in reason
    assert find_leaks(leaked) == reason


def test_synthetic_flag_only_in_meta():
    real = SigmaAdapter().convert(DETECTION, 1)
    syn_detection = copy.deepcopy(DETECTION)
    syn_detection["document"]["path"] = "data/raw/chainsaw_json/SYN-B03.json"
    syn = SigmaAdapter().convert(syn_detection, 1)
    assert real.meta["synthetic"] is False and syn.meta["synthetic"] is True
    # everything the LLM sees is identical; only meta (and the content-based ID) differ
    assert real.model_dump(exclude={"meta", "alert_id"}) == syn.model_dump(exclude={"meta", "alert_id"})


def test_synthetic_marker_word_is_flagged_as_leak():
    leaked = SigmaAdapter().convert(detection(CommandLine="powershell -File C:\\benign_test.ps1"), 1)
    assert "synthetic marker 'benign'" in leaked.meta["known_leak"]


def write_jsonl(path, records):
    path.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")


def test_load_detections_skips_informational(tmp_path):
    info = dict(copy.deepcopy(DETECTION), level="info", name="User Logoff Event")
    write_jsonl(tmp_path / "SDWIN-201018195009.jsonl", [DETECTION, info])
    detections, skipped = load_detections(tmp_path)
    assert len(detections) == 1 and skipped == 1


def test_exact_duplicates_are_merged():
    alerts, duplicates = convert_detections([DETECTION, copy.deepcopy(DETECTION)])
    assert len(alerts) == 1 and duplicates == 1


def test_id_collision_for_different_alerts_fails(monkeypatch):
    monkeypatch.setattr(sigma_adapter, "make_alert_id", lambda *args: "sd-000000000000")
    with pytest.raises(ValueError):
        convert_detections([DETECTION, detection(Image="C:\\other.exe")])
