"""Baseline builder tests with hand-made alerts: no network, no API key, no data/."""
from datetime import datetime, timedelta, timezone

import pytest

from scripts import build_baseline as script
from src.agents.baseline import (activity_key, baseline_summary, build_baseline, find_activity, load_baseline,
                                 normalize_value, write_baseline)
from src.schema import UnifiedAlert

T0 = datetime(2026, 11, 2, 9, 0, tzinfo=timezone.utc)
SVCHOST = "C:\\Windows\\System32\\svchost.exe"
SDBINST = "C:\\WINDOWS\\System32\\sdbinst.exe"


def make_alert(alert_id="wz-1", minutes=0, command="C:\\WINDOWS\\System32\\sdbinst.exe -m -bg", **overrides):
    fields = {
        "alert_id": alert_id, "timestamp": T0 + timedelta(minutes=minutes), "source": "wazuh",
        "host": "DESKTOP-2O4T682", "rule_name": "Sysmon - Suspicious Process", "rule_severity": "low",
        "raw_log": {"Image": SDBINST, "CommandLine": command, "ParentImage": SVCHOST},
    }
    fields.update(overrides)
    return UnifiedAlert(**fields)


# ---------- normalization ----------

@pytest.mark.parametrize("first, second", [
    ("setup.exe /id {62D28ED3-1DB6-6ADB-1801-000000000700}", "setup.exe /id {AAAAAAAA-1DB6-6ADB-1801-000000000701}"),
    ("check.exe 97AC98B1A92C286054CCE55239CFCCDFC23A5517BD07FE693072C9CA96C7DABB",
     "check.exe 11AC98B1A92C286054CCE55239CFCCDFC23A5517BD07FE693072C9CA96C7DA00"),
    ("run.exe C:\\Users\\a\\AppData\\Local\\Temp\\abc1.tmp", "run.exe C:\\Users\\a\\AppData\\Local\\Temp\\zz99.TMP"),
    ("conhost.exe 0xffffffff -ForceV1", "conhost.exe 0x4 -ForceV1"),
    ("taskkill /pid 1234", "taskkill /pid 77"),
    ("IPCONFIG   /all", "ipconfig /ALL"),
])
def test_values_that_change_between_runs_of_the_same_activity_are_removed(first, second):
    assert normalize_value(first) == normalize_value(second)


@pytest.mark.parametrize("first, second", [
    # an attacker must not get a match by changing these (D78)
    ("powershell.exe -e JgAgACgAZwBjAG0A", "powershell.exe -e SQBFAFgAIAAoAE4A"),
    ("curl http://10.0.0.5/a", "curl http://10.0.0.6/a"),
    ("curl http://example.org:8080/a", "curl http://example.org:9090/a"),
    ("ping 10.0.0.5", "ping 8.8.8.8"),
    ("C:\\Users\\a\\AppData\\Local\\Temp\\setup.exe", "C:\\Users\\a\\AppData\\Local\\Temp\\evil.exe"),
    ("C:\\tools\\1\\a.exe", "C:\\tools\\2\\a.exe"),
    ("net user admin /add", "net user admin2 /add"),
])
def test_values_an_attacker_could_change_are_kept(first, second):
    assert normalize_value(first) != normalize_value(second)


# ---------- activities ----------

def test_every_activity_field_separates_activities():
    base = activity_key(make_alert())
    assert activity_key(make_alert(host="OTHER-PC")) != base
    assert activity_key(make_alert(rule_name="Another rule")) != base
    assert activity_key(make_alert(command="whoami")) != base
    for field in ("Image", "ParentImage"):
        raw = {"Image": SDBINST, "CommandLine": "C:\\WINDOWS\\System32\\sdbinst.exe -m -bg", "ParentImage": SVCHOST}
        raw[field] = "C:\\Temp\\evil.exe"
        assert activity_key(make_alert(raw_log=raw)) != base


def test_short_and_full_host_names_are_the_same_host():
    assert activity_key(make_alert(host="PC1.corp.local")) == activity_key(make_alert(host="pc1"))


def test_meta_is_never_read():
    assert activity_key(make_alert(meta={"wazuh_rule": {"id": "92057"}, "wazuh_mitre": {"id": ["T1059"]}})) \
        == activity_key(make_alert())


def test_alert_without_host_or_command_line_has_no_activity_and_never_matches():
    no_command = make_alert(raw_log={"vulnerability": {"cve": "CVE-2026-1"}})
    no_host = make_alert(host=None)
    assert activity_key(no_command) is None and activity_key(no_host) is None
    baseline = build_baseline([make_alert(), no_command, no_host], "b")
    assert baseline["alerts_used"] == 3
    assert baseline["alerts_without_activity"] == 2
    assert len(baseline["activities"]) == 1
    assert find_activity(baseline, no_command) is None and find_activity(baseline, no_host) is None


# ---------- the table ----------

def test_counts_hours_and_regularity():
    alerts = [make_alert(f"wz-{i}", minutes=30 * i) for i in range(5)]  # 09:00 ... 11:00
    entry = build_baseline(alerts, "b")["activities"][0]
    assert entry["count"] == 5
    assert entry["distinct_hours"] == 3
    assert entry["median_gap_minutes"] == 30.0
    assert entry["first_seen"] == "2026-11-02T09:00:00+00:00"
    assert entry["last_seen"] == "2026-11-02T11:00:00+00:00"


def test_single_occurrence_has_no_gap():
    assert build_baseline([make_alert()], "b")["activities"][0]["median_gap_minutes"] is None


def test_find_activity_matches_only_the_same_activity():
    baseline = build_baseline([make_alert()], "b")
    assert find_activity(baseline, make_alert("wz-new", minutes=500))["count"] == 1
    assert find_activity(baseline, make_alert("wz-new", command="sdbinst.exe -q evil.sdb")) is None


# ---------- baseline_summary (D81) ----------

def test_summary_of_a_matched_activity():
    alerts = [make_alert(f"wz-{i}", minutes=30 * i) for i in range(5)]
    text = baseline_summary(build_baseline(alerts, "b"), make_alert("wz-new"))
    assert "was seen 5 time(s)" in text and "in 3 distinct hour(s)" in text and "usually 30.0 minutes apart" in text


def test_summary_of_a_single_occurrence_gives_no_gap():
    assert "minutes apart" not in baseline_summary(build_baseline([make_alert()], "b"), make_alert("wz-new"))


def test_summary_of_unseen_and_not_comparable_alerts():
    baseline = build_baseline([make_alert()], "b")
    assert "never seen" in baseline_summary(baseline, make_alert(command="new.exe"))
    assert "cannot be compared" in baseline_summary(baseline, make_alert(raw_log={"vulnerability": {}}))


# ---------- frozen file ----------

def test_same_alerts_give_the_same_file_and_hash_in_any_order(tmp_path):
    alerts = [make_alert(f"wz-{i}", minutes=i, command=f"tool{i % 2}.exe") for i in range(6)]
    first = write_baseline(build_baseline(alerts, "b"), tmp_path / "a.json")
    second = write_baseline(build_baseline(list(reversed(alerts)), "b"), tmp_path / "b.json")
    assert first == second
    assert (tmp_path / "a.json").read_bytes() == (tmp_path / "b.json").read_bytes()
    assert load_baseline(tmp_path / "a.json") == build_baseline(alerts, "b")


def test_loading_and_matching_does_not_change_the_table(tmp_path):
    write_baseline(build_baseline([make_alert()], "b"), tmp_path / "a.json")
    before = (tmp_path / "a.json").read_bytes()
    baseline = load_baseline(tmp_path / "a.json")
    find_activity(baseline, make_alert("wz-new", minutes=60))
    assert baseline["activities"][0]["count"] == 1
    assert (tmp_path / "a.json").read_bytes() == before


# ---------- scripts/build_baseline.py ----------

def write_unified(folder, alert):
    folder.mkdir(exist_ok=True)
    (folder / f"{alert.alert_id}.json").write_text(alert.model_dump_json(), encoding="utf-8")


def test_script_uses_only_the_dataset_and_drops_known_leak(tmp_path, capsys):
    unified = tmp_path / "unified"
    write_unified(unified, make_alert("wz-a", meta={"dataset": "day_a"}))
    write_unified(unified, make_alert("wz-leak", command="leak.exe", meta={"dataset": "day_a", "known_leak": ["atomic"]}))
    write_unified(unified, make_alert("wz-b", command="other_day.exe", meta={"dataset": "day_b"}))
    script.main(["--name", "b1", "--dataset", "day_a", "--unified", str(unified), "--out-dir", str(tmp_path)])
    baseline = load_baseline(tmp_path / "b1.json")
    assert baseline["alerts_used"] == 1
    assert [a["command"] for a in baseline["activities"]] == [normalize_value(make_alert().raw_log["CommandLine"])]
    assert "known_leak left out: 1" in capsys.readouterr().out


def test_script_never_overwrites_a_frozen_baseline(tmp_path):
    unified = tmp_path / "unified"
    write_unified(unified, make_alert("wz-a", meta={"dataset": "day_a"}))
    args = ["--name", "b1", "--dataset", "day_a", "--unified", str(unified), "--out-dir", str(tmp_path)]
    script.main(args)
    before = (tmp_path / "b1.json").read_bytes()
    with pytest.raises(SystemExit):
        script.main(args)
    assert (tmp_path / "b1.json").read_bytes() == before


def test_script_refuses_a_dataset_with_no_alerts(tmp_path):
    unified = tmp_path / "unified"
    write_unified(unified, make_alert("wz-a", meta={"dataset": "day_a"}))
    with pytest.raises(SystemExit):
        script.main(["--name", "b1", "--dataset", "typo", "--unified", str(unified), "--out-dir", str(tmp_path)])
    assert not (tmp_path / "b1.json").exists()
