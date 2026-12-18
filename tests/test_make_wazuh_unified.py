"""Tests for scripts/make_wazuh_unified.py and scripts/correlate_wazuh.py on the real sample alerts."""
import hashlib
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path

from scripts import make_wazuh_unified as mk
from scripts.correlate_wazuh import EMPTY_COMMAND, correlate
from src.adapters.wazuh_adapter import convert_wazuh_alerts
from src.schema import UnifiedAlert

SAMPLE = Path(__file__).parent / "fixtures" / "wazuh_alerts_sample.jsonl"


def collection(tmp_path, text=None):
    det = tmp_path / "det"
    det.mkdir()
    jsonl = det / "c1.jsonl"
    if text is None:
        shutil.copy(SAMPLE, jsonl)
    else:
        jsonl.write_text(text, encoding="utf-8")
    lines = [line for line in jsonl.read_text(encoding="utf-8").splitlines() if line.strip()]
    (det / "c1.pull.json").write_text(json.dumps({
        "alerts_sha256": hashlib.sha256(jsonl.read_bytes()).hexdigest(),
        "collected": len(lines), "total_reported": len(lines)}), encoding="utf-8")
    return det


def test_converts_every_line_and_writes_valid_files(tmp_path, capsys):
    det = collection(tmp_path)
    unified = tmp_path / "unified"
    assert mk.main(["--detections", str(det), "--unified", str(unified)]) == 0
    files = sorted(unified.glob("wz-*.json"))
    assert len(files) == 7
    for f in files:
        UnifiedAlert.model_validate_json(f.read_text(encoding="utf-8"))
    manifest = (unified / "MANIFEST_wazuh.csv").read_text(encoding="utf-8").splitlines()
    assert len(manifest) == 8 and manifest[0].startswith("alert_id,dataset,wazuh_rule_id")
    out = capsys.readouterr().out
    assert "7 lines -> 7 converted, 0 rejected, 0 exact duplicates; known_leak 1" in out
    assert "differences from system.message 0" in out


def test_changed_evidence_is_refused(tmp_path, capsys):
    det = collection(tmp_path)
    with open(det / "c1.jsonl", "a", encoding="utf-8") as f:
        f.write("{}\n")
    assert mk.main(["--detections", str(det), "--unified", str(tmp_path / "u")]) == 1
    assert "differs from c1.pull.json" in capsys.readouterr().out
    assert not (tmp_path / "u").exists()


def test_missing_pull_record_is_refused(tmp_path):
    det = collection(tmp_path)
    (det / "c1.pull.json").unlink()
    assert "is missing" in mk.check_pull(det / "c1.jsonl")[0]


def test_bad_lines_are_reported_not_dropped(tmp_path, capsys):
    good = SAMPLE.read_text(encoding="utf-8").splitlines()[0]
    det = collection(tmp_path, good + "\nnot json\n" + good + "\n{\"x\": 1}\n")
    assert mk.main(["--detections", str(det), "--unified", str(tmp_path / "u")]) == 0
    out = capsys.readouterr().out
    assert "4 lines -> 1 converted, 2 rejected, 1 exact duplicates" in out
    assert "rejected line 2: not JSON" in out and "rejected line 4:" in out


def test_message_check_finds_a_changed_value():
    rec = json.loads(SAMPLE.read_text(encoding="utf-8").splitlines()[0])
    assert mk.message_differences(rec) == []
    rec["_source"]["data"]["win"]["eventdata"]["image"] = "C:\\\\Windows\\\\other.exe"
    assert mk.message_differences(rec) == ["Image"]


def test_manifest_content_change_stops(tmp_path):
    det = collection(tmp_path)
    unified = tmp_path / "unified"
    assert mk.main(["--detections", str(det), "--unified", str(unified)]) == 0
    manifest = unified / "MANIFEST_wazuh.csv"
    text = manifest.read_text(encoding="utf-8").splitlines()
    first = text[1].split(",")
    sha_col = mk.COLUMNS.index("event_sha256")
    first[sha_col] = "0" * 64
    manifest.write_text("\n".join([text[0], ",".join(first)] + text[2:]) + "\n", encoding="utf-8")
    try:
        mk.main(["--detections", str(det), "--unified", str(unified)])
    except SystemExit as exc:
        assert "point to different content" in str(exc)
    else:
        raise AssertionError("expected the run to stop")


def test_correlation_by_window_and_process_tree():
    records = [json.loads(line) for line in SAMPLE.read_text(encoding="utf-8").splitlines()]
    alerts, _, _ = convert_wazuh_alerts(records, "c1")
    cmd = next(a for a in alerts if a.alert_id == "wz-1792750091.1108493")       # S3 cmd.exe
    child = next(a for a in alerts if a.alert_id == "wz-1792750091.1119859")     # its ipconfig child
    assert child.raw_log["ParentProcessGuid"] == cmd.raw_log["ProcessGuid"]
    scenarios = [{"scenario_id": "S3", "start": cmd.timestamp, "end": cmd.timestamp},
                 {"scenario_id": "S4", "start": datetime(2026, 10, 23, 11, tzinfo=timezone.utc),
                  "end": datetime(2026, 10, 23, 11, 1, tzinfo=timezone.utc)}]
    rows = {r["alert_id"]: r for r in correlate(alerts, scenarios)}
    assert rows[cmd.alert_id]["in_window"] == "S3" and rows[cmd.alert_id]["operator_session"] == "yes"
    assert rows[child.alert_id]["in_window"] == "" and rows[child.alert_id]["tree_scenario"] == "S3"
    sdb = rows["wz-1792752008.1206611"]
    assert sdb["tree_scenario"] == "" and sdb["operator_session"] == "no" and sdb["previous_scenario"] == "S3"
    assert rows["wz-1792754079.1345196"]["known_leak"]


def test_empty_command_pattern():
    assert EMPTY_COMMAND.match('"cmd.exe" /c ') and EMPTY_COMMAND.match('"powershell.exe" & {}')
    assert not EMPTY_COMMAND.match('"cmd.exe" /c hostname')
    assert not EMPTY_COMMAND.match('"powershell.exe" & {Get-Process}')
