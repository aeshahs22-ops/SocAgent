"""Tests for scripts/check_lab_logs.py (lab/scenario_log.csv and lab/normal_activity_log.csv, D52, D55)."""
from datetime import datetime, timedelta, timezone

import pytest

from scripts.check_lab_logs import (NORMAL_COLUMNS, SCENARIO_COLUMNS, check_file, main, parse_time,
                                    read_scenarios, validate)

HEADER = ",".join(SCENARIO_COLUMNS)


def row(n, start, end, technique="T1082", notes=""):
    return [f"S{n}", technique, "name", "cmd", start, end, "DESKTOP-2O4T682", "ok", notes]


def test_seven_digit_fraction_is_cut_not_rounded_and_offset_kept():
    t = parse_time("2026-10-23T12:31:33.9632946+03:00")
    assert t.microsecond == 963294 and t.utcoffset() == timedelta(hours=3)
    assert parse_time("2026-10-23T09:00:00Z") == datetime(2026, 10, 23, 9, tzinfo=timezone.utc)
    for bad in ("2026-10-23 12:31:33", "2026-10-23T12:31:33", "yesterday", ""):
        with pytest.raises(ValueError):
            parse_time(bad)


def test_real_scenario_log_is_valid_and_keeps_partial_results():
    rows = read_scenarios()
    assert [r["scenario_id"] for r in rows] == [f"S{n}" for n in range(1, 21)]
    by_id = {r["scenario_id"]: r for r in rows}
    assert "+03:00" in by_id["S1"]["start_time"]
    assert by_id["S10"]["result"].startswith("Partial - Exit code 1")
    assert by_id["S16"]["result"].startswith("Partial - Exit code 1")


def test_errors_for_order_times_technique_and_empty_values():
    rows = [row(1, "2026-10-23T12:00:01+03:00", "2026-10-23T12:00:00+03:00"),
            row(3, "2026-10-23T12:01:00+03:00", "2026-10-23T12:02:00+03:00", technique="T12"),
            ["S3", "T1082", "", "cmd", "2026-10-23T12:03:00", "2026-10-23T12:04:00+03:00", "h", "ok", ""],
            ["S4", "T1082"]]
    errors = " | ".join(validate(SCENARIO_COLUMNS, rows, SCENARIO_COLUMNS, "scenario_id", "S", True).errors)
    assert "end_time is before start_time" in errors
    assert "expected scenario_id S2" in errors
    assert "'T12' is not like T1234" in errors
    assert "empty scenario_name" in errors and "not ISO 8601" in errors
    assert "2 fields, expected 9" in errors


def test_wrong_columns_and_overlap_warning():
    assert validate(["id"], [], SCENARIO_COLUMNS, "scenario_id", "S").errors[0].startswith("columns must be")
    rows = [row(1, "2026-10-23T12:00:00+03:00", "2026-10-23T12:05:00+03:00"),
            row(2, "2026-10-23T12:04:00+03:00", "2026-10-23T12:06:00+03:00")]
    rep = validate(SCENARIO_COLUMNS, rows, SCENARIO_COLUMNS, "scenario_id", "S", True)
    assert rep.errors == [] and "starts before the previous row ends" in rep.warnings[0]


def test_quoted_commas_and_utf8_bom(tmp_path):
    path = tmp_path / "s.csv"
    path.write_text("﻿" + HEADER + '\nS1,T1082,name,"cmd /c a & b, c",2026-10-23T12:00:00+03:00,'
                    '2026-10-23T12:00:01+03:00,h,ok,"note, with comma"\n', encoding="utf-8")
    rep = check_file(path, SCENARIO_COLUMNS, "scenario_id", "S", technique=True)
    assert rep.errors == [] and rep.rows[0]["command_or_test"] == "cmd /c a & b, c"
    path.write_bytes(b"\xff\xfe" + HEADER.encode("utf-16-le"))
    assert "not UTF-8" in check_file(path, SCENARIO_COLUMNS, "scenario_id", "S").errors[0]


def test_normal_activity_log(tmp_path, capsys):
    scen = tmp_path / "s.csv"
    scen.write_text(HEADER + "\nS1,T1082,n,c,2026-10-23T12:00:00+03:00,2026-10-23T12:00:01+03:00,h,ok,\n",
                    encoding="utf-8")
    normal = tmp_path / "n.csv"
    assert main(["--scenarios", str(scen), "--normal", str(normal)]) == 0
    assert "no normal-activity baseline recorded yet" in capsys.readouterr().out
    normal.write_text(",".join(NORMAL_COLUMNS) + "\nN1,Open Notepad,notepad.exe,2026-10-24T10:00:00+03:00,"
                      "2026-10-24T10:02:00+03:00,DESKTOP-2O4T682,ok,\nN3,x,y,bad,2026-10-24T10:05:00+03:00,h,ok,\n",
                      encoding="utf-8")
    assert main(["--scenarios", str(scen), "--normal", str(normal)]) == 1
    out = capsys.readouterr().out
    assert "expected activity_id N2" in out and "not ISO 8601" in out
    assert main(["--scenarios", str(tmp_path / "missing.csv")]) == 2
