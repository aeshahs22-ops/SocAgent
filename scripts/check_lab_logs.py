"""Validate the Week 6 lab logs: lab/scenario_log.csv and, if it exists, lab/normal_activity_log.csv.

Usage (from the project root):
    python scripts/check_lab_logs.py
    python scripts/check_lab_logs.py --scenarios lab/scenario_log.csv --normal lab/normal_activity_log.csv

This script only READS the logs. They are the execution record written during the lab
sessions; nothing here fills in, fixes or reformats a value (decision D52).

Checks (errors make the exit code 1; warnings are printed but do not fail):
- the file is UTF-8 and every row has exactly the header's number of fields
- the columns are exactly the agreed columns, in the agreed order
- IDs are unique and in order (S1, S2, ... / N1, N2, ...)
- start_time and end_time are ISO 8601 with a UTC offset, and end_time is not before start_time
- technique_id looks like T1234 or T1234.001 (scenario log only)
- no empty required value
- windows of different rows do not overlap (warning)

Exit codes: 0 = no errors, 1 = errors found, 2 = scenario log missing.
"""
import argparse
import csv
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

SCENARIO_LOG = Path("lab/scenario_log.csv")
NORMAL_LOG = Path("lab/normal_activity_log.csv")

SCENARIO_COLUMNS = ["scenario_id", "technique_id", "scenario_name", "command_or_test", "start_time",
                    "end_time", "host", "result", "notes"]
# Same layout without the technique: what was done, when, where, and what happened (D55)
NORMAL_COLUMNS = ["activity_id", "activity_name", "command_or_action", "start_time", "end_time",
                  "host", "result", "notes"]
TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")

# ISO 8601 with a UTC offset. PowerShell's Get-Date -Format o writes 7 fraction digits
# (2026-10-23T12:31:33.9632946+03:00); Python's datetime keeps microseconds, so the 7th digit
# is cut, never rounded, and the original text stays the record.
ISO_TIME = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$")


@dataclass
class Report:
    errors: list = field(default_factory=list)
    warnings: list = field(default_factory=list)
    rows: list = field(default_factory=list)


def parse_time(text):
    """ISO 8601 text with an offset -> timezone-aware datetime. Raises ValueError otherwise."""
    m = ISO_TIME.match(text or "")
    if not m:
        raise ValueError(f"not ISO 8601 with a UTC offset: {text!r}")
    base, fraction, offset = m.groups()
    micro = (fraction or "").ljust(6, "0")[:6]
    return datetime.fromisoformat(f"{base}.{micro}{'+00:00' if offset == 'Z' else offset}")


def read_log(path):
    """Return (header, rows) exactly as written. Raises UnicodeDecodeError for non-UTF-8 files."""
    with open(path, newline="", encoding="utf-8-sig") as f:
        reader = csv.reader(f)
        lines = list(reader)
    if not lines:
        return [], []
    return lines[0], lines[1:]


def validate(header, rows, columns, id_column, id_prefix, technique=False):
    rep = Report()
    if header != columns:
        rep.errors.append(f"columns must be exactly {','.join(columns)} (found {','.join(header)})")
        return rep
    if not rows:
        rep.errors.append("no rows")
        return rep
    previous_end = None
    for line, values in enumerate(rows, start=2):
        if len(values) != len(columns):
            rep.errors.append(f"line {line}: {len(values)} fields, expected {len(columns)}")
            continue
        r = dict(zip(columns, values))
        where = f"line {line} ({r[id_column] or 'no id'})"
        expected_id = f"{id_prefix}{len(rep.rows) + 1}"
        if r[id_column] != expected_id:
            rep.errors.append(f"{where}: expected {id_column} {expected_id} (IDs must be unique and in order)")
        for col in columns:
            if col != "notes" and not r[col].strip():
                rep.errors.append(f"{where}: empty {col}")
        if technique and r["technique_id"] and not TECHNIQUE.match(r["technique_id"]):
            rep.errors.append(f"{where}: technique_id '{r['technique_id']}' is not like T1234 or T1234.001")
        try:
            start, end = parse_time(r["start_time"]), parse_time(r["end_time"])
        except ValueError as exc:
            rep.errors.append(f"{where}: {exc}")
            rep.rows.append(r)
            continue
        if end < start:
            rep.errors.append(f"{where}: end_time is before start_time")
        if previous_end is not None and start < previous_end:
            rep.warnings.append(f"{where}: starts before the previous row ends")
        if end - start > timedelta(hours=2):
            rep.warnings.append(f"{where}: window longer than 2 hours")
        previous_end = end
        rep.rows.append(r)
    return rep


def check_file(path, columns, id_column, id_prefix, technique=False):
    try:
        header, rows = read_log(path)
    except UnicodeDecodeError as exc:
        rep = Report()
        rep.errors.append(f"{path} is not UTF-8: {exc}")
        return rep
    return validate(header, rows, columns, id_column, id_prefix, technique)


def read_scenarios(path=SCENARIO_LOG):
    """Scenario rows with parsed times added as start/end (used by the puller and the correlation).

    Raises ValueError if the log does not pass validation, so a broken log is never used.
    """
    rep = check_file(path, SCENARIO_COLUMNS, "scenario_id", "S", technique=True)
    if rep.errors:
        raise ValueError(f"{path} has errors: " + "; ".join(rep.errors))
    return [dict(r, start=parse_time(r["start_time"]), end=parse_time(r["end_time"])) for r in rep.rows]


def format_report(name, rep):
    lines = [f"{name}: {len(rep.rows)} rows"]
    lines += [f"  ERROR {e}" for e in rep.errors] + [f"  warning {w}" for w in rep.warnings]
    if rep.rows and not rep.errors:
        first, last = rep.rows[0], rep.rows[-1]
        lines.append(f"  first start {first['start_time']}, last end {last['end_time']}")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Validate lab/scenario_log.csv and lab/normal_activity_log.csv (read-only).")
    parser.add_argument("--scenarios", type=Path, default=SCENARIO_LOG)
    parser.add_argument("--normal", type=Path, default=NORMAL_LOG)
    args = parser.parse_args(argv)

    if not args.scenarios.exists():
        print(f"{args.scenarios} does not exist.")
        return 2
    reports = [(str(args.scenarios), check_file(args.scenarios, SCENARIO_COLUMNS, "scenario_id", "S", technique=True))]
    if args.normal.exists():
        reports.append((str(args.normal), check_file(args.normal, NORMAL_COLUMNS, "activity_id", "N")))
    else:
        print(f"{args.normal} does not exist: no normal-activity baseline recorded yet (warning).")
    for name, rep in reports:
        print(format_report(name, rep))
    failed = any(rep.errors for _, rep in reports)
    print("RESULT: " + ("FAILED, fix the errors above" if failed else "OK"))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
