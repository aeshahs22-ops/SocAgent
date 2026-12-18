"""Link Wazuh alerts to the scenario log by time and by process tree. Facts only, no labels (D56).

Usage (from the project root, after scripts/make_wazuh_unified.py):
    python scripts/correlate_wazuh.py --dataset s1_s20

Reads data/unified/wz-*.json of one collection and lab/scenario_log.csv. Writes
eval/wazuh_correlation.csv, one row per alert, for the label review. Nothing here decides a
verdict: a label needs a person to read the evidence (rule 2, labeling guide section 6).

Columns (all computed by code):
- event_time_utc       Sysmon UtcTime (D2), else the Wazuh timestamp
- in_window            scenario whose [start_time, end_time] contains event_time_utc, else empty
- tree_scenario        scenario reached through ProcessGuid/ParentProcessGuid links from an alert
                       that is in that scenario's window (children of a scenario's process)
- operator_session     yes if the process or its parent belongs to the PowerShell session that
                       started the in-window processes (their ParentProcessGuid), else no
- empty_command        yes for "cmd.exe" /c or "powershell.exe" & {} with nothing to run
- previous_scenario / seconds_after_previous_end, next_scenario / seconds_before_next_start
- known_leak           from the adapter (D5): answer-revealing text the model would see
- image, parent_image, user, integrity, command_excerpt (first 160 characters of CommandLine)
"""
import argparse
import csv
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path, PureWindowsPath

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # so "src" imports work when run as a script

from scripts.check_lab_logs import SCENARIO_LOG, read_scenarios  # noqa: E402
from src.schema import UnifiedAlert  # noqa: E402

UNIFIED_DIR = Path("data/unified")
OUT = Path("eval/wazuh_correlation.csv")
COLUMNS = ["alert_id", "wazuh_rule_id", "wazuh_level", "rule_name", "event_time_utc", "in_window", "tree_scenario",
           "operator_session", "empty_command", "previous_scenario", "seconds_after_previous_end", "next_scenario",
           "seconds_before_next_start", "known_leak", "image", "parent_image", "user", "integrity",
           "process_guid", "parent_process_guid", "command_excerpt"]
EMPTY_COMMAND = re.compile(r'^\s*"?(?:cmd\.exe"?\s+/c|powershell\.exe"?\s+&\s+\{\s*\})\s*$', re.IGNORECASE)
EXCERPT_CHARS = 160


def load_alerts(unified_dir, dataset):
    alerts = []
    for path in sorted(Path(unified_dir).glob("wz-*.json")):
        a = UnifiedAlert.model_validate_json(path.read_text(encoding="utf-8"))
        if a.meta.get("dataset") == dataset:
            alerts.append(a)
    return sorted(alerts, key=lambda a: (a.timestamp, a.alert_id))


def name_of(path):
    return PureWindowsPath(path).name if path else ""


def in_window(t, scenarios):
    return next((s["scenario_id"] for s in scenarios if s["start"] <= t <= s["end"]), "")


def neighbours(t, scenarios):
    before = [s for s in scenarios if s["end"] < t]
    after = [s for s in scenarios if s["start"] > t]
    prev = before[-1] if before else None
    nxt = after[0] if after else None
    return (prev["scenario_id"] if prev else "", round((t - prev["end"]).total_seconds(), 3) if prev else "",
            nxt["scenario_id"] if nxt else "", round((nxt["start"] - t).total_seconds(), 3) if nxt else "")


def correlate(alerts, scenarios):
    """One fact row per alert (see the module docstring)."""
    window = {a.alert_id: in_window(a.timestamp, scenarios) for a in alerts}
    # process GUID -> scenario, seeded by in-window alerts, then extended to their children
    guid_scenario = {a.raw_log.get("ProcessGuid"): window[a.alert_id] for a in alerts
                     if window[a.alert_id] and a.raw_log.get("ProcessGuid")}
    changed = True
    while changed:
        changed = False
        for a in alerts:
            guid, parent = a.raw_log.get("ProcessGuid"), a.raw_log.get("ParentProcessGuid")
            if guid and guid not in guid_scenario and parent in guid_scenario:
                guid_scenario[guid] = guid_scenario[parent]
                changed = True
    # the operator's PowerShell: parent of the processes that started inside a scenario window
    session = {a.raw_log.get("ParentProcessGuid") for a in alerts
               if window[a.alert_id] and name_of(a.raw_log.get("ParentImage")).lower() == "powershell.exe"}
    session.discard(None)
    session_tree = set(session)
    changed = True
    while changed:
        changed = False
        for a in alerts:
            guid, parent = a.raw_log.get("ProcessGuid"), a.raw_log.get("ParentProcessGuid")
            if guid and guid not in session_tree and parent in session_tree:
                session_tree.add(guid)
                changed = True

    rows = []
    for a in alerts:
        raw = a.raw_log
        rule = a.meta.get("wazuh_rule", {})
        prev, after_prev, nxt, before_next = neighbours(a.timestamp, scenarios)
        command = raw.get("CommandLine") or ""
        rows.append({
            "alert_id": a.alert_id, "wazuh_rule_id": rule.get("id", ""), "wazuh_level": rule.get("level", ""),
            "rule_name": a.rule_name, "event_time_utc": a.timestamp.astimezone(timezone.utc).isoformat(),
            "in_window": window[a.alert_id], "tree_scenario": guid_scenario.get(raw.get("ProcessGuid"), ""),
            "operator_session": "yes" if raw.get("ParentProcessGuid") in session_tree else "no",
            "empty_command": "yes" if command and EMPTY_COMMAND.match(command) else "no",
            "previous_scenario": prev, "seconds_after_previous_end": after_prev,
            "next_scenario": nxt, "seconds_before_next_start": before_next,
            "known_leak": a.meta.get("known_leak", ""),
            "image": name_of(raw.get("Image")), "parent_image": name_of(raw.get("ParentImage")),
            "user": raw.get("User", ""), "integrity": raw.get("IntegrityLevel", ""),
            "process_guid": raw.get("ProcessGuid", ""), "parent_process_guid": raw.get("ParentProcessGuid", ""),
            "command_excerpt": " ".join(command.split())[:EXCERPT_CHARS],
        })
    return rows


def main(argv=None):
    parser = argparse.ArgumentParser(description="Correlate Wazuh alerts with the scenario log (facts only).")
    parser.add_argument("--dataset", required=True, help="collection name, e.g. s1_s20")
    parser.add_argument("--scenarios", type=Path, default=SCENARIO_LOG)
    parser.add_argument("--unified", type=Path, default=UNIFIED_DIR)
    parser.add_argument("--out", type=Path, default=OUT)
    args = parser.parse_args(argv)

    scenarios = read_scenarios(args.scenarios)
    alerts = load_alerts(args.unified, args.dataset)
    if not alerts:
        print(f"No wz-*.json alerts of collection {args.dataset} in {args.unified}")
        return 1
    rows = correlate(alerts, scenarios)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with open(args.out, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=COLUMNS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    in_win = sum(1 for r in rows if r["in_window"])
    tree = sum(1 for r in rows if r["tree_scenario"])
    print(f"{len(rows)} alerts: {in_win} inside a scenario window, {tree} linked to a scenario by window or "
          f"process tree, {sum(r['operator_session'] == 'yes' for r in rows)} in the operator's PowerShell session, "
          f"{sum(r['empty_command'] == 'yes' for r in rows)} with an empty command, "
          f"{sum(1 for r in rows if r['known_leak'])} known_leak")
    covered = sorted({r["tree_scenario"] for r in rows if r["tree_scenario"]}, key=lambda s: int(s[1:]))
    missing = [s["scenario_id"] for s in scenarios if s["scenario_id"] not in covered]
    print(f"Scenarios with at least one linked alert: {len(covered)}/{len(scenarios)}"
          + (f" (none for {', '.join(missing)})" if missing else ""))
    print(f"Wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
