"""Normal-activity baseline: what each host normally does, built once from clean alerts (D78).

Usage (scripts/build_baseline.py does the first two with Day A's alerts):
    baseline = build_baseline(alerts, name="day_a")
    sha256 = write_baseline(baseline, path)
    baseline = load_baseline(path)
    activity = find_activity(baseline, alert)      # None = never seen
    text = baseline_summary(baseline, alert)       # what L2 is told (D81)

An activity is (host, image, command line, parent image, rule name), each normalized. For each
activity the table holds count, distinct_hours, first_seen, last_seen and median_gap_minutes. The
table is frozen: nothing here adds to a baseline after it is built, so an attacker's repeated
persistence cannot teach it. The same alerts always give the same file and the same hash.

Normalization removes only what changes between two runs of the same activity. Every value it
removes is one an attacker could then change without losing the match, so it stays narrow:
- removed: GUIDs, hashes of exactly MD5/SHA-1/SHA-256 length, the file name of *.tmp files in a
  Temp folder, 0x numbers, and numbers standing alone (process IDs, counts).
- kept: Base64 blobs, IP addresses, URL ports, numbers inside paths and names, and every other
  file name in Temp. Two different encoded commands, or evil.exe and setup.exe in Temp, must stay
  two different activities.

An alert without a host or a command line has no activity: it is never in the baseline and never
matches it. Only alert.host, timestamp, rule_name and raw_log Image/CommandLine/ParentImage are
read: never meta (rule 1; the Wazuh rule ID is only in meta, so rule_name is used), never labels.
"""
import hashlib
import json
import re
from datetime import timezone
from pathlib import Path
from statistics import median

from src.agents.correlation import alert_command_line
from src.agents.timeline import short_host

ACTIVITY_FIELDS = ("host", "image", "command", "parent_image", "rule_name")

GUID = re.compile(r"\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?")
HASH = re.compile(r"\b(?:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})\b")
TEMP_FILE = re.compile(r"(\\temp\\)[^\\\s\"']+\.tmp\b")
HEX_NUMBER = re.compile(r"\b0x[0-9a-f]+\b")
# not after a letter, digit or . : / \ - and not before a letter, digit or . (keeps IPs, ports, paths, v1.0)
LONE_NUMBER = re.compile(r"(?<![\w.:/\\-])\d+(?![\w.])")


def normalize_value(text):
    """One field of an activity in the form used for matching (see the module docstring)."""
    value = " ".join(str(text or "").split()).casefold()
    value = GUID.sub("<guid>", value)
    value = HASH.sub("<hash>", value)
    value = TEMP_FILE.sub(r"\1<temp>.tmp", value)
    value = HEX_NUMBER.sub("<n>", value)
    return LONE_NUMBER.sub("<n>", value)


def activity_key(alert):
    """The alert's activity as a tuple of ACTIVITY_FIELDS values, or None if it has none."""
    host = short_host(alert.host)
    command = normalize_value(alert_command_line(alert))
    if host is None or not command:
        return None
    return (host, normalize_value(alert.raw_log.get("Image")), command,
            normalize_value(alert.raw_log.get("ParentImage")), normalize_value(alert.rule_name))


def _utc(timestamp):
    if timestamp.tzinfo is None:
        return timestamp.replace(tzinfo=timezone.utc)
    return timestamp.astimezone(timezone.utc)


def _activity(key, times):
    times = sorted(_utc(t) for t in times)
    gaps = [(later - earlier).total_seconds() / 60 for earlier, later in zip(times, times[1:])]
    return {
        **dict(zip(ACTIVITY_FIELDS, key)),
        "count": len(times),
        "distinct_hours": len({t.strftime("%Y-%m-%dT%H") for t in times}),
        "first_seen": times[0].isoformat(),
        "last_seen": times[-1].isoformat(),
        "median_gap_minutes": round(median(gaps), 1) if gaps else None,
    }


def build_baseline(alerts, name):
    """The baseline table of these alerts, as a dict ready to be written as JSON."""
    alerts = list(alerts)
    times_by_key = {}
    for alert in alerts:
        key = activity_key(alert)
        if key is not None:
            times_by_key.setdefault(key, []).append(alert.timestamp)
    ids = "\n".join(sorted(a.alert_id for a in alerts))
    return {
        "name": name,
        "alerts_used": len(alerts),
        "alerts_without_activity": len(alerts) - sum(len(t) for t in times_by_key.values()),
        "alert_ids_sha256": hashlib.sha256(ids.encode("utf-8")).hexdigest(),
        "activities": [_activity(key, times_by_key[key]) for key in sorted(times_by_key)],
    }


def write_baseline(baseline, path):
    """Write the file with fixed key order and line ends. Returns its sha256 for the run's config."""
    data = (json.dumps(baseline, indent=1, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return hashlib.sha256(data).hexdigest()


def load_baseline(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def find_activity(baseline, alert):
    """The baseline's entry for this alert's activity, or None if it was never seen."""
    key = activity_key(alert)
    if key is None:
        return None
    wanted = dict(zip(ACTIVITY_FIELDS, key))
    for activity in baseline["activities"]:
        if all(activity[f] == wanted[f] for f in ACTIVITY_FIELDS):
            return activity
    return None


def baseline_summary(baseline, alert):
    """The <host_baseline> text: counts and times only, never a value from the alert (D81)."""
    if activity_key(alert) is None:
        return "This alert has no host or no command line, so it cannot be compared with the baseline."
    activity = find_activity(baseline, alert)
    if activity is None:
        return "This exact activity was never seen on this host in the baseline."
    text = (f"This exact activity (same program, command line, parent program and rule, ignoring IDs and numbers) "
            f"was seen {activity['count']} time(s) on this host in the baseline, in {activity['distinct_hours']} "
            f"distinct hour(s), from {activity['first_seen']} to {activity['last_seen']}")
    if activity["median_gap_minutes"] is not None:
        text += f", usually {activity['median_gap_minutes']} minutes apart"
    return text + "."
