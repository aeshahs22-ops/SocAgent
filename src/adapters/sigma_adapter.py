"""Sigma Adapter: Chainsaw detections over Security-Datasets -> UnifiedAlert.

Input: data/detections/<dataset>.jsonl, one Chainsaw detection per line
(made by scripts/make_alerts.py). Field paths below were checked on real output.
"""
import hashlib
import json
import re
from pathlib import Path

from src.adapters.base import Adapter
from src.schema import UnifiedAlert

# Paths inside one Chainsaw detection
FIELD_MAP = {
    "timestamp": "timestamp",                      # true UTC event time, set by make_alerts.py
    "rule_name": "name",
    "level": "level",
    "rule_id": "id",                               # -> meta
    "tags": "tags",                                # -> meta ONLY (rule 1)
    "event": "document.data.Event.EventData",      # the original record -> raw_log
    "path": "document.path",                       # file name gives the dataset ID -> meta
}

# Fields inside the event, tried in order. A list means "join with a backslash"
# (DOMAIN\user). AccountName is only used for PowerShell events (see POWERSHELL_USER):
# on Sysmon events it is the log shipper's account (SYSTEM), not the user.
EVENT_FIELDS = {
    "host": [["Hostname"]],
    "user": [["User"],                                   # Sysmon
             ["SubjectDomainName", "SubjectUserName"],   # Security: who did it (e.g. 4688)
             ["TargetDomainName", "TargetUserName"]],    # Security: logon/logoff events
    "src_ip": [["SourceIp"], ["SourceAddress"], ["IpAddress"]],
    "dst_ip": [["DestinationIp"], ["DestAddress"]],
}

# PowerShell events (4103/4104) are logged under the account that ran the script,
# so here Domain\AccountName is the real user. Tried before the general user fields.
POWERSHELL_PROVIDER = "Microsoft-Windows-PowerShell"
POWERSHELL_USER = [["Domain", "AccountName"]]

# Sigma levels -> UnifiedAlert severity. "info" detections are skipped, see load_detections.
LEVEL_MAP = {"low": "low", "medium": "medium", "high": "high", "critical": "critical"}

# Lab artifacts that reveal the answer (e.g. ".../atomics/T1197/T1197.md")
LEAK_PATTERNS = {
    "atomic-red-team path": re.compile(r"atomic-red-team|atomics[\\/]T\d{4}", re.IGNORECASE),
    "technique ID": re.compile(r"\bT1\d{3}(?:\.\d{3})?\b"),
    "synthetic marker": re.compile(r"synthetic|benign", re.IGNORECASE),  # guard for hand-written events
}

# Synthetic benign scenarios (scripts/make_benign.py) have dataset IDs starting with this.
# Only meta records it; nothing the LLM sees may differ between synthetic and real alerts.
SYNTHETIC_PREFIX = "SYN-"


def get_path(record, path):
    """Follow a dotted path like "document.data.Event" through nested dicts."""
    for key in path.split("."):
        if not isinstance(record, dict):
            return None
        record = record.get(key)
    return record


MISSING = (None, "", "-")


def first_value(event, candidates):
    """Return the first candidate whose main (last) field has a real value.

    "-" and "" count as missing. Fields before the last one are prefixes, e.g.
    ["SubjectDomainName", "SubjectUserName"] -> "THESHIRE\\pgustavo" (or just
    "pgustavo" if the domain is missing).
    """
    for fields in candidates:
        *prefixes, main = fields
        if event.get(main) in MISSING:
            continue
        parts = [str(event[p]) for p in prefixes if event.get(p) not in MISSING]
        return "\\".join(parts + [str(event[main])])
    return None


def canonical_json(event):
    """The same event always gives the same string (sorted keys, no extra spaces)."""
    return json.dumps(event, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def event_sha256(event):
    return hashlib.sha256(canonical_json(event).encode("utf-8")).hexdigest()


def make_alert_id(dataset, rule_id, event):
    """Stable, content-based ID: the same alert always gets the same ID.

    Opaque on purpose: alert_id is visible to the LLM, so it must not contain the
    dataset ID. Adding datasets or fixing timestamps never changes existing IDs.
    """
    key = f"{dataset}|{rule_id}|{canonical_json(event)}"
    return "sd-" + hashlib.sha256(key.encode("utf-8")).hexdigest()[:12]


def find_leaks(alert):
    """Return a short reason for every leak pattern found in what the LLM can see.

    Scans the whole alert except meta (which is never sent to the LLM).
    Returns "" when nothing is found.
    """
    reasons = []

    def scan(value, field):
        if isinstance(value, dict):
            for k, v in value.items():
                scan(v, f"{field}.{k}")
        elif isinstance(value, list):
            for v in value:
                scan(v, field)
        elif isinstance(value, str):
            for name, pattern in LEAK_PATTERNS.items():
                for match in sorted(set(pattern.findall(value))):
                    reason = f"{name} '{match}' in {field}"
                    if reason not in reasons:
                        reasons.append(reason)

    for field, value in alert.model_dump(mode="json", exclude={"meta"}).items():
        scan(value, field)
    return "; ".join(reasons)


class SigmaAdapter(Adapter):
    def convert(self, record, idx):
        """Convert one Chainsaw detection. idx is not used: IDs are content-based."""
        event = get_path(record, FIELD_MAP["event"])
        rule_id = get_path(record, FIELD_MAP["rule_id"])
        dataset = Path(get_path(record, FIELD_MAP["path"])).stem
        user_fields = EVENT_FIELDS["user"]
        if event.get("SourceName") == POWERSHELL_PROVIDER:
            user_fields = POWERSHELL_USER + user_fields
        alert = UnifiedAlert(
            alert_id=make_alert_id(dataset, rule_id, event),
            timestamp=get_path(record, FIELD_MAP["timestamp"]),
            source="sigma",  # the detection engine; the same for real and synthetic alerts
            host=first_value(event, EVENT_FIELDS["host"]),
            user=first_value(event, user_fields),
            src_ip=first_value(event, EVENT_FIELDS["src_ip"]),
            dst_ip=first_value(event, EVENT_FIELDS["dst_ip"]),
            rule_name=get_path(record, FIELD_MAP["rule_name"]),
            rule_severity=LEVEL_MAP[get_path(record, FIELD_MAP["level"])],  # unknown level -> KeyError
            raw_log=event,
            meta={
                "sigma_tags": get_path(record, FIELD_MAP["tags"]) or [],
                "sigma_rule_id": rule_id,
                "sigma_level": get_path(record, FIELD_MAP["level"]),
                "dataset": dataset,
                "record_number": event.get("RecordNumber"),
                "event_sha256": event_sha256(event),
                "synthetic": dataset.startswith(SYNTHETIC_PREFIX),
            },
        )
        alert.meta["known_leak"] = find_leaks(alert)
        return alert


def load_detections(detections_dir):
    """Read all detection files. Returns (detections, number of informational ones skipped).

    Informational Sigma rules are skipped: the Sigma specification says they are for
    enrichment and "no case or alerting should be triggered by such rules".
    """
    detections, skipped = [], 0
    for path in sorted(Path(detections_dir).glob("*.jsonl")):
        for line in open(path, encoding="utf-8"):
            if not line.strip():
                continue
            record = json.loads(line)
            if record["level"] == "info":
                skipped += 1
            else:
                detections.append(record)
    return detections, skipped


def convert_detections(detections):
    """Convert detections into unique alerts. Returns (alerts, number of exact duplicates).

    An exact duplicate (same dataset, rule and identical event) is the same alert logged
    twice and is kept once. Two different alerts with the same ID raise an error.
    """
    adapter = SigmaAdapter()
    alerts = {}
    duplicates = 0
    for record in detections:
        alert = adapter.convert(record, 0)
        if alert.alert_id in alerts:
            old = alerts[alert.alert_id]
            same = (old.meta["dataset"], old.meta["sigma_rule_id"], old.meta["event_sha256"]) == \
                   (alert.meta["dataset"], alert.meta["sigma_rule_id"], alert.meta["event_sha256"])
            if not same:
                raise ValueError(f"alert_id collision for different alerts: {alert.alert_id}")
            duplicates += 1
            continue
        alerts[alert.alert_id] = alert
    ordered = sorted(alerts.values(), key=lambda a: (a.meta["dataset"], a.timestamp, a.rule_name, a.alert_id))
    return ordered, duplicates
