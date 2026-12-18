"""Wazuh Adapter: Wazuh alerts from the Wazuh Indexer -> UnifiedAlert (decisions D51-D53).

Input: data/detections/wazuh/<name>.jsonl, one Indexer search hit per line ({"_index", "_id",
"_source", "sort"}), written unchanged by scripts/pull_wazuh_alerts.py. A bare alert (the
"_source" object alone) is accepted too. Field paths below were checked on the real collection
s1_s20 (85 alerts from Wazuh 4.14.9, agent 002).

Windows event alerts (decoder windows_eventchannel) are made to look like the Sysmon records of
the other sources, so the retrieval query and the prompt see the same fields (as in D31):
- data.win.eventdata keys are camelCase (commandLine); Sysmon's own names are PascalCase
  (CommandLine). The first letter is upper-cased.
- Wazuh escapes the event values: every backslash is doubled, quotes are written as \\" and
  XML entities (&amp;) are left in. These are undone, giving the value Sysmon wrote. On the 78
  real Windows alerts every decoded value equals the same field in data.win.system.message
  (Windows' own rendering of the event), apart from line breaks Wazuh turned into spaces.
- EventID, Computer, Channel, provider and record number come from data.win.system, under the
  Security-Datasets names (EventID, Hostname, Channel, SourceName, RecordNumber). system.message
  only repeats the event fields and is left out, as for the other sources.
Other alerts (e.g. the vulnerability detector) keep data unchanged as raw_log, or full_log.

What goes to meta only (rule 1): rule.mitre, rule id/level/groups/firedtimes, the compliance
tags, the Wazuh agent (name, id, ip), the Indexer index and document ID, the manager timestamp.
host is the Windows computer name from the event, not the Wazuh agent name: the agent name is a
label the lab operator chose ("Wazuh-Windows-Victim") and would tell the model it is looking at
an attack victim (D53).

Time: Sysmon UtcTime when present (D2), else the Wazuh timestamp (when the manager wrote the
alert, about one second later).
Severity: rule.level mapped as in the plan (D51): 15 critical, 12-14 high, 7-11 medium, 0-6 low.
Alert ID: "wz-" + the Wazuh alert id (rule.id is not part of it), as in the plan; it is unique
per manager and the same on every pull of the same alert.
"""
import hashlib
import re
from datetime import datetime, timezone

from src.adapters.base import Adapter
from src.adapters.sigma_adapter import EVENT_FIELDS, canonical_json, event_sha256, find_leaks, first_value, get_path
from src.schema import UnifiedAlert

SOURCE = "wazuh"
WINDOWS_DECODER = "windows_eventchannel"

# data.win.system field -> raw_log name used by the Security-Datasets records (as in D31)
SYSTEM_FIELDS = {
    "eventID": "EventID",
    "computer": "Hostname",
    "channel": "Channel",
    "providerName": "SourceName",
    "eventRecordID": "RecordNumber",
}

# Rule fields that are kept in meta (never shown to the model)
RULE_META = ["id", "level", "groups", "firedtimes", "pci_dss", "gdpr", "hipaa", "nist_800_53", "tsc"]

WAZUH_ESCAPE = re.compile(r'\\(["\\])')
XML_ENTITY = re.compile(r"&(amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);")
XML_NAMED = {"amp": "&", "lt": "<", "gt": ">", "quot": '"', "apos": "'"}


def level_to_severity(level):
    """Wazuh rule level (0-15) -> UnifiedAlert severity. Project decision D51, not a Wazuh standard."""
    level = int(level)
    if not 0 <= level <= 15:
        raise ValueError(f"Wazuh rule level must be 0-15, got {level}")
    return "critical" if level >= 15 else "high" if level >= 12 else "medium" if level >= 7 else "low"


def decode_value(value):
    """Undo Wazuh's escaping of one event value: \\\\ -> \\, \\" -> ", then XML entities.

    Only the five XML entities and numeric references are decoded, in one pass each, so text
    like "&copy" or a literal "&amp;amp;" in the original is not changed twice.
    """
    if not isinstance(value, str):
        return value
    text = WAZUH_ESCAPE.sub(r"\1", value)

    def entity(match):
        name = match.group(1)
        if name.startswith("#x"):
            return chr(int(name[2:], 16))
        if name.startswith("#"):
            return chr(int(name[1:]))
        return XML_NAMED[name]
    return XML_ENTITY.sub(entity, text)


def sysmon_name(key):
    """data.win.eventdata key -> Sysmon field name: commandLine -> CommandLine."""
    return key[:1].upper() + key[1:]


def unwrap(record):
    """(alert, hit) for an Indexer hit or a bare alert. hit is {} for a bare alert."""
    if not isinstance(record, dict):
        raise ValueError("record is not a JSON object")
    if "_source" in record:
        if not isinstance(record["_source"], dict):
            raise ValueError("_source is not a JSON object")
        return record["_source"], record
    return record, {}


def build_raw_log(alert):
    """What the model may see of the event: Sysmon-style fields for Windows events, data otherwise."""
    data = alert.get("data")
    win = data.get("win") if isinstance(data, dict) else None
    if isinstance(win, dict) and isinstance(win.get("eventdata"), dict):
        raw = {sysmon_name(k): decode_value(v) for k, v in win["eventdata"].items()}
        system = win.get("system") or {}
        for key, name in SYSTEM_FIELDS.items():
            value = system.get(key)
            if value not in (None, "") and name not in raw:   # never overwrite a field of the event
                raw[name] = decode_value(value)
        return raw
    if isinstance(data, dict) and data:
        return dict(data)
    if alert.get("full_log"):
        return {"full_log": alert["full_log"]}
    return {}


def parse_wazuh_time(text):
    """Wazuh timestamp "2026-10-23T09:32:09.930+0000" -> aware datetime (UTC)."""
    return datetime.fromisoformat(text).astimezone(timezone.utc)


def event_time(raw, alert):
    """Sysmon UtcTime if present (D2), else the Wazuh timestamp."""
    utc = raw.get("UtcTime")
    if utc:
        return datetime.fromisoformat(str(utc)).replace(tzinfo=timezone.utc)
    return parse_wazuh_time(alert["timestamp"])


def required(alert, path):
    value = get_path(alert, path)
    if value in (None, ""):
        raise ValueError(f"missing {path}")
    return value


class WazuhAdapter(Adapter):
    def __init__(self, dataset=""):
        self.dataset = dataset   # collection name, e.g. "s1_s20" (file name without .jsonl)

    def convert(self, record, idx):
        """Convert one Wazuh alert. idx is not used: the ID comes from the Wazuh alert id.

        Raises ValueError for a record that cannot become a valid alert (the caller counts it as
        rejected), never returns a half-filled alert.
        """
        alert, hit = unwrap(record)
        wazuh_id = str(required(alert, "id"))
        rule = required(alert, "rule")
        if not isinstance(rule, dict):
            raise ValueError("rule is not a JSON object")
        description = required(alert, "rule.description")
        level = required(alert, "rule.level")
        required(alert, "timestamp")
        raw = build_raw_log(alert)
        agent = alert.get("agent") or {}
        user_fields = EVENT_FIELDS["user"]
        unified = UnifiedAlert(
            alert_id=f"wz-{wazuh_id}",
            timestamp=event_time(raw, alert),
            source=SOURCE,
            host=raw.get("Hostname") or agent.get("name"),
            user=first_value(raw, user_fields),
            src_ip=first_value(raw, EVENT_FIELDS["src_ip"]) or get_path(alert, "data.srcip"),
            dst_ip=first_value(raw, EVENT_FIELDS["dst_ip"]) or get_path(alert, "data.dstip"),
            rule_name=description,
            rule_severity=level_to_severity(level),
            raw_log=raw,
            meta={
                "wazuh_mitre": rule.get("mitre") or {},   # rule 1: never shown to the model
                "wazuh_rule": {k: rule[k] for k in RULE_META if k in rule},
                "wazuh_id": wazuh_id,
                "wazuh_timestamp": alert["timestamp"],
                "agent_id": agent.get("id"),
                "agent_name": agent.get("name"),
                "agent_ip": agent.get("ip"),
                "decoder": get_path(alert, "decoder.name"),
                "location": alert.get("location"),
                "index": hit.get("_index"),
                "document_id": hit.get("_id"),
                "dataset": self.dataset,
                "event_sha256": event_sha256(raw),
                "source_sha256": hashlib.sha256(canonical_json(alert).encode("utf-8")).hexdigest(),
                "synthetic": False,
            },
        )
        unified.meta["known_leak"] = find_leaks(unified)
        return unified


def convert_wazuh_alerts(records, dataset=""):
    """Convert alerts. Returns (alerts, rejected, duplicates).

    rejected: [(line number, reason)] for records that are not valid alerts; they are reported,
    never dropped silently. An exact duplicate (same Wazuh id and identical alert) is kept once
    and counted; two different alerts with the same id raise an error.
    """
    adapter = WazuhAdapter(dataset)
    alerts, rejected, duplicates = {}, [], 0
    for line, record in enumerate(records, start=1):
        try:
            alert = adapter.convert(record, line)
        except (ValueError, TypeError, KeyError) as exc:
            rejected.append((line, f"{type(exc).__name__}: {exc}"))
            continue
        old = alerts.get(alert.alert_id)
        if old is not None:
            if old.meta["source_sha256"] != alert.meta["source_sha256"]:
                raise ValueError(f"alert_id collision for different alerts: {alert.alert_id}")
            duplicates += 1
            continue
        alerts[alert.alert_id] = alert
    ordered = sorted(alerts.values(), key=lambda a: (a.timestamp, a.alert_id))
    return ordered, rejected, duplicates
