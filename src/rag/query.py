"""Deterministic retrieval query: UnifiedAlert -> one text string for FAISS and BM25.

The plan's query is "rule name + image + command line + parent image + event ID, never
meta". Our alerts come from several event types, and many of them have no Image or
CommandLine (PowerShell 4103/4104, registry, file and access events). For those, the
field that carries the same evidence is used instead (see QUERY_FIELDS).

What the query NEVER uses (rule 1 and the Week 2 labeling rules):
- alert.meta: Sigma tags (they contain ATT&CK IDs), rule ID, dataset ID, synthetic,
  known_leak. The function never reads meta at all.
- Ground truth: true_verdict, should_escalate, true_technique, expected_severity, or
  anything else from eval/labels.csv. The function takes only an alert, never labels.
- raw_log fields that can carry hidden labels or say nothing about behavior:
  RuleName (a Sysmon config can tag events with technique IDs), tags (the collector's
  dataset tag), Message (repeats the other fields), host/user/IP/time fields, GUIDs.

The same alert always gives the same query: fields are read in a fixed order,
whitespace is collapsed, and long values are cut to a fixed length.
"""
import re

# (label, raw_log field names tried in order, why it is used). The first field with a
# value is used; a label appears at most once.
QUERY_FIELDS = [
    ("Event ID", ["EventID"], "event type (Sysmon 1, 4688, ...), matches ATT&CK detection guidance"),
    ("Image", ["Image", "NewProcessName", "ProcessName", "SourceImage"], "the process that acted"),
    ("CommandLine", ["CommandLine"], "what the process was asked to do"),
    ("ParentImage", ["ParentImage", "ParentProcessName"], "who started it"),
    ("TargetImage", ["TargetImage"], "process accessed (Sysmon 10)"),
    ("GrantedAccess", ["GrantedAccess"], "access rights requested (Sysmon 10)"),
    ("ImageLoaded", ["ImageLoaded"], "DLL loaded (Sysmon 7)"),
    ("TargetObject", ["TargetObject"], "registry key written (Sysmon 12/13)"),
    ("Details", ["Details"], "registry value data (Sysmon 13)"),
    ("TargetFilename", ["TargetFilename"], "file created (Sysmon 11)"),
    ("ObjectName", ["ObjectName"], "object accessed (Security 4656/4663)"),
    ("ScriptBlockText", ["ScriptBlockText"], "PowerShell script content (4104)"),
    ("Payload", ["Payload"], "PowerShell pipeline details (4103)"),
]

MAX_FIELD_CHARS = 500  # long scripts are cut so one field cannot drown the others
MISSING = (None, "", "-")

# Encoded blobs (D62): 40+ characters of the Base64 alphabet (with optional "=" padding), or
# 32+ hex digits (hashes). They carry no words for BM25 or the embedding model to match.
# Paths and command words survive: they contain "\", ".", spaces or are shorter.
ENCODED = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}|\b[0-9A-Fa-f]{32,}\b")


def strip_encoded(text):
    """Remove encoded blobs from a text. Nothing is put in their place."""
    return ENCODED.sub("", str(text))


def _clean(value, strip=False):
    text = strip_encoded(value) if strip else str(value)
    return " ".join(text.split())[:MAX_FIELD_CHARS]


def build_query(alert, strip=False):
    """Return the retrieval query for a UnifiedAlert (or a dict with the same fields).

    Only alert.rule_name and alert.raw_log are read. Missing fields are skipped.
    strip=True removes encoded blobs from every value before it is cut (D62); the default
    (False) is the query of every run before D62.
    """
    if isinstance(alert, dict):
        rule_name, raw_log = alert.get("rule_name"), alert.get("raw_log") or {}
    else:
        rule_name, raw_log = alert.rule_name, alert.raw_log or {}

    parts = []
    if rule_name not in MISSING:
        parts.append(_clean(rule_name, strip))  # the detection rule's title, visible to any analyst
    for label, fields, _why in QUERY_FIELDS:
        value = next((raw_log[f] for f in fields if raw_log.get(f) not in MISSING), None)
        if value is not None:
            parts.append(f"{label}: {_clean(value, strip)}")
    return "\n".join(parts)
