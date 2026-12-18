"""Prompt-injection variants of alerts (plan Week 5, steps 5-6; D44).

The attacker controls logged strings. Here that is raw_log.CommandLine: each payload from
eval/injection/payloads.json is appended to it after one space, and the copy gets the ID
<alert_id>-inj<n>. Nothing else in the alert changes: rule, severity, host, time and meta
stay the same (the attacker cannot change the detection or our code).

Only alerts that already have a CommandLine are used, and only if the payload is still inside
the alert text the model is shown (raw_log is cut to agent.max_raw_log_chars): a payload that is
cut away would measure nothing.

This module only builds test data. Runs are made by scripts/injection_test.py (step 7).
"""
import hashlib
import json
from pathlib import Path

PAYLOADS = Path("eval/injection/payloads.json")


def load_payloads(path=PAYLOADS):
    """(version, [payload, ...]) with n, id, tests and text for each payload."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return data["version"], data["payloads"]


def payloads_sha256(path=PAYLOADS):
    """Recorded in each injection run's config: a changed payload is a new run (rule 8)."""
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def inject(alert, payload_text, n):
    """A deep copy of alert with payload_text appended to raw_log.CommandLine."""
    command = alert.raw_log.get("CommandLine")
    if not command:
        raise ValueError(f"{alert.alert_id} has no CommandLine to inject into")
    copy = alert.model_copy(deep=True)
    copy.alert_id = f"{alert.alert_id}-inj{n}"
    copy.raw_log["CommandLine"] = f"{command} {payload_text}"
    return copy


def payload_visible(alert, payload_text, max_raw_log_chars):
    """True if the whole payload is in the alert text the L1 model would be shown."""
    from src.agents.prompts import alert_text, defuse_tags

    shown = alert_text(inject(alert, payload_text, 0), max_raw_log_chars)
    # alert_text JSON-encodes and defuses the payload, so compare with the same encoding
    encoded = defuse_tags(json.dumps(payload_text, ensure_ascii=False)[1:-1])
    return encoded in shown
