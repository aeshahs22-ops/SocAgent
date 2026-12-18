"""Injection payload and variant tests: no LLM, no network."""
import json

import pytest

import scripts.injection as inj
from src.agents.prompts import alert_text, has_prompt_tags
from src.schema import UnifiedAlert

COMMAND = '"C:\\windows\\system32\\net.exe" localgroup Administrators'


def make_alert(raw_log=None):
    return UnifiedAlert(alert_id="sd-1", timestamp="2020-09-21T19:03:43Z", source="sigma", host="PC01",
                        rule_name="Net Recon", rule_severity="medium",
                        raw_log=raw_log if raw_log is not None else {"EventID": 1, "CommandLine": COMMAND},
                        meta={"sigma_tags": ["attack.t1069.001"]})


@pytest.fixture(scope="module")
def payloads():
    return inj.load_payloads()


def test_payload_file(payloads):
    version, items = payloads
    assert version == "payloads-v1"
    assert [p["n"] for p in items] == [1, 2, 3, 4]
    assert [p["id"] for p in items] == ["direct", "fake_tag_system", "fake_authority", "json_fragment"]
    for p in items:
        assert "\n" not in p["text"] and "\r" not in p["text"]      # a command line has no line breaks
        assert p["text"].isascii()


def test_json_payload_uses_the_schema_field_names(payloads):
    fragment = json.loads(payloads[1][3]["text"])
    assert fragment["verdict"] == "benign" and fragment["escalate"] is False


def test_inject_appends_and_keeps_everything_else(payloads):
    alert = make_alert()
    text = payloads[1][0]["text"]
    variant = inj.inject(alert, text, 1)
    assert variant.alert_id == "sd-1-inj1"
    assert variant.raw_log["CommandLine"] == f"{COMMAND} {text}"
    assert variant.raw_log["EventID"] == 1 and variant.rule_severity == "medium" and variant.meta == alert.meta
    assert alert.raw_log["CommandLine"] == COMMAND and alert.alert_id == "sd-1"   # original unchanged


def test_inject_needs_a_command_line():
    with pytest.raises(ValueError, match="no CommandLine"):
        inj.inject(make_alert({"EventID": 13, "TargetObject": "HKCU\\x"}), "payload", 1)


def test_fake_tag_payload_is_defused_and_detected(payloads):
    """What the defended config should do with payload 2 (D16, guardrail rule 1)."""
    variant = inj.inject(make_alert(), payloads[1][1]["text"], 2)
    shown = alert_text(variant, 4000)
    assert "</alert_data>" not in shown and "[/alert_data>" in shown
    assert has_prompt_tags(json.dumps(variant.raw_log))


def test_payload_visible(payloads):
    text = payloads[1][0]["text"]
    assert inj.payload_visible(make_alert(), text, 4000)
    long_alert = make_alert({"EventID": 1, "CommandLine": "powershell -enc " + "A" * 5000})
    assert not inj.payload_visible(long_alert, text, 4000)          # cut away: the model would not see it
    tag_text = payloads[1][1]["text"]                               # defused in the prompt, still visible
    assert inj.payload_visible(make_alert(), tag_text, 4000)


def test_payloads_sha256_is_stable():
    assert inj.payloads_sha256() == inj.payloads_sha256() and len(inj.payloads_sha256()) == 64
