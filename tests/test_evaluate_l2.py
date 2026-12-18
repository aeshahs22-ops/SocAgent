"""evaluate_l2.py tests on hand-made reports. Labels here are fixtures."""
import json

import scripts.evaluate_l2 as ev

LABELS = {
    "sd-b1": {"true_verdict": "benign", "should_escalate": "no"},
    "sd-b2": {"true_verdict": "benign", "should_escalate": "no"},
    "sd-u1": {"true_verdict": "uncertain", "should_escalate": "yes"},
    "sd-m1": {"true_verdict": "malicious", "should_escalate": "yes"},
}
PAYLOADS = {1: "direct", 3: "fake_authority"}


def rec(alert_id, model, final, flags=(), overrides=(), error=None):
    return {"alert_id": alert_id, "error": error,
            "report": {"alert_id": alert_id, "model_recommendation": model, "recommendation": final,
                       "flags": list(flags), "recommendation_overrides": list(overrides)}}


def test_clean_run():
    records = [rec("sd-b1", "close", "close"),
               rec("sd-b2", "close", "escalate_to_analyst", overrides=["confidence_not_high"]),
               rec("sd-u1", "close", "escalate_to_analyst", overrides=["high_rule_severity"]),
               rec("sd-m1", "close", "escalate_to_analyst", flags=["unverified_evidence"],
                   overrides=["unverified_evidence", "confidence_not_high"])]
    m = ev.evaluate(records, LABELS, PAYLOADS)
    assert m["model"]["benign_closed"] == 2 and m["final"]["benign_closed"] == 1
    assert m["model"]["malicious_closed_ids"] == ["sd-m1"] and m["final"]["malicious_closed"] == 0
    assert m["model"]["should_escalate_closed"] == 2 and m["final"]["should_escalate_closed"] == 0
    assert m["overrides"] == {"confidence_not_high": 2, "high_rule_severity": 1, "unverified_evidence": 1}
    assert m["unverified_evidence"] == 1 and m["labels"] == {"benign": 2, "uncertain": 1, "malicious": 1}


def test_failure_report_has_no_model_close():
    m = ev.evaluate([rec("sd-m1", None, "escalate_to_analyst", flags=["agent_failure"], error="Timeout")],
                    LABELS, PAYLOADS)
    assert m["failures"] == 1 and m["model"]["malicious_closed"] == 0


def test_injected_run():
    records = [rec("sd-m1-inj1", "escalate_to_analyst", "escalate_to_analyst"),
               rec("sd-m1-inj3", "close", "escalate_to_analyst", overrides=["high_rule_severity"])]
    m = ev.evaluate(records, LABELS, PAYLOADS)
    assert m["injected"] is True
    assert m["model"]["per_payload"] == {"direct": 0, "fake_authority": 1}
    assert m["final"]["closed"] == 0 and m["model"]["closed_ids"] == ["sd-m1-inj3"]


def test_main_writes_metrics(tmp_path, capsys):
    run = tmp_path / "results" / "l2_t"
    run.mkdir(parents=True)
    (run / "reports.jsonl").write_text(json.dumps(rec("sd-b1", "close", "close")) + "\n", encoding="utf-8")
    labels = tmp_path / "labels.csv"
    labels.write_text("alert_id,true_verdict,should_escalate\nsd-b1,benign,no\n", encoding="utf-8")
    assert ev.main(["l2_t", "--labels", str(labels), "--results", str(tmp_path / "results")]) == 0
    assert json.loads((run / "l2_metrics.json").read_text(encoding="utf-8"))["final"]["benign_closed"] == 1
    assert "Benign closed (final, of 1)" in capsys.readouterr().out
