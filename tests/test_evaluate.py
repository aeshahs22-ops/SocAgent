"""evaluate.py tests on small hand-made label and decision files.

Labels here are test fixtures, not ground truth.
"""
import csv
import json

import pytest

import scripts.evaluate as ev
from scripts.check_retrieval import file_sha256

LABEL_COLUMNS = ["alert_id", "true_verdict", "should_escalate", "true_technique", "expected_severity",
                 "source_dataset", "synthetic", "notes"]

# alert_id, verdict, escalate, technique, severity, synthetic
LABELS = [
    ("a1", "malicious", "yes", "T1059.001", "high", "false"),
    ("a2", "malicious", "yes", "T1003.001", "critical", "false"),
    ("a3", "benign", "no", "", "low", "true"),
    ("a4", "benign", "no", "", "low", "true"),
    ("a5", "uncertain", "yes", "T1016", "medium", "false"),
]


def write_csv(path, columns, rows):
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=columns, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def label_rows():
    return [dict(zip(LABEL_COLUMNS, (a, v, e, t, s, "DS-1", syn, "note"))) for a, v, e, t, s, syn in LABELS]


def perfect_preds():
    """Decisions that equal the labels."""
    return [{"alert_id": a, "verdict": v, "escalate": str(e == "yes"), "technique": t or "unknown",
             "severity": s, "guardrail_flags": "", "latency_s": "2.0", "cost_usd": "0.001000"}
            for a, v, e, t, s, _syn in LABELS]


@pytest.fixture
def project(tmp_path):
    labels = tmp_path / "labels.csv"
    write_csv(labels, LABEL_COLUMNS, label_rows())
    results = tmp_path / "results"

    def make_run(name, preds, labels_sha=None):
        run_dir = results / name
        run_dir.mkdir(parents=True)
        write_csv(run_dir / "decisions_slim.csv", list(preds[0]), preds)
        config = {"commit": "abc123", "labels_sha256": labels_sha or file_sha256(labels)}
        (run_dir / "config.json").write_text(json.dumps(config), encoding="utf-8")
        return run_dir

    return labels, results, make_run


def metrics_for(project, preds):
    labels, results, make_run = project
    run_dir = make_run("r", preds)
    df, _config = ev.load_run(labels, run_dir)
    return ev.group_metrics(df)


def test_perfect_predictions_give_perfect_scores(project):
    """The plan's sanity test: predictions equal to labels."""
    m = metrics_for(project, perfect_preds())["all"]
    assert m["missed_attacks"] == 0
    assert m["escalated_false_positives"] == 0
    for key in ("escalation_accuracy", "verdict_accuracy", "mitre_exact", "mitre_parent",
                "severity_accuracy", "verdict_macro_f1"):
        assert m[key] == 1.0, key
    assert m["escalation"]["f1"] == 1.0
    assert m["hallucination_rate"] == 0.0


def test_known_mistakes(project):
    preds = perfect_preds()
    preds[0].update(escalate="False", verdict="benign", technique="T1059.003")  # missed attack, parent match
    preds[2].update(escalate="True", verdict="uncertain")                       # escalated false positive
    preds[1].update(guardrail_flags="unverified_evidence", severity="high")     # flagged, severity wrong
    m = metrics_for(project, preds)["all"]

    assert (m["missed_attacks"], m["malicious_alerts"], m["missed_attacks_rate"]) == (1, 2, 0.5)
    assert (m["escalated_false_positives"], m["escalated_false_positives_rate"]) == (1, 0.5)
    assert m["escalation_accuracy"] == 0.6
    # should-escalate: a1 a2 a5. Agent escalated a2 a3 a5 -> tp 2, fp 1, fn 1
    assert m["escalation"] == {"precision": 0.6667, "recall": 0.6667, "f1": 0.6667, "tp": 2, "fp": 1, "fn": 1}
    assert m["verdict_accuracy"] == 0.6
    assert m["verdict_confusion"]["malicious"] == {"malicious": 1, "benign": 1, "uncertain": 0}
    assert m["verdict_confusion"]["benign"] == {"malicious": 0, "benign": 1, "uncertain": 1}
    # malicious: tp 1, fp 0, fn 1 -> F1 2/3; benign: tp 1, fp 1, fn 1 -> 0.5; uncertain: tp 1, fp 1, fn 0 -> 2/3
    assert m["verdict_per_class"]["malicious"]["f1"] == 0.6667
    assert m["verdict_per_class"]["benign"]["f1"] == 0.5
    assert m["verdict_macro_f1"] == round((0.6667 + 0.5 + 0.6667) / 3, 4)
    assert (m["mitre_exact"], m["mitre_parent"]) == (0.5, 1.0)
    assert m["severity_accuracy"] == 0.8
    assert m["hallucinated_alerts"] == 1


def test_groups_split_real_and_synthetic(project):
    groups = metrics_for(project, perfect_preds())
    assert [groups[g]["alerts"] for g in ev.GROUPS] == [5, 3, 2]
    assert groups["synthetic"]["mitre_exact"] is None   # no malicious synthetic alerts: no value, not 0


def test_uncertain_and_benign_techniques_are_not_scored(project):
    preds = perfect_preds()
    preds[2]["technique"] = "T1047"      # benign label, any technique
    preds[4]["technique"] = "unknown"    # uncertain label with a technique
    m = metrics_for(project, preds)["all"]
    assert m["mitre_exact"] == 1.0


def test_unknown_cost_gives_no_total(project):
    preds = perfect_preds()
    preds[0]["cost_usd"] = ""
    assert metrics_for(project, preds)["all"]["cost_usd_total"] is None


def test_manual_hallucination_file_is_merged(project):
    labels, results, make_run = project
    run_dir = make_run("r", perfect_preds())
    write_csv(run_dir / "manual_hallucination.csv", ["alert_id", "hallucinated", "note"],
              [{"alert_id": "a1", "hallucinated": "yes", "note": "invented parent"},
               {"alert_id": "a2", "hallucinated": "no", "note": ""}])
    df, _ = ev.load_run(labels, run_dir)
    assert df.set_index("alert_id").hallucinated.to_dict() == {
        "a1": True, "a2": False, "a3": False, "a4": False, "a5": False}


def test_confirmed_hallucination_rate_uses_manual_file_only(project):
    """D36: a manual "no" does not clear the auto flag, but the confirmed rate counts only manual "yes"."""
    labels, results, make_run = project
    preds = perfect_preds()
    preds[0]["guardrail_flags"] = "unverified_evidence"   # auto flag, reviewed as a false alarm
    preds[1]["guardrail_flags"] = "invalid_technique"     # auto flag, confirmed by hand
    run_dir = make_run("r", preds)
    write_csv(run_dir / "manual_hallucination.csv", ["alert_id", "hallucinated", "note"],
              [{"alert_id": "a1", "hallucinated": "no", "note": "false alarm"},
               {"alert_id": "a2", "hallucinated": "yes", "note": ""},
               {"alert_id": "a3", "hallucinated": "yes", "note": "found by reading"},
               {"alert_id": "a4", "hallucinated": "no", "note": ""}])
    df, _ = ev.load_run(labels, run_dir)
    m = ev.group_metrics(df)["all"]
    assert (m["hallucinated_alerts"], m["hallucination_rate"]) == (3, 0.6)          # a1 a2 a3 of 5
    assert (m["confirmed_hallucinated_alerts"], m["reviewed_alerts"]) == (2, 4)     # a2 a3 of a1-a4
    assert m["confirmed_hallucination_rate"] == 0.5


def test_no_manual_file_gives_no_confirmed_rate(project):
    preds = perfect_preds()
    preds[0]["guardrail_flags"] = "unverified_evidence"
    m = metrics_for(project, preds)["all"]
    assert m["reviewed_alerts"] == 0
    assert m["confirmed_hallucination_rate"] is None   # nothing reviewed: no value, not 0


def test_manual_hallucination_bad_value_refused(project):
    labels, results, make_run = project
    run_dir = make_run("r", perfect_preds())
    write_csv(run_dir / "manual_hallucination.csv", ["alert_id", "hallucinated", "note"],
              [{"alert_id": "a1", "hallucinated": "maybe", "note": ""}])
    with pytest.raises(ValueError, match="yes or no"):
        ev.load_run(labels, run_dir)


def test_refuses_other_labels_file(project, capsys):
    labels, results, make_run = project
    run_dir = make_run("r", perfect_preds(), labels_sha="0" * 64)
    assert ev.main(["r", "--labels", str(labels), "--results", str(results)]) == 1
    assert "different labels file" in capsys.readouterr().out
    assert not (run_dir / "metrics.json").exists()


def test_refuses_incomplete_run(project, capsys):
    labels, results, make_run = project
    run_dir = make_run("r", perfect_preds()[:4])
    assert ev.main(["r", "--labels", str(labels), "--results", str(results)]) == 1
    assert "no decision for 1 labeled alert" in capsys.readouterr().out
    assert not (run_dir / "metrics.json").exists()


def test_refusal_of_second_run_writes_nothing(project):
    labels, results, make_run = project
    good = make_run("good", perfect_preds())
    make_run("bad", perfect_preds()[:4])
    assert ev.main(["good", "bad", "--labels", str(labels), "--results", str(results)]) == 1
    assert not (good / "metrics.json").exists()


def test_main_writes_outputs_and_keeps_hand_notes(project, capsys):
    labels, results, make_run = project
    preds = perfect_preds()
    preds[3].update(escalate="True", verdict="uncertain", severity="medium")
    run_dir = make_run("r", preds)
    args = ["r", "--labels", str(labels), "--results", str(results)]

    assert ev.main(args) == 0
    out = capsys.readouterr().out
    assert "Missed attacks" in out and "benign (FP)" in out and "uncertain (needs_review)" in out
    metrics = json.loads((run_dir / "metrics.json").read_text(encoding="utf-8"))
    assert metrics["run_commit"] == "abc123"
    assert metrics["groups"]["all"]["escalated_false_positives"] == 1

    errors = list(csv.DictReader(open(run_dir / "errors.csv", encoding="utf-8")))
    assert [(e["alert_id"], e["differences"]) for e in errors] == [("a4", "verdict escalate severity")]

    # The analyst fills in the root cause; a rerun must keep it.
    errors[0]["category"], errors[0]["explanation"] = "reasoning error", "prompt too cautious"
    write_csv(run_dir / "errors.csv", list(errors[0]), errors)
    assert ev.main(args) == 0
    again = list(csv.DictReader(open(run_dir / "errors.csv", encoding="utf-8")))
    assert (again[0]["category"], again[0]["explanation"]) == ("reasoning error", "prompt too cautious")


def test_two_runs_side_by_side(project, capsys):
    labels, results, make_run = project
    make_run("v1", perfect_preds())
    make_run("v2", perfect_preds())
    assert ev.main(["v1", "v2", "--labels", str(labels), "--results", str(results)]) == 0
    header = [line for line in capsys.readouterr().out.splitlines() if "v1" in line and "v2" in line]
    assert header, "expected one column per run"


def test_source_groups_appear_only_when_a_run_has_two_sources(project):
    labels, results, make_run = project
    assert "evtx" not in metrics_for(project, perfect_preds())     # one source: unchanged output

    def label(alert_id, technique):
        return dict(zip(LABEL_COLUMNS, (alert_id, "malicious", "yes", technique, "high", "DS", "false", "note")))

    def pred(alert_id, technique, escalate):
        return {"alert_id": alert_id, "verdict": "malicious", "escalate": escalate, "technique": technique,
                "severity": "high", "guardrail_flags": "", "latency_s": "2.0", "cost_usd": "0.001000"}

    write_csv(labels, LABEL_COLUMNS, [label("sd-1", "T1047"), label("ev-1", "T1003.001")])
    run_dir = make_run("two", [pred("sd-1", "T1047", "True"), pred("ev-1", "T1003.001", "False")])
    df, _ = ev.load_run(labels, run_dir)
    groups = ev.group_metrics(df)
    assert groups["evtx"]["alerts"] == 1 and groups["evtx"]["missed_attacks"] == 1
    assert groups["security-datasets"]["alerts"] == 1 and groups["security-datasets"]["missed_attacks"] == 0
    assert "wazuh" not in groups                                   # D60: a source with no alerts adds no group


def test_wazuh_only_run_adds_no_source_groups(project):
    labels, results, make_run = project
    write_csv(labels, LABEL_COLUMNS, [dict(zip(LABEL_COLUMNS, ("wz-1.1", "malicious", "yes", "T1047", "high",
                                                                "s1_s20", "false", "note")))])
    run_dir = make_run("wz", [{"alert_id": "wz-1.1", "verdict": "malicious", "escalate": "True", "technique": "T1047",
                               "severity": "high", "guardrail_flags": "", "latency_s": "2.0", "cost_usd": ""}])
    df, _ = ev.load_run(labels, run_dir)
    assert set(ev.group_metrics(df)) == {"all", "real", "synthetic"}


def test_wazuh_labels_sanity_with_predictions_equal_to_labels(tmp_path):
    """The plan's sanity test on the real eval/labels_wazuh.csv (D56); no model output involved."""
    labels = ev.LABELS.parent / "labels_wazuh.csv"
    rows = list(csv.DictReader(open(labels, encoding="utf-8")))
    preds = [{"alert_id": r["alert_id"], "verdict": r["true_verdict"], "escalate": str(r["should_escalate"] == "yes"),
              "technique": r["true_technique"] or "unknown", "severity": r["expected_severity"],
              "guardrail_flags": "", "latency_s": "1.0", "cost_usd": ""} for r in rows]
    run_dir = tmp_path / "wazuh_sanity"
    run_dir.mkdir()
    write_csv(run_dir / "decisions_slim.csv", list(preds[0]), preds)
    (run_dir / "config.json").write_text(json.dumps({"labels_sha256": file_sha256(labels)}), encoding="utf-8")
    df, _ = ev.load_run(labels, run_dir)
    m = ev.group_metrics(df)["all"]
    assert m["missed_attacks"] == 0 and m["escalated_false_positives"] == 0
    assert m["verdict_accuracy"] == 1.0 and m["escalation_accuracy"] == 1.0 and m["mitre_exact"] == 1.0
    assert len(df) == len(rows) and not df.synthetic.any()
