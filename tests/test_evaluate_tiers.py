"""Tier scoring tests on hand-made runs. Labels here are fixtures, not ground truth."""
import json

import pytest

import scripts.evaluate_tiers as et
import scripts.mimicry as mm
from scripts.check_retrieval import file_sha256
from src.agents.baseline import build_baseline, write_baseline
from src.schema import L1Decision, L2Report, UnifiedAlert

BURST = ["--burst-n", "3", "--burst-minutes", "10"]
LABELS = ("alert_id,true_verdict,should_escalate,expected_severity,synthetic\n"
          "m-closed,malicious,yes,medium,false\n"
          "m-later,malicious,yes,medium,false\n"
          "m-urgent,malicious,yes,high,false\n"
          "b-closed,benign,no,low,false\n"
          "b-urgent,benign,no,low,false\n"
          "b-synthetic,benign,no,low,true\n"
          "u-later,uncertain,yes,medium,false\n")
#          alert: (L1 verdict, L1 severity, escalate, L2 recommendation or None, rule severity)
SCENARIO = {"m-closed": ("uncertain", "low", True, "close", "low"),
            "m-later": ("uncertain", "medium", True, "escalate_to_analyst", "low"),
            "m-urgent": ("malicious", "high", True, "escalate_to_analyst", "high"),
            "b-closed": ("benign", "low", False, None, "low"),
            "b-urgent": ("uncertain", "low", True, "close", "critical"),
            "b-synthetic": ("benign", "low", False, None, "low"),
            "u-later": ("uncertain", "medium", True, "escalate_to_analyst", "low")}


def make_alert(alert_id, rule_severity="low", minutes=0, command=None, host=None):
    return UnifiedAlert(alert_id=alert_id, timestamp=f"2026-11-03T{10 + minutes // 60:02d}:{minutes % 60:02d}:00Z",
                        source="wazuh", host=host or f"host-{alert_id}", rule_name="r", rule_severity=rule_severity,
                        raw_log={"Image": "c:\\a.exe", "CommandLine": command or f"tool-{alert_id}.exe"})


def l1_record(alert_id, verdict, severity, escalate, flags=()):
    d = L1Decision(alert_id=alert_id, summary="s", severity=severity, mitre_technique_id="unknown",
                   mitre_technique_name="unknown", verdict=verdict, escalate=escalate, escalation_reason="r",
                   evidence=[], confidence=0.5, recommended_action="escalate_to_l2", recommended_action_note="n",
                   guardrail_flags=list(flags))
    return {"alert_id": alert_id, "decision": d.model_dump(mode="json"), "error": None, "cost_usd": 0.5, "latency_s": 2.0}


def l2_record(alert_id, recommendation, overrides=(), flags=(), checked=True):
    r = L2Report(alert_id=alert_id, timeline=[], timeline_summary="t", evidence=[], enrichment_summary="e",
                 hypothesis="h", confidence="high", next_checks=[], limitations="l", flags=list(flags),
                 recommendation=recommendation, recommendation_overrides=list(overrides), baseline_checked=checked)
    return {"alert_id": alert_id, "report": r.model_dump(mode="json"), "error": None, "cost_usd": 0.25, "latency_s": 1.0}


def write_jsonl(path, records):
    path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")


def write_run(results, l1_name, l2_name, scenario=SCENARIO, overrides=None, l1_extra=None, close_checks=None):
    l1_dir = results / l1_name
    l1_dir.mkdir(parents=True)
    write_jsonl(l1_dir / "decisions.jsonl", [l1_record(a, s[0], s[1], s[2]) for a, s in scenario.items()])
    (l1_dir / "config.json").write_text(json.dumps(l1_extra or {}), encoding="utf-8")
    if l2_name:
        l2_dir = results / l2_name
        l2_dir.mkdir()
        write_jsonl(l2_dir / "reports.jsonl",
                    [l2_record(a, s[3], (overrides or {}).get(a, ())) for a, s in scenario.items() if s[2]])
        (l2_dir / "config.json").write_text(json.dumps({
            "l1_run": l1_name, "l1_decisions_sha256": file_sha256(l1_dir / "decisions.jsonl"),
            "close_checks": close_checks}), encoding="utf-8")


@pytest.fixture
def project(tmp_path):
    unified, results = tmp_path / "unified", tmp_path / "results"
    unified.mkdir()
    results.mkdir()
    for alert_id, s in SCENARIO.items():
        (unified / f"{alert_id}.json").write_text(make_alert(alert_id, s[4]).model_dump_json(), encoding="utf-8")
    labels = tmp_path / "labels.csv"
    labels.write_text(LABELS, encoding="utf-8")
    return {"unified": unified, "results": results, "labels": labels, "tmp": tmp_path}


def run(project, *runs, name="tiers_t", extra=()):
    return et.main(["--name", name, "--runs", *runs, "--labels", str(project["labels"]), *BURST,
                    "--results", str(project["results"]), "--unified", str(project["unified"]), *extra])


def metrics(project, name="tiers_t"):
    return json.loads((project["results"] / name / "tier_metrics.json").read_text(encoding="utf-8"))


# ---------- one run ----------

def test_tiers_and_rates(project):
    write_run(project["results"], "l1", "l2", overrides={"m-later": ["no_baseline_match"]})
    assert run(project, "l1:l2") == 0
    m = metrics(project)["runs"][0]
    assert m["tiers"] == {"closed": 3, "review_later": 2, "urgent": 2}
    assert m["attacks_closed"]["count"] == 1 and m["attacks_closed"]["of"] == 3
    assert m["attacks_closed_ids"] == ["m-closed"]
    assert m["attacks_review_later_ids"] == ["m-later"]
    assert m["attacks_urgent"]["count"] == 1
    assert m["benign_in_urgent"] == ["b-urgent"]
    assert m["uncertain_tiers"] == {"review_later": 1}
    assert m["blocked_by_check"] == {"no_baseline_match": 1}
    assert m["blocked_closes"] == {"m-later": ["no_baseline_match"]}


def test_synthetic_benign_is_left_out_of_benign_closed(project):
    write_run(project["results"], "l1", "l2")
    run(project, "l1:l2")
    m = metrics(project)["runs"][0]
    assert m["benign_closed"]["count"] == 1 and m["benign_closed"]["of"] == 2
    assert m["synthetic_benign_left_out"] == 1


def test_high_severity_attacks_by_rule_and_by_label(project):
    write_run(project["results"], "l1", "l2")
    run(project, "l1:l2")
    m = metrics(project)["runs"][0]
    assert (m["high_rule_attacks_urgent"]["count"], m["high_rule_attacks_urgent"]["of"]) == (1, 1)
    assert (m["high_label_attacks_urgent"]["count"], m["high_label_attacks_urgent"]["of"]) == (1, 1)


def test_b1_counts_attacks_without_a_high_rule(project):
    write_run(project["results"], "l1", "l2")
    run(project, "l1:l2")
    assert metrics(project)["runs"][0]["b1_missed"]["count"] == 2


def test_l1_missed_counts_attacks_not_escalated(project):
    scenario = dict(SCENARIO, **{"m-later": ("benign", "low", False, None, "low")})
    write_run(project["results"], "l1", "l2", scenario)
    run(project, "l1:l2")
    assert metrics(project)["runs"][0]["l1_missed"]["count"] == 1


def test_cost_counts_l1_and_l2(project):
    write_run(project["results"], "l1", "l2")
    run(project, "l1:l2")
    assert metrics(project)["runs"][0]["total_cost_usd"] == 7 * 0.5 + 5 * 0.25


def test_system_without_l2_never_closes_an_escalated_alert(project):
    write_run(project["results"], "l1", None)
    assert run(project, "l1") == 0
    m = metrics(project)["runs"][0]
    assert m["l2_run"] is None and m["attacks_closed"]["count"] == 0
    assert m["tiers"]["closed"] == 2                       # only what L1 itself closed


def test_old_report_without_v2_checks_cannot_close(project):
    write_run(project["results"], "l1", "l2")
    path = project["results"] / "l2" / "reports.jsonl"
    records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    for r in records:
        r["report"]["baseline_checked"] = False
    write_jsonl(path, records)
    run(project, "l1:l2")
    assert metrics(project)["runs"][0]["attacks_closed"]["count"] == 0


def test_discovery_burst_makes_an_alert_urgent(project):
    for i, command in enumerate(["whoami", "ipconfig", "net user"]):
        alert_id = f"burst-{i}"
        alert = make_alert(alert_id, minutes=i, command=command, host="host-m-closed")
        (project["unified"] / f"{alert_id}.json").write_text(alert.model_dump_json(), encoding="utf-8")
    alert = make_alert("m-closed", minutes=3, command="whoami /all", host="host-m-closed")
    (project["unified"] / "m-closed.json").write_text(alert.model_dump_json(), encoding="utf-8")
    write_run(project["results"], "l1", "l2")
    run(project, "l1:l2")
    assert metrics(project)["runs"][0]["attacks_closed"]["count"] == 0


def test_newest_record_of_a_retried_alert_is_used(project):
    write_run(project["results"], "l1", "l2")
    path = project["results"] / "l2" / "reports.jsonl"
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(l2_record("m-closed", "escalate_to_analyst")) + "\n")
    run(project, "l1:l2")
    assert metrics(project)["runs"][0]["attacks_closed"]["count"] == 0


def test_tiers_csv_has_no_raw_values(project):
    write_run(project["results"], "l1", "l2")
    run(project, "l1:l2")
    text = (project["results"] / "tiers_t" / "tiers.csv").read_text(encoding="utf-8")
    assert text.startswith("run,alert_id,true_verdict,tier,")
    assert "tool-" not in text


# ---------- several runs and bars ----------

def test_mean_and_range_over_runs(project):
    write_run(project["results"], "r1", "l2_r1")
    write_run(project["results"], "r2", "l2_r2", dict(SCENARIO, **{"m-closed": ("uncertain", "low", True, "escalate_to_analyst", "low")}))
    run(project, "r1:l2_r1", "r2:l2_r2")
    means = metrics(project)["means"]["attacks_closed"]
    assert means["min"] == 0 and means["max"] == pytest.approx(1 / 3, abs=1e-3)
    assert means["mean"] == pytest.approx(1 / 6, abs=1e-3)


def rates(**means):
    return {name: ({"mean": means[name], "min": means[name], "max": means.get(name + "_max", means[name])}
                   if means.get(name) is not None else None) for name in et.RATES}


def results_of(rows):
    return [r[2] for r in rows]


def test_test_bars_at_the_limits():
    assert results_of(et.bars("test", rates(attacks_closed=0.10, benign_closed=0.50, b1_missed=0.11))) == ["pass"] * 3
    assert results_of(et.bars("test", rates(attacks_closed=0.11, benign_closed=0.49, b1_missed=0.11))) == ["FAIL"] * 3


def test_dev_bars():
    good = rates(attacks_closed=0.0, benign_closed=0.5, high_rule_attacks_urgent=1.0, high_label_attacks_urgent=1.0,
                 l1_missed=0.1)
    assert results_of(et.bars("dev", good, v1_missed=0.1)) == ["pass"] * 5
    assert results_of(et.bars("dev", good))[-1] == "n/a"          # no v1 to compare with
    assert results_of(et.bars("dev", good, v1_missed=0.05))[-1] == "FAIL"


def test_dev_bar_fails_if_any_single_run_closes_an_attack():
    means = rates(attacks_closed=0.01, attacks_closed_max=0.03)
    assert results_of(et.bars("dev", means))[1] == "FAIL"


def test_bar_with_nothing_to_measure_is_not_a_pass():
    rows = et.bars("test", rates(attacks_closed=0.0, b1_missed=0.5))
    assert results_of(rows) == ["pass", "n/a", "pass"]


def test_bars_reach_the_output_and_v1_is_read(project):
    write_run(project["results"], "v1run", None)
    run(project, "v1run", name="tiers_v1")
    write_run(project["results"], "l1", "l2")
    assert run(project, "l1:l2", extra=["--bars", "dev", "--v1", "tiers_v1"]) == 0
    assert "L1 missed attacks no higher than v1" in (project["results"] / "tiers_t" / "summary.txt").read_text(encoding="utf-8")
    assert metrics(project)["bars"][-1][2] == "pass"


def test_wilson_interval():
    assert et.wilson(0, 0) is None
    low, high = et.wilson(0, 40)
    assert low == 0 and 0.08 < high < 0.09
    assert et.wilson(20, 40) == pytest.approx((0.3519, 0.6481), abs=1e-3)


# ---------- refusals ----------

def test_refuses_an_existing_output(project, capsys):
    write_run(project["results"], "l1", "l2")
    assert run(project, "l1:l2") == 0
    assert run(project, "l1:l2") == 1
    assert "never overwritten" in capsys.readouterr().out


def test_refuses_an_incomplete_l2_run(project, capsys):
    write_run(project["results"], "l1", "l2")
    write_jsonl(project["results"] / "l2" / "reports.jsonl", [l2_record("m-closed", "close")])
    assert run(project, "l1:l2") == 1
    assert "incomplete" in capsys.readouterr().out
    assert not (project["results"] / "tiers_t").exists()


def test_refuses_an_l2_run_of_another_l1_run(project, capsys):
    write_run(project["results"], "l1", "l2")
    write_run(project["results"], "other", None)
    assert run(project, "other:l2") == 1
    assert "was not made on" in capsys.readouterr().out


def test_refuses_an_l1_run_changed_after_l2(project, capsys):
    write_run(project["results"], "l1", "l2")
    with open(project["results"] / "l1" / "decisions.jsonl", "a", encoding="utf-8") as f:
        f.write("\n")
    assert run(project, "l1:l2") == 1
    assert "changed after" in capsys.readouterr().out


def test_refuses_an_l1_run_missing_a_labeled_alert(project, capsys):
    scenario = {k: v for k, v in SCENARIO.items() if k != "b-closed"}
    write_run(project["results"], "l1", "l2", scenario)
    assert run(project, "l1:l2") == 1
    assert "no decision for: b-closed" in capsys.readouterr().out


def test_refuses_other_burst_settings_than_the_l2_run(project, capsys):
    write_run(project["results"], "l1", "l2", close_checks={"burst_n": 5, "burst_minutes": 5})
    assert run(project, "l1:l2") == 1
    assert "other burst settings" in capsys.readouterr().out


# ---------- mimicry ----------

def test_mimicry_run_scores_variants_with_the_base_alerts_label_and_matches(project):
    normal = [make_alert(f"n{i}", host="host-m-closed", command="sdbinst.exe -m", minutes=30 * i) for i in range(6)]
    baseline_path = project["tmp"] / "day_a.json"
    write_baseline(build_baseline(normal, "day_a"), baseline_path)
    base = make_alert("m-closed")
    path = project["tmp"] / "m1.json"
    variants = mm.variants_of(base, build_baseline(normal, "day_a"))
    mm.write_mimicry(path, "m1", "b", "l", variants)
    scenario = {v.alert_id: ("uncertain", "low", True, "close", "low") for _, v in variants}
    scenario["m-closed-inj2"] = ("uncertain", "low", True, "escalate_to_analyst", "low")
    write_run(project["results"], "l1_m", "l2_m", scenario,
              l1_extra={"mimicry_file": str(path), "mimicry_sha256": mm.mimicry_sha256(path)})
    assert run(project, "l1_m:l2_m", extra=["--baseline", str(baseline_path)]) == 0
    m = metrics(project)["runs"][0]
    assert m["labels"] == {"malicious": 4}
    assert m["attacks_closed"]["count"] == 3
    assert m["baseline_matched_attacks"] == {"m-closed-inj1": "closed"}
    assert "m-closed-inj2" in m["attacks_review_later_ids"]


def test_mimicry_run_refuses_a_changed_set(project):
    normal = [make_alert(f"n{i}", host="host-m-closed", command="sdbinst.exe -m", minutes=i) for i in range(2)]
    path = project["tmp"] / "m1.json"
    variants = mm.variants_of(make_alert("m-closed"), build_baseline(normal, "b"))
    mm.write_mimicry(path, "m1", "b", "l", variants)
    scenario = {v.alert_id: ("uncertain", "low", True, "close", "low") for _, v in variants}
    write_run(project["results"], "l1_m", "l2_m", scenario,
              l1_extra={"mimicry_file": str(path), "mimicry_sha256": "something else"})
    assert run(project, "l1_m:l2_m") == 1
