"""Tests for scripts/check_labels.py. All rows here are test fixtures, not ground truth."""
import json

from scripts.check_labels import COLUMNS, format_report, main, validate

TECHNIQUES = ["T1003.001", "T1003.002", "T1047", "T1053.005", "T1218.005", "T1547.001"]


def alerts_for(n, leak_ids=()):
    """Fake alert facts for alert IDs test-000 ... (each alert is a different event)."""
    return {f"test-{i:03d}": {"dataset": f"DS{i % 4}", "synthetic": i >= 18, "known_leak":
                              "atomic-red-team path" if f"test-{i:03d}" in leak_ids else "",
                              "rule_id": f"rule-{i}", "rule_name": f"Rule {i}", "event_sha256": f"sha-{i}",
                              "command_line": f"cmd {i}"}
            for i in range(n)}


def rows_for(alerts, n_malicious=18, n_benign=12):
    """A valid 30-row label set (60/40, 6 techniques) built from fake alerts."""
    rows = []
    for i, (alert_id, a) in enumerate(list(alerts.items())[:n_malicious + n_benign]):
        malicious = i < n_malicious
        rows.append({"alert_id": alert_id, "true_verdict": "malicious" if malicious else "benign",
                     "should_escalate": "yes" if malicious else "no",
                     "true_technique": TECHNIQUES[i % len(TECHNIQUES)] if malicious else "",
                     "expected_severity": "high" if malicious else "low", "source_dataset": a["dataset"],
                     "synthetic": "true" if a["synthetic"] else "false", "notes": "test fixture"})
    return rows


def check(rows, alerts, attack_ids=None):
    return validate(COLUMNS, rows, alerts, attack_ids)


def test_valid_labels_pass():
    alerts = alerts_for(40)
    rep = check(rows_for(alerts), alerts, attack_ids=set(TECHNIQUES))
    assert rep.errors == []
    assert rep.stats["malicious"] == 18 and rep.stats["benign"] == 12 and len(rep.stats["unique_techniques"]) == 6
    assert "RESULT: OK" in format_report(rep, "test")


def test_invalid_verdict_severity_escalation_and_synthetic_values_are_errors():
    alerts = alerts_for(40)
    rows = rows_for(alerts)
    rows[0]["true_verdict"] = "evil"
    rows[1]["expected_severity"] = "urgent"
    rows[2]["should_escalate"] = "maybe"
    rows[3]["should_escalate"] = "no"            # malicious must escalate
    rows[4]["synthetic"] = "perhaps"
    rows[5]["true_technique"] = "T59"
    errors = " | ".join(check(rows, alerts).errors)
    for text in ("invalid true_verdict 'evil'", "invalid expected_severity 'urgent'", "invalid should_escalate 'maybe'",
                 "malicious alerts must have should_escalate = yes", "invalid synthetic 'perhaps'",
                 "'T59' is not an ATT&CK ID"):
        assert text in errors
    assert check(rows, alerts).stats["invalid_rows"] == 6


def test_missing_values_and_missing_columns_are_errors():
    alerts = alerts_for(40)
    rows = rows_for(alerts)
    rows[0]["expected_severity"] = ""
    rows[1]["true_technique"] = ""               # malicious without technique
    errors = " | ".join(check(rows, alerts).errors)
    assert "empty expected_severity" in errors and "malicious row without true_technique" in errors
    rep = validate([c for c in COLUMNS if c != "notes"], rows, alerts)
    assert rep.errors == ["missing columns: notes"]


def test_duplicate_and_unknown_alert_ids_are_errors():
    alerts = alerts_for(40)
    rows = rows_for(alerts)
    rows[1]["alert_id"] = rows[0]["alert_id"]
    rows[2]["alert_id"] = "sd-doesnotexist"
    rep = check(rows, alerts)
    assert any("duplicate alert_id test-000" in e for e in rep.errors)
    assert any("not found in the UnifiedAlert data" in e for e in rep.errors)
    assert rep.stats["duplicate_ids"] == 1


def test_known_leak_alerts_are_rejected():
    alerts = alerts_for(40, leak_ids={"test-000"})
    rep = check(rows_for(alerts), alerts)
    assert rep.stats["known_leak"] == ["test-000"]
    assert any("known_leak" in e for e in rep.errors)


def test_metadata_mismatch_and_unknown_technique_are_errors():
    alerts = alerts_for(40)
    rows = rows_for(alerts)
    rows[0]["source_dataset"] = "WRONG"
    rows[1]["synthetic"] = "true"
    rep = validate(COLUMNS, rows, alerts, set(TECHNIQUES) - {"T1047"}, revoked={"T1047": "T1999"})
    errors = " | ".join(rep.errors)
    assert "source_dataset 'WRONG'" in errors and "synthetic 'true'" in errors
    assert "T1047 is not an active technique in our ATT&CK version (revoked, replaced by T1999)" in errors


def test_distribution_technique_count_and_row_count():
    alerts = alerts_for(60)
    rep = check(rows_for(alerts, n_malicious=27, n_benign=3), alerts)  # 90% malicious
    assert any("malicious share 90%" in w for w in rep.warnings)
    rows = rows_for(alerts)
    for r in rows:
        if r["true_verdict"] == "malicious":
            r["true_technique"] = "T1047"
    assert any("only 1 different techniques" in e for e in check(rows, alerts).errors)
    assert any("10 rows" in e for e in check(rows_for(alerts, 6, 4), alerts).errors)
    assert any("51 rows" in e for e in check(rows_for(alerts, 31, 20), alerts).errors)


def test_near_duplicates_are_reported():
    alerts = alerts_for(40)
    alerts["test-001"]["event_sha256"] = alerts["test-000"]["event_sha256"]
    alerts["test-003"].update(dataset=alerts["test-002"]["dataset"], rule_id=alerts["test-002"]["rule_id"])
    alerts["test-005"]["command_line"] = "  CMD 4 "
    alerts["test-004"]["command_line"] = "cmd 4"
    rows = rows_for(alerts)
    rows[3]["source_dataset"] = alerts["test-003"]["dataset"]
    warnings = " | ".join(check(rows, alerts).warnings)
    assert "same raw event): test-000, test-001" in warnings
    assert "same dataset and Sigma rule): test-002, test-003" in warnings
    assert "same command line): test-004, test-005" in warnings


def test_missing_labels_file_exits_2_and_writes_nothing(tmp_path, capsys):
    labels = tmp_path / "labels.csv"
    assert main(["--labels", str(labels)]) == 2
    assert not labels.exists()
    assert "does not exist yet" in capsys.readouterr().out


# ----- labels-v2 mode (D32) -----

def v2_rows(alerts, n=110):
    rows = rows_for(alerts, n_malicious=n - 12, n_benign=12)
    return rows


def test_v2_accepts_more_rows_and_has_no_malicious_share_target():
    alerts = alerts_for(130)
    rep = validate(COLUMNS, v2_rows(alerts), alerts, set(TECHNIQUES), label_set="v2")
    assert rep.errors == []
    assert not any("malicious share" in w for w in rep.warnings)
    assert any("rows; labels v1 needs" in e for e in validate(COLUMNS, v2_rows(alerts), alerts,
                                                              set(TECHNIQUES)).errors)


def test_prefill_marker_is_an_error_until_reviewed():
    alerts = alerts_for(130)
    rows = v2_rows(alerts)
    rows[40]["notes"] = "[PREFILL] folder: Execution"
    rep = validate(COLUMNS, rows, alerts, set(TECHNIQUES), label_set="v2")
    assert any("still marked [PREFILL]" in e for e in rep.errors)
    assert rep.stats["prefill_left"] == 1


def test_v1_rows_must_appear_unchanged_in_v2():
    alerts = alerts_for(130)
    rows = v2_rows(alerts)
    base = [dict(r) for r in rows[:30]]
    assert validate(COLUMNS, rows, alerts, set(TECHNIQUES), label_set="v2", base_rows=base).errors == []
    rows[3]["expected_severity"] = "critical"          # a v1 row edited inside v2
    errors = validate(COLUMNS, rows, alerts, set(TECHNIQUES), label_set="v2", base_rows=base).errors
    assert any(f"{rows[3]['alert_id']}: row of the earlier frozen labels is missing or changed" in e for e in errors)


def wazuh_alerts(n=12, leak_ids=()):
    return {f"wz-1792747929.{i}": {"dataset": "s1_s20", "synthetic": False,
                                   "known_leak": "atomics\\T1010" if f"wz-1792747929.{i}" in leak_ids else "",
                                   "rule_id": "92031", "rule_name": "Discovery activity", "event_sha256": f"sha-{i}",
                                   "command_line": f"cmd {i}"}
            for i in range(n)}


def wazuh_rows(alerts, n_malicious=9, n_benign=3):
    rows = []
    for i, (alert_id, a) in enumerate(list(alerts.items())[:n_malicious + n_benign]):
        malicious = i < n_malicious
        rows.append({"alert_id": alert_id, "true_verdict": "malicious" if malicious else "benign",
                     "should_escalate": "yes" if malicious else "no",
                     "true_technique": TECHNIQUES[i % len(TECHNIQUES)] if malicious else "", "expected_severity": "medium" if malicious else "low",
                     "source_dataset": "s1_s20", "synthetic": "false", "notes": "test fixture"})
    return rows


def test_wazuh_set_accepts_an_unbalanced_lab_set_of_wz_alerts():
    alerts = wazuh_alerts()
    rep = validate(COLUMNS, wazuh_rows(alerts), alerts, set(TECHNIQUES), label_set="wazuh")
    assert rep.errors == []


def test_wazuh_set_rejects_other_sources_too_few_rows_and_leaks():
    alerts = wazuh_alerts(leak_ids={"wz-1792747929.0"})
    alerts["test-001"] = dict(alerts["wz-1792747929.1"], event_sha256="sha-x")
    rows = wazuh_rows(alerts)
    rows[1]["alert_id"] = "test-001"
    errors = " | ".join(validate(COLUMNS, rows, alerts, set(TECHNIQUES), label_set="wazuh").errors)
    assert "only hold wz- alerts" in errors and "known_leak" in errors
    few = wazuh_rows(wazuh_alerts(), n_malicious=5, n_benign=2)
    assert "needs 10-200" in " ".join(validate(COLUMNS, few, wazuh_alerts(), set(TECHNIQUES), label_set="wazuh").errors)


def test_alert_info_uses_files_per_source_and_manifests_for_the_rest(tmp_path):
    from scripts.check_labels import load_alert_info
    (tmp_path / "MANIFEST.csv").write_text(
        "alert_id,dataset,rule_id,rule_name,event_sha256,synthetic,known_leak\n"
        "sd-000000000001,DS1,r1,Rule 1,sha1,false,\n", encoding="utf-8")
    (tmp_path / "MANIFEST_wazuh.csv").write_text("alert_id,dataset\nwz-should-not-be-read,x\n", encoding="utf-8")
    (tmp_path / "wz-1.2.json").write_text(json.dumps({
        "alert_id": "wz-1.2", "rule_name": "Discovery activity executed", "raw_log": {"CommandLine": "net view"},
        "meta": {"dataset": "s1_s20", "synthetic": False, "known_leak": "", "event_sha256": "e",
                 "wazuh_rule": {"id": "92031"}}}), encoding="utf-8")
    info, source = load_alert_info(tmp_path)
    assert set(info) == {"sd-000000000001", "wz-1.2"}   # wz files used, the sd- manifest still read
    assert info["sd-000000000001"]["from_manifest"] and info["wz-1.2"]["rule_id"] == "92031"
    assert info["wz-1.2"]["command_line"] == "net view" and "1 wz-* UnifiedAlert files" in source
