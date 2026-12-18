"""Tests for scripts/check_retrieval.py scoring. Labels here are test fixtures, not ground truth."""
from scripts.check_retrieval import (evaluate, format_report, main, parent, ranked_ids, ranks, score_alert,
                                     summarize)
from src.rag.retriever import Result


def test_exact_hit_detected():
    assert score_alert("T1059.001", ["T1027", "T1059.001", "T1105"]) == (True, True)


def test_parent_hit_without_exact_hit():
    # sibling sub-technique or the parent itself counts as a parent hit, not an exact hit
    assert score_alert("T1059.001", ["T1027", "T1059.003"]) == (False, True)
    assert score_alert("T1059.001", ["T1059"]) == (False, True)
    assert score_alert("T1059", ["T1059.001"]) == (False, True)


def test_miss_detected():
    assert score_alert("T1003.001", ["T1059.001", "T1027", "T1105", "T1047", "T1218"]) == (False, False)
    assert score_alert("T1003", []) == (False, False)
    assert parent("T1003.001") == "T1003" and parent("T1003") == "T1003"


class FakeRetriever:
    def __init__(self, answers):
        self.answers = answers

    def search(self, query, k=5):
        return [Result(t, t, "", 0.0, None, None) for t in self.answers[query][:k]]


def test_evaluate_uses_only_malicious_rows_and_summarizes():
    labels = [
        {"alert_id": "a1", "true_verdict": "malicious", "true_technique": "T1059.001", "synthetic": "false"},
        {"alert_id": "a2", "true_verdict": "malicious", "true_technique": "T1003.001", "synthetic": "false"},
        {"alert_id": "a3", "true_verdict": "malicious", "true_technique": "T1547.001", "synthetic": "false"},
        {"alert_id": "b1", "true_verdict": "benign", "true_technique": "", "synthetic": "true"},
    ]
    alerts = {"a1": "q1", "a2": "q2", "a3": "q3", "b1": "q4"}
    retriever = FakeRetriever({"q1": ["T1059.001", "T1027"], "q2": ["T1003.002"], "q3": ["T1053.005"]})
    rows = evaluate(labels, alerts, retriever, build_query=lambda alert: alert)
    assert [r["alert_id"] for r in rows] == ["a1", "a2", "a3"]
    s = summarize(rows)
    assert s["evaluated"] == 3
    assert s["exact_hits"] == 1 and s["parent_hits"] == 2
    assert s["exact_misses"] == ["a2", "a3"] and s["parent_misses"] == ["a3"]
    text = format_report(rows, s, {"run": "test", "top_k": 5})
    assert "a2 | T1003.001 | T1003.002 | miss | HIT" in text
    assert "Exact hit@5:  1/3 = 0.333" in text


def test_summary_without_rows_reports_no_rate():
    assert summarize([])["exact_hit_at_5"] is None


def test_missing_labels_means_no_evaluation(tmp_path, capsys):
    assert main(["--labels", str(tmp_path / "labels.csv")]) == 2
    out = capsys.readouterr().out
    assert "WAITING FOR HUMAN LABELS" in out and "hit@5" in out
    assert not list(tmp_path.iterdir())


def test_ranks_are_one_based_and_none_when_absent():
    assert ranks("T1059.001", ["T1027", "T1059.003", "T1059.001"]) == (3, 2)
    assert ranks("T1003", ["T1027"]) == (None, None)


def test_hit_at_10_and_by_source():
    labels = [{"alert_id": "sd-1", "true_verdict": "malicious", "true_technique": "T1", "synthetic": "false"},
              {"alert_id": "ev-1", "true_verdict": "malicious", "true_technique": "T7", "synthetic": "false"}]
    order = ["T0", "T2", "T3", "T4", "T5", "T6", "T7", "T8", "T1"]
    retriever = FakeRetriever({"q1": ["T1"], "q2": order})
    rows = evaluate(labels, {"sd-1": "q1", "ev-1": "q2"}, retriever, build_query=lambda alert: alert)
    assert rows[1]["exact_rank"] == 7 and not rows[1]["exact_hit"]
    s = summarize(rows)
    assert s["exact_hits"] == 1 and s["exact_hits_at_10"] == 2
    assert s["by_source"]["ev"] == {"evaluated": 1, "exact_at_5": 0, "exact_at_10": 1,
                                    "parent_at_5": 0, "parent_at_10": 1}
    assert "Exact hit@10:  2/2 = 1.000" in format_report(rows, s, {"run": "t", "top_k": 5})


class FakeLists:
    docs = [{"technique_id": "TA"}, {"technique_id": "TB"}]

    def faiss_ranking(self, query, k=None):
        return [1, 0]

    def bm25_ranking(self, query, k=None):
        return [0]


def test_single_retriever_variants_use_one_list():
    assert ranked_ids(FakeLists(), "q", "faiss_only") == ["TB", "TA"]
    assert ranked_ids(FakeLists(), "q", "bm25_only") == ["TA"]
