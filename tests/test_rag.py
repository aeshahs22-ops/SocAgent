"""Tests for the ATT&CK index, the query builder and the hybrid retriever (Week 2).

The real embedding model is not loaded here: a small deterministic bag-of-words embedder
stands in for it, so FAISS, BM25 and RRF are tested without downloading anything.
"""
import hashlib
import json
from pathlib import Path

import numpy as np
import pytest

from src.rag.build_index import attack_id, build, clean_text, document_text, parse_techniques, tokenize
from src.rag.query import build_query, strip_encoded
from src.rag.retriever import HybridRetriever, rrf_fuse
from src.schema import UnifiedAlert


# ---------- a tiny STIX bundle with every case the parser must handle ----------

def pattern(stix, tid, name, description="", **extra):
    obj = {"type": "attack-pattern", "id": f"attack-pattern--{stix}", "name": name, "description": description,
           "external_references": [{"source_name": "capec", "external_id": "CAPEC-1"},
                                   {"source_name": "mitre-attack", "external_id": tid}],
           "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}],
           "x_mitre_platforms": ["Windows"]}
    obj.update(extra)
    return obj


BUNDLE = {"type": "bundle", "objects": [
    {"type": "x-mitre-collection", "id": "x-mitre-collection--1", "x_mitre_version": "99.1",
     "modified": "2026-01-01T00:00:00Z"},
    pattern("1", "T1059", "Command and Scripting Interpreter", "Adversaries may abuse interpreters."),
    pattern("2", "T1059.001", "PowerShell",
            "Adversaries may abuse PowerShell, e.g. <code>powershell -enc</code> encoded command "
            "(Citation: TechNet PowerShell) like [Empire](https://attack.mitre.org/software/S0363)."),
    pattern("3", "T1003.001", "LSASS Memory", "Dump lsass memory with comsvcs.dll MiniDump.",
            kill_chain_phases=[{"kill_chain_name": "mitre-attack", "phase_name": "credential-access"}]),
    pattern("4", "T1003", "OS Credential Dumping", "Adversaries may dump credentials."),
    pattern("5", "T1053.005", "Scheduled Task", "schtasks create task for persistence."),
    pattern("6", "T1053", "Scheduled Task/Job", "Abuse task scheduling."),
    pattern("7", "T1547.001", "Registry Run Keys", "Run key autorun registry persistence."),
    pattern("8", "T1547", "Boot or Logon Autostart Execution", "Autostart."),
    pattern("9", "T9999", "Old Revoked Technique", "revoked one", revoked=True),
    pattern("10", "T9998", "Old Deprecated Technique", "deprecated one", x_mitre_deprecated=True),
    {"type": "attack-pattern", "id": "attack-pattern--11", "name": "No ID", "external_references": []},
    {"type": "malware", "id": "malware--1", "name": "Empire"},
    {"type": "x-mitre-analytic", "id": "x-mitre-analytic--1", "x_mitre_platforms": ["Windows"],
     "description": "Sysmon EventCode=10 access to lsass.exe with GrantedAccess 0x1010."},
    {"type": "x-mitre-detection-strategy", "id": "x-mitre-detection-strategy--1",
     "name": "Detect LSASS access", "x_mitre_analytic_refs": ["x-mitre-analytic--1"]},
    {"type": "relationship", "id": "relationship--1", "relationship_type": "detects",
     "source_ref": "x-mitre-detection-strategy--1", "target_ref": "attack-pattern--3"},
]}


def fake_embed(texts, dim=256):
    """Deterministic stand-in for MiniLM: hashed bag of words, L2-normalized."""
    out = np.zeros((len(texts), dim), dtype="float32")
    for row, text in enumerate(texts):
        for tok in tokenize(text):
            out[row, int(hashlib.md5(tok.encode()).hexdigest(), 16) % dim] += 1.0
    norms = np.linalg.norm(out, axis=1, keepdims=True)
    return out / np.where(norms == 0, 1, norms)


@pytest.fixture
def index_dir(tmp_path):
    mitre = tmp_path / "enterprise-attack.json"
    mitre.write_text(json.dumps(BUNDLE), encoding="utf-8")
    build(mitre, tmp_path / "index", "fake-model", embed=fake_embed)
    return tmp_path / "index"


@pytest.fixture
def retriever(index_dir):
    return HybridRetriever.load(index_dir, embed=fake_embed, top_k=5)


# ---------- ATT&CK parser ----------

def test_parser_skips_revoked_objects():
    techniques, stats = parse_techniques(BUNDLE)
    assert "T9999" not in {t["technique_id"] for t in techniques}
    assert stats["revoked_skipped"] == 1


def test_parser_skips_deprecated_objects():
    techniques, stats = parse_techniques(BUNDLE)
    assert "T9998" not in {t["technique_id"] for t in techniques}
    assert stats["deprecated_skipped"] == 1


def test_parser_counts():
    techniques, stats = parse_techniques(BUNDLE)
    assert stats["attack_patterns_found"] == 11
    assert stats["no_attack_id_skipped"] == 1
    assert stats["indexed"] == len(techniques) == 8


def test_external_id_comes_from_the_mitre_attack_reference():
    assert attack_id(BUNDLE["objects"][2]) == "T1059.001"      # not the CAPEC reference listed first
    assert attack_id({"external_references": [{"source_name": "capec", "external_id": "CAPEC-1"}]}) is None


def test_subtechnique_gets_parent_name_tactics_platforms_and_detection():
    t = {t["technique_id"]: t for t in parse_techniques(BUNDLE)[0]}
    assert t["T1059.001"]["name"] == "Command and Scripting Interpreter: PowerShell"
    assert t["T1003.001"]["tactics"] == ["credential-access"]
    assert t["T1003.001"]["platforms"] == ["Windows"]
    assert "lsass.exe" in " ".join(t["T1003.001"]["detection"])
    text = document_text(t["T1003.001"])
    for section in ("Description:", "Tactics:", "Platforms:", "Detection guidance:"):
        assert section in text


def test_clean_text_removes_citations_links_and_tags():
    assert clean_text("Use <code>net</code> (Citation: X Y) like [Empire](https://a/b).") == "Use net like Empire."


# ---------- query builder ----------

def make_alert(**raw):
    return UnifiedAlert(
        alert_id="sd-000000000001", timestamp="2020-10-18T23:50:05+00:00", source="sigma",
        host="WORKSTATION5", user="WORKSTATION5\\wardog", rule_name="Process Memory Dump Via Comsvcs.DLL",
        rule_severity="high", raw_log=raw,
        meta={"sigma_tags": ["attack.t1003.001", "attack.credential-access"], "sigma_rule_id": "646ea171",
              "dataset": "SDWIN-201018195009", "synthetic": False, "known_leak": ""})


ALERT = make_alert(EventID=1, Image="C:\\Windows\\System32\\rundll32.exe",
                   CommandLine="rundll32.exe C:\\windows\\System32\\comsvcs.dll MiniDump 756 lsass.dmp full",
                   ParentImage="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                   RuleName="technique_id=T1003.001", tags=["mordorDataset"], Hostname="WORKSTATION5")


def test_query_uses_rule_name_and_process_fields():
    q = build_query(ALERT)
    assert q.splitlines()[0] == "Process Memory Dump Via Comsvcs.DLL"
    assert "Event ID: 1" in q
    assert "Image: C:\\Windows\\System32\\rundll32.exe" in q
    assert "comsvcs.dll MiniDump" in q
    assert "ParentImage: C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" in q


def test_query_does_not_include_meta():
    q = build_query(ALERT).lower()
    for value in ("646ea171", "sdwin-201018195009", "credential-access", "known_leak", "synthetic"):
        assert value not in q
    # changing meta never changes the query
    other = ALERT.model_copy(update={"meta": {"sigma_tags": ["attack.t1059"], "dataset": "X"}})
    assert build_query(other) == build_query(ALERT)


def test_query_does_not_include_sigma_tags():
    q = build_query(ALERT).lower()
    assert "attack.t1003" not in q and "t1003" not in q


def test_query_does_not_include_true_technique_or_hidden_raw_fields():
    # RuleName can carry a technique ID from a Sysmon config; tags is the collector's dataset tag
    q = build_query(ALERT)
    assert "T1003" not in q and "technique_id" not in q and "mordorDataset" not in q
    assert "WORKSTATION5" not in q  # host names say nothing about the technique


def test_query_ignores_ground_truth_label_fields():
    alert = {"rule_name": "Suspicious Encoded PowerShell", "raw_log": {"EventID": 1, "CommandLine": "powershell -enc AAA"},
             "true_verdict": "malicious", "should_escalate": "yes", "true_technique": "T1059.001",
             "expected_severity": "high", "notes": "encoded powershell", "meta": {"sigma_tags": ["attack.t1059.001"]}}
    q = build_query(alert)
    for leaked in ("malicious", "T1059", "t1059", "high", "encoded powershell", "yes"):
        assert leaked not in q
    assert q == "Suspicious Encoded PowerShell\nEvent ID: 1\nCommandLine: powershell -enc AAA"


def test_query_handles_missing_fields_and_other_event_types():
    assert build_query(make_alert()) == "Process Memory Dump Via Comsvcs.DLL"
    q = build_query(make_alert(EventID=4688, NewProcessName="C:\\x\\net.exe", ParentProcessName="-", CommandLine=""))
    assert q == "Process Memory Dump Via Comsvcs.DLL\nEvent ID: 4688\nImage: C:\\x\\net.exe"
    q = build_query(make_alert(EventID=4104, ScriptBlockText="x" * 2000))
    assert len(q.splitlines()[-1]) == len("ScriptBlockText: ") + 500


def test_query_is_deterministic():
    assert build_query(ALERT) == build_query(ALERT.model_copy(deep=True))


B64 = "JABjAGwAaQBlAG4AdAAgAD0AIABOAGUAdwAtAE8AYgBqAGUAYwB0ACAAUwB5AHMAdABlAG0A"
SHA256 = "97ac98b1a92c286054cce55239cfccdfc23a5517bd07fe693072c9ca96c7dabb"


def test_strip_encoded_removes_base64_and_hashes_only():
    assert strip_encoded(f"powershell.exe -enc {B64}") == "powershell.exe -enc "
    assert strip_encoded(f"{B64}==") == ""
    assert strip_encoded(f"hash {SHA256} end") == "hash  end"
    for kept in (r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                 "cmd.exe /c whoami /all", "{62d28ed3-1db6-6adb-1801-000000000700}", "", "AAA"):
        assert strip_encoded(kept) == kept


def test_query_strip_is_off_by_default_and_only_removes_blobs():
    alert = make_alert(EventID=1, CommandLine=f"powershell.exe -e {B64}")
    assert B64 in build_query(alert)
    assert build_query(alert, strip=True).endswith("CommandLine: powershell.exe -e")
    assert build_query(ALERT, strip=True) == build_query(ALERT)  # nothing encoded: same query


def test_rag_never_imports_adapters():
    for path in Path("src/rag").glob("*.py"):
        assert "src.adapters" not in path.read_text(encoding="utf-8"), path


# ---------- FAISS, BM25, RRF, top-k ----------

def test_index_files_and_info(index_dir):
    for name in ("docs.jsonl", "faiss.index", "bm25_tokens.json", "index_info.json"):
        assert (index_dir / name).exists()
    info = json.loads((index_dir / "index_info.json").read_text())
    assert info["attack_version"] == "99.1"
    assert info["indexed"] == 8 and info["revoked_skipped"] == 1 and info["deprecated_skipped"] == 1


def test_faiss_retrieval_finds_the_closest_document(retriever):
    doc = next(d for d in retriever.docs if d["technique_id"] == "T1053.005")
    ranking = retriever.faiss_ranking(doc["text"])
    assert retriever.docs[ranking[0]]["technique_id"] == "T1053.005"
    assert len(ranking) == len(retriever.docs)  # fewer docs than CANDIDATE_K: all returned


def test_bm25_retrieval_ranks_by_matching_words(retriever):
    ranking = retriever.bm25_ranking("rundll32 comsvcs.dll MiniDump lsass")
    assert retriever.docs[ranking[0]]["technique_id"] == "T1003.001"
    assert retriever.bm25_ranking("zzzz-no-such-word") == []   # zero-score documents are left out


def test_rrf_fusion_formula_and_order():
    fused = rrf_fuse([["a", "b", "c"], ["c", "a"]])
    assert [d for d, _ in fused] == ["a", "c", "b"]
    scores = dict(fused)
    assert scores["a"] == pytest.approx(1 / 60 + 1 / 61)
    assert scores["c"] == pytest.approx(1 / 62 + 1 / 60)
    assert scores["b"] == pytest.approx(1 / 61)


def test_rrf_ties_are_broken_by_id():
    assert [d for d, _ in rrf_fuse([["b"], ["a"]])] == ["a", "b"]


def test_search_returns_top_k_with_fusion_details(retriever):
    results = retriever.search("rundll32 comsvcs.dll MiniDump lsass memory")
    assert len(results) == 5
    assert results[0].technique_id == "T1003.001"
    assert results[0].name == "OS Credential Dumping: LSASS Memory"
    assert results[0].bm25_rank == 0 and results[0].faiss_rank is not None
    assert "Detection guidance:" in results[0].document
    assert [r.score for r in results] == sorted((r.score for r in results), reverse=True)
    assert len(retriever.search("lsass", k=2)) == 2
    assert len(retriever.search("lsass", k=50)) <= len(retriever.docs)


def test_search_is_deterministic(retriever):
    q = build_query(ALERT)
    assert [r.technique_id for r in retriever.search(q)] == [r.technique_id for r in retriever.search(q)]


def test_load_refuses_changed_docs(index_dir):
    with open(index_dir / "docs.jsonl", "a", encoding="utf-8") as f:
        f.write("\n")
    with pytest.raises(ValueError):
        HybridRetriever.load(index_dir, embed=fake_embed)


# ---------- real data (only when the index has been built) ----------

@pytest.mark.skipif(not Path("data/index/index_info.json").exists(), reason="needs data/index (run build_index)")
def test_real_index_matches_pinned_attack_version():
    info = json.loads(Path("data/index/index_info.json").read_text())
    assert info["attack_version"] == "19.2"
    assert info["embedding_model"] == "sentence-transformers/all-MiniLM-L6-v2"
