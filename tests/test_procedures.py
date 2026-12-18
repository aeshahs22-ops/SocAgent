"""Tests for the procedure-example index (src/rag/procedures.py, D67). The bundle is a fixture."""
import json

from scripts.check_retrieval import ranked_ids
from src.rag.build_index import build as build_main_index
from src.rag.procedures import ProcedureRetriever, build, parse_procedures
from src.rag.retriever import HybridRetriever
from tests.test_rag import BUNDLE as MAIN_BUNDLE
from tests.test_rag import fake_embed


def rel(n, source, target, description, **extra):
    return {"type": "relationship", "id": f"relationship--p{n}", "relationship_type": "uses",
            "source_ref": source, "target_ref": target, "description": description, **extra}


OBJECTS = [
    {"type": "intrusion-set", "id": "intrusion-set--1", "name": "APT-X"},
    {"type": "tool", "id": "tool--1", "name": "OldTool", "revoked": True},
    rel(1, "intrusion-set--1", "attack-pattern--5",
        "[APT-X](https://attack.mitre.org/groups/G1) ran <code>schtasks /create /tn x</code> (Citation: R1)."),
    rel(2, "malware--1", "attack-pattern--2", "Empire can run <code>powershell -enc</code> payloads."),
    rel(3, "malware--1", "attack-pattern--3", "Empire dumped lsass with comsvcs.dll MiniDump."),
    rel(4, "tool--1", "attack-pattern--2", "revoked source"),                           # skipped
    rel(5, "intrusion-set--1", "attack-pattern--9", "uses a revoked technique"),       # skipped
    rel(6, "intrusion-set--1", "attack-pattern--7", ""),                                # skipped: no text
    rel(7, "intrusion-set--1", "attack-pattern--7", "old", revoked=True),               # skipped
    {"type": "relationship", "id": "relationship--x", "relationship_type": "mitigates",
     "source_ref": "intrusion-set--1", "target_ref": "attack-pattern--7", "description": "not a use"},
]
BUNDLE = {**MAIN_BUNDLE, "objects": MAIN_BUNDLE["objects"] + OBJECTS}


def test_parse_keeps_active_uses_with_text_only():
    procs, stats = parse_procedures(BUNDLE)
    assert [(p["technique_id"], p["source"]) for p in procs] == [
        ("T1003.001", "Empire"), ("T1053.005", "APT-X"), ("T1059.001", "Empire")]
    assert stats["uses_relationships"] == 7 and stats["skipped"] == 4 and stats["indexed"] == 3
    schtasks = procs[1]["text"]
    assert schtasks == "APT-X ran schtasks /create /tn x ."  # link, code tags and citation cleaned
    assert all("T1" not in p["text"] for p in procs)        # the technique ID is not in the text


def test_build_and_rank_techniques_from_procedures(tmp_path):
    mitre = tmp_path / "enterprise-attack.json"
    mitre.write_text(json.dumps(BUNDLE), encoding="utf-8")
    build_main_index(mitre, tmp_path / "index", "fake-model", embed=fake_embed)
    info = build(mitre, tmp_path / "index", fake_embed)
    assert info["indexed"] == 3 and info["embedding_model"] == "fake-model"

    procs = ProcedureRetriever.load(tmp_path / "index", embed=fake_embed)
    assert procs.technique_ranking("schtasks /create task", "bm25", 5)[0] == "T1053.005"
    assert procs.technique_ranking("comsvcs MiniDump lsass", "faiss", 1) == ["T1003.001"]

    main = HybridRetriever.load(tmp_path / "index", embed=fake_embed, top_k=5)
    only = ranked_ids(main, "schtasks /create", "procedures", procedures=procs)
    both = ranked_ids(main, "schtasks /create", "hybrid_procedures", procedures=procs)
    assert only[0] == "T1053.005" and both[0] == "T1053.005"
    assert set(only) <= {p["technique_id"] for p in procs.docs}  # procedures alone only know these
    assert len(both) == len(set(both))                          # each technique once


def test_agent_search_with_procedures_equals_the_measured_variant(tmp_path):
    mitre = tmp_path / "enterprise-attack.json"
    mitre.write_text(json.dumps(BUNDLE), encoding="utf-8")
    build_main_index(mitre, tmp_path / "index", "fake-model", embed=fake_embed)
    build(mitre, tmp_path / "index", fake_embed)
    plain = HybridRetriever.load(tmp_path / "index", embed=fake_embed, top_k=5)
    fused = HybridRetriever.load(tmp_path / "index", embed=fake_embed, top_k=5, procedures=True)
    assert plain.procedures is None and fused.procedures is not None
    for query in ("schtasks /create", "comsvcs MiniDump lsass", "powershell -enc"):
        measured = ranked_ids(plain, query, "hybrid_procedures", procedures=fused.procedures)[:5]
        assert [r.technique_id for r in fused.search(query)] == measured
        assert [r.technique_id for r in plain.search(query)] == ranked_ids(plain, query, "hybrid")[:5]
