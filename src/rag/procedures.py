"""ATT&CK procedure examples as a second retrieval index (D67).

Usage (from the project root, after python -m src.rag.build_index):
    python -m src.rag.procedures          # writes data/index/procedures/

A technique document (build_index.py) describes a technique in general words. A procedure
example says how one group, malware, tool or campaign used it, often with the real command:
"[APT29] has used <code>net user /domain</code> ...". Alert queries are mostly command lines,
so they may match procedures better than descriptions.

One document per active "uses" relationship from an active group (intrusion-set), malware,
tool or campaign to an active technique with an ATT&CK ID. The text is the cleaned relationship
description (citations and links removed, <code> contents kept as words). The technique ID is
not in the text; it is stored next to it.

Output: data/index/procedures/ (ignored by Git, rule 6) with docs.jsonl, faiss.index,
bm25_tokens.json and info.json (bundle sha256, counts, embedding model, docs sha256).
The main index in data/index/ is not touched, so runs that do not use procedures are unchanged.

ProcedureRetriever.technique_ranking turns the best procedure documents into technique IDs:
the techniques in the order of their best procedure, each once.
"""
import json
from pathlib import Path

import numpy as np
import yaml

from src.rag.build_index import (attack_id, build_faiss, clean_text, is_active, load_embedder, sha256,
                                 tokenize)

SETTINGS = Path("config/settings.yaml")
OUT_SUBDIR = "procedures"
SOURCE_TYPES = {"intrusion-set", "malware", "tool", "campaign"}
PROCEDURE_DEPTH = 200  # procedure documents read per list before they are collapsed to techniques


def parse_procedures(bundle):
    """Return (procedures, stats). One dict per usable "uses" relationship, in a fixed order."""
    objects = {o["id"]: o for o in bundle["objects"]}
    stats = {"uses_relationships": 0, "skipped": 0}
    procedures = []
    for rel in bundle["objects"]:
        if rel.get("type") != "relationship" or rel.get("relationship_type") != "uses":
            continue
        stats["uses_relationships"] += 1
        source, target = objects.get(rel["source_ref"]), objects.get(rel["target_ref"])
        ok = (is_active(rel) and source and target and source["type"] in SOURCE_TYPES and is_active(source)
              and target["type"] == "attack-pattern" and is_active(target) and attack_id(target))
        text = clean_text(rel.get("description", "")) if ok else ""
        if not text:
            stats["skipped"] += 1
            continue
        procedures.append({"technique_id": attack_id(target), "source": source["name"],
                           "source_type": source["type"], "text": text, "stix_id": rel["id"]})
    procedures.sort(key=lambda p: (p["technique_id"], p["stix_id"]))
    stats["indexed"] = len(procedures)
    stats["techniques_with_procedures"] = len({p["technique_id"] for p in procedures})
    return procedures, stats


def build(bundle_path, index_dir, embed):
    """Write the procedure index into index_dir/procedures/ and return its info dict."""
    bundle_path, out = Path(bundle_path), Path(index_dir) / OUT_SUBDIR
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    procedures, stats = parse_procedures(bundle)
    out.mkdir(parents=True, exist_ok=True)
    with open(out / "docs.jsonl", "w", encoding="utf-8", newline="\n") as f:
        for p in procedures:
            f.write(json.dumps(p, ensure_ascii=False, sort_keys=True) + "\n")
    texts = [p["text"] for p in procedures]
    (out / "bm25_tokens.json").write_text(json.dumps([tokenize(t) for t in texts]), encoding="utf-8")
    import faiss
    faiss.write_index(build_faiss(np.asarray(embed(texts), dtype="float32")), str(out / "faiss.index"))
    main_info = json.loads((Path(index_dir) / "index_info.json").read_text(encoding="utf-8"))
    info = {**stats, "attack_bundle_sha256": sha256(bundle_path),
            "embedding_model": main_info["embedding_model"], "docs_sha256": sha256(out / "docs.jsonl")}
    (out / "info.json").write_text(json.dumps(info, indent=2), encoding="utf-8")
    return info


class ProcedureRetriever:
    def __init__(self, docs, faiss_index, bm25_tokens, embed):
        from rank_bm25 import BM25Okapi

        if faiss_index.ntotal != len(docs) or len(bm25_tokens) != len(docs):
            raise ValueError("procedure index files do not match: rebuild with python -m src.rag.procedures")
        self.docs = docs
        self.faiss = faiss_index
        self.bm25 = BM25Okapi(bm25_tokens)
        self.embed = embed

    @classmethod
    def load(cls, index_dir="data/index", embed=None):
        import faiss

        out = Path(index_dir) / OUT_SUBDIR
        if not (out / "info.json").exists():
            raise FileNotFoundError(f"No procedure index in {out}: run python -m src.rag.procedures")
        info = json.loads((out / "info.json").read_text(encoding="utf-8"))
        if sha256(out / "docs.jsonl") != info["docs_sha256"]:
            raise ValueError("procedures docs.jsonl changed after the index was built: rebuild it")
        docs = [json.loads(line) for line in open(out / "docs.jsonl", encoding="utf-8")]
        tokens = json.loads((out / "bm25_tokens.json").read_text(encoding="utf-8"))
        retriever = cls(docs, faiss.read_index(str(out / "faiss.index")), tokens,
                        embed or load_embedder(info["embedding_model"]))
        retriever.info = info
        return retriever

    def faiss_docs(self, query, k=PROCEDURE_DEPTH):
        vector = np.asarray(self.embed([query]), dtype="float32")
        _scores, ids = self.faiss.search(vector, k)
        return [int(i) for i in ids[0] if i >= 0]

    def bm25_docs(self, query, k=PROCEDURE_DEPTH):
        scores = self.bm25.get_scores(tokenize(query))
        order = sorted(range(len(scores)), key=lambda i: (-scores[i], i))
        return [i for i in order[:k] if scores[i] > 0]

    def technique_ranking(self, query, which, depth):
        """Technique IDs, best first, from the "faiss" or "bm25" procedure list (each ID once)."""
        positions = self.faiss_docs(query) if which == "faiss" else self.bm25_docs(query)
        ranked = []
        for i in positions:
            tid = self.docs[i]["technique_id"]
            if tid not in ranked:
                ranked.append(tid)
            if len(ranked) == depth:
                break
        return ranked


def main():
    settings = yaml.safe_load(SETTINGS.read_text(encoding="utf-8"))
    index_dir = settings["paths"]["index"]
    model = json.loads((Path(index_dir) / "index_info.json").read_text(encoding="utf-8"))["embedding_model"]
    info = build(settings["paths"]["mitre"], index_dir, load_embedder(model))
    print(json.dumps(info, indent=2))


if __name__ == "__main__":
    main()
