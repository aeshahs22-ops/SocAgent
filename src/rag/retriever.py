"""Hybrid ATT&CK retriever: FAISS (semantic) + BM25 (lexical), fused with Reciprocal Rank Fusion.

Usage:
    from src.rag.retriever import HybridRetriever
    from src.rag.query import build_query

    retriever = HybridRetriever.load("data/index")          # top_k from config/settings.yaml
    results = retriever.search(build_query(alert))          # list[Result], best first
    [r.technique_id for r in results]                       # e.g. ["T1059.001", "T1027", ...]

Each list (FAISS and BM25) returns its CANDIDATE_K best documents. RRF then gives every
document score += 1 / (RRF_K + rank) for each list it appears in, with rank counted from 0
exactly as in the plan's code (enumerate). Ties are broken by technique ID so the order is
always the same. Our own RRF, not LangChain's, so it cannot change with a library update.

With a procedure index (D67, retrieval.procedures in settings.yaml), two more lists join the
fusion: the techniques of the best ATT&CK procedure examples from FAISS and from BM25
(src/rag/procedures.py). The documents returned are still the technique documents.
"""
import json
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np
import yaml

from src.rag.build_index import (BM25_FILE, DOCS_FILE, FAISS_FILE, INFO_FILE, load_embedder,
                                 sha256, tokenize)

SETTINGS = Path("config/settings.yaml")
RRF_K = 60          # constant from the plan (and the original RRF paper)
CANDIDATE_K = 20    # documents taken from each list before fusion (plan: similarity_search(k=20))


@dataclass
class Result:
    technique_id: str
    name: str
    document: str            # the full indexed text (ID, name, description, tactics, ...)
    score: float             # fused RRF score
    faiss_rank: int | None   # 0-based rank in the FAISS list, None if not in its top CANDIDATE_K
    bm25_rank: int | None
    tactics: list = field(default_factory=list)


def rrf_fuse(rankings, k=RRF_K):
    """Reciprocal Rank Fusion. rankings: lists of IDs, best first.

    Returns [(id, score)] sorted by score (high first), ties by ID.
    """
    scores = {}
    for ranked in rankings:
        for rank, doc_id in enumerate(ranked):
            scores[doc_id] = scores.get(doc_id, 0.0) + 1.0 / (k + rank)
    return sorted(scores.items(), key=lambda item: (-item[1], item[0]))


class HybridRetriever:
    def __init__(self, docs, faiss_index, bm25_tokens, embed, top_k=5, candidate_k=CANDIDATE_K,
                 procedures=None):
        from rank_bm25 import BM25Okapi

        if faiss_index.ntotal != len(docs) or len(bm25_tokens) != len(docs):
            raise ValueError("index files do not match: rebuild with python -m src.rag.build_index")
        self.docs = docs
        self.faiss = faiss_index
        self.bm25 = BM25Okapi(bm25_tokens)
        self.embed = embed
        self.top_k = top_k
        self.candidate_k = candidate_k
        self.procedures = procedures  # a ProcedureRetriever, or None (D67)

    @classmethod
    def load(cls, index_dir="data/index", embed=None, top_k=None, procedures=False):
        """Load the files written by build_index.py. embed: optional embedder (tests use a fake).

        procedures=True also loads data/index/procedures/ (D67) and fuses its two lists."""
        import faiss

        index_dir = Path(index_dir)
        info_path = index_dir / INFO_FILE
        if not info_path.exists() or not (index_dir / FAISS_FILE).exists():
            raise FileNotFoundError(f"No complete index in {index_dir}: run python -m src.rag.build_index")
        info = json.loads(info_path.read_text(encoding="utf-8"))
        if sha256(index_dir / DOCS_FILE) != info["docs_sha256"]:
            raise ValueError(f"{DOCS_FILE} changed after the index was built: rebuild the index")
        docs = [json.loads(line) for line in open(index_dir / DOCS_FILE, encoding="utf-8")]
        tokens = json.loads((index_dir / BM25_FILE).read_text(encoding="utf-8"))
        if top_k is None:
            top_k = yaml.safe_load(SETTINGS.read_text(encoding="utf-8"))["retrieval"]["top_k"]
        retriever = cls(docs, faiss.read_index(str(index_dir / FAISS_FILE)), tokens,
                        embed or load_embedder(info["embedding_model"]), top_k=top_k)
        retriever.info = info
        if procedures:
            from src.rag.procedures import ProcedureRetriever
            retriever.procedures = ProcedureRetriever.load(index_dir, embed=retriever.embed)
        return retriever

    # ----- the two rankings -----

    def faiss_ranking(self, query, k=None):
        """Document positions, most similar first (cosine similarity of embeddings)."""
        vector = np.asarray(self.embed([query]), dtype="float32")
        _scores, ids = self.faiss.search(vector, k or self.candidate_k)
        return [int(i) for i in ids[0] if i >= 0]

    def bm25_ranking(self, query, k=None):
        """Document positions, highest BM25 score first. Documents scoring 0 are left out."""
        scores = self.bm25.get_scores(tokenize(query))
        order = sorted(range(len(scores)), key=lambda i: (-scores[i], i))
        return [i for i in order[:k or self.candidate_k] if scores[i] > 0]

    # ----- fused search -----

    def search(self, query, k=None):
        """Top-k ATT&CK techniques for a query string, best first."""
        k = k or self.top_k
        faiss_ids = [self.docs[i]["technique_id"] for i in self.faiss_ranking(query)]
        bm25_ids = [self.docs[i]["technique_id"] for i in self.bm25_ranking(query)]
        lists = [faiss_ids, bm25_ids]
        if self.procedures is not None:
            lists += [self.procedures.technique_ranking(query, "faiss", self.candidate_k),
                      self.procedures.technique_ranking(query, "bm25", self.candidate_k)]
        by_id = {d["technique_id"]: d for d in self.docs}
        results = []
        for tid, score in rrf_fuse(lists)[:k]:
            d = by_id[tid]
            results.append(Result(
                technique_id=tid, name=d["name"], document=d["text"], score=score,
                faiss_rank=faiss_ids.index(tid) if tid in faiss_ids else None,
                bm25_rank=bm25_ids.index(tid) if tid in bm25_ids else None,
                tactics=d["tactics"],
            ))
        return results
