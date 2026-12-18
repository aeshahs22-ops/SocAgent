"""Build the ATT&CK retrieval index: STIX bundle -> FAISS (semantic) + BM25 (lexical).

Usage (from the project root, after scripts/download_attack.py):
    python -m src.rag.build_index

Input:  data/mitre/enterprise-attack.json (path from config/settings.yaml)
Output: data/index/ (ignored by Git, rule 6)
    docs.jsonl        one ATT&CK document per line; row i is FAISS vector i and BM25 doc i
    faiss.index       FAISS IndexFlatIP over L2-normalized embeddings (= exact cosine search)
    bm25_tokens.json  the tokenized BM25 corpus (BM25 itself is rebuilt from it when loading)
    index_info.json   ATT&CK version, counts, embedding model, checksums

One document per technique and sub-technique. Revoked and deprecated objects are
skipped. Embeddings are computed locally with sentence-transformers; no remote API.
"""
import argparse
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path

import yaml

SETTINGS = Path("config/settings.yaml")
DOCS_FILE = "docs.jsonl"
FAISS_FILE = "faiss.index"
BM25_FILE = "bm25_tokens.json"
INFO_FILE = "index_info.json"

# The text that goes into a document is cut to this many characters per section, so one
# very long description cannot dominate BM25. MiniLM itself only reads the first 256 tokens.
MAX_DETECTION_CHARS = 3000


# ---------- parsing the STIX bundle ----------

CITATION = re.compile(r"\(Citation:[^)]*\)")
MD_LINK = re.compile(r"\[([^\]]+)\]\([^)]+\)")
HTML_TAG = re.compile(r"</?[a-zA-Z]+>")


def clean_text(text):
    """ATT&CK descriptions contain "(Citation: ...)" markers, Markdown links and <code> tags.
    Keep only the words: "[Empire](https://...)" -> "Empire", "<code>net</code>" -> "net"."""
    text = CITATION.sub("", text or "")
    text = MD_LINK.sub(r"\1", text)
    text = HTML_TAG.sub("", text)
    return re.sub(r"[ \t]+", " ", text).strip()


def attack_id(obj):
    """The ATT&CK ID (e.g. "T1059.001") from the object's mitre-attack external reference."""
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return ref["external_id"]
    return None


def is_active(obj):
    """False for revoked or deprecated objects (both flags may be missing = active)."""
    return not obj.get("revoked", False) and not obj.get("x_mitre_deprecated", False)


def detection_guidance(bundle):
    """technique STIX id -> list of detection texts.

    ATT&CK 18+ has no x_mitre_detection field on techniques any more. Detection guidance
    lives in x-mitre-detection-strategy objects linked by "detects" relationships, and each
    strategy lists analytics (x-mitre-analytic) whose description says what to look for.
    Older bundles still have x_mitre_detection; parse_techniques uses it when present.
    """
    objects = {o["id"]: o for o in bundle["objects"]}
    guidance = {}
    for rel in bundle["objects"]:
        if rel["type"] != "relationship" or rel.get("relationship_type") != "detects" or not is_active(rel):
            continue
        strategy = objects.get(rel["source_ref"])
        if not strategy or strategy["type"] != "x-mitre-detection-strategy" or not is_active(strategy):
            continue
        texts = [strategy["name"]]
        for ref in strategy.get("x_mitre_analytic_refs", []):
            analytic = objects.get(ref)
            if analytic and is_active(analytic) and analytic.get("description"):
                platforms = ", ".join(analytic.get("x_mitre_platforms", []))
                description = clean_text(analytic["description"])
                texts.append(f"({platforms}) {description}" if platforms else description)
        guidance.setdefault(rel["target_ref"], []).extend(texts)
    return guidance


def parse_techniques(bundle):
    """Return (techniques, stats). One dict per active technique/sub-technique, sorted by ID.

    stats counts what was found and skipped, so build_index can report it.
    """
    patterns = [o for o in bundle["objects"] if o.get("type") == "attack-pattern"]
    stats = {"attack_patterns_found": len(patterns), "revoked_skipped": 0,
             "deprecated_skipped": 0, "no_attack_id_skipped": 0}
    names = {attack_id(o): o["name"] for o in patterns if is_active(o) and attack_id(o)}
    guidance = detection_guidance(bundle)

    techniques = []
    for obj in patterns:
        if obj.get("revoked", False):
            stats["revoked_skipped"] += 1
            continue
        if obj.get("x_mitre_deprecated", False):
            stats["deprecated_skipped"] += 1
            continue
        tid = attack_id(obj)
        if tid is None:
            stats["no_attack_id_skipped"] += 1
            continue
        parent = tid.split(".")[0]
        # Sub-techniques are shown as "Parent: Sub" on attack.mitre.org; "PowerShell" alone
        # would lose the "Command and Scripting Interpreter" context.
        full_name = f"{names.get(parent, parent)}: {obj['name']}" if "." in tid else obj["name"]
        detection = guidance.get(obj["id"], [])
        if obj.get("x_mitre_detection"):
            detection = [clean_text(obj["x_mitre_detection"])] + detection
        techniques.append({
            "technique_id": tid,
            "name": full_name,
            "description": clean_text(obj.get("description", "")),
            "tactics": [p["phase_name"] for p in obj.get("kill_chain_phases", [])
                        if p.get("kill_chain_name") == "mitre-attack"],
            "platforms": obj.get("x_mitre_platforms", []),
            "detection": detection,
            "is_subtechnique": "." in tid,
            "stix_id": obj["id"],
        })
    techniques.sort(key=lambda t: t["technique_id"])
    ids = [t["technique_id"] for t in techniques]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate ATT&CK IDs among active techniques")
    stats["indexed"] = len(techniques)
    return techniques, stats


def bundle_version(bundle):
    collection = next((o for o in bundle["objects"] if o.get("type") == "x-mitre-collection"), {})
    return collection.get("x_mitre_version"), collection.get("modified")


def document_text(t):
    """The text that is embedded and BM25-indexed for one technique (format from the task)."""
    detection = " ".join(t["detection"])[:MAX_DETECTION_CHARS]
    return (f"{t['technique_id']}\n{t['name']}\n\n"
            f"Description:\n{t['description']}\n\n"
            f"Tactics:\n{', '.join(t['tactics'])}\n\n"
            f"Platforms:\n{', '.join(t['platforms'])}\n\n"
            f"Detection guidance:\n{detection}")


# ---------- BM25 tokens and embeddings (shared with retriever.py) ----------

TOKEN = re.compile(r"[a-z0-9]+")


def tokenize(text):
    """Lowercase alphanumeric tokens. Paths and command lines split into their parts,
    e.g. "C:\\Windows\\System32\\cmd.exe /c" -> c, windows, system32, cmd, exe, c."""
    return TOKEN.findall(text.lower())


def load_embedder(model_name):
    """Local sentence-transformers model. Returns a function: list[str] -> float32 array (n, dim),
    L2-normalized so that inner product = cosine similarity.

    The first call downloads the model weights from Hugging Face into the local cache;
    after that, embeddings are computed fully offline.
    """
    try:
        from sentence_transformers import SentenceTransformer  # heavy import, only when needed
    except ImportError:
        raise SystemExit("sentence-transformers is not installed: pip install -r requirements.txt")
    try:
        model = SentenceTransformer(model_name, device="cpu")
    except OSError as e:
        raise SystemExit(f"Cannot load {model_name} (first use downloads it from huggingface.co): {e}")

    def embed(texts):
        return model.encode(list(texts), batch_size=64, normalize_embeddings=True,
                            convert_to_numpy=True, show_progress_bar=False).astype("float32")

    return embed


def build_faiss(vectors):
    import faiss

    index = faiss.IndexFlatIP(vectors.shape[1])
    index.add(vectors)
    return index


# ---------- main ----------

def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def build(mitre_path, index_dir, model_name, embed=None):
    """Build every index file. embed can be passed in (tests use a small fake embedder)."""
    import faiss

    bundle = json.loads(Path(mitre_path).read_text(encoding="utf-8"))
    techniques, stats = parse_techniques(bundle)
    version, modified = bundle_version(bundle)
    docs = [{**t, "text": document_text(t)} for t in techniques]

    # Embed first: if the model cannot be loaded, no half-built index is left behind.
    embed = embed or load_embedder(model_name)
    vectors = embed([d["text"] for d in docs])

    index_dir = Path(index_dir)
    index_dir.mkdir(parents=True, exist_ok=True)
    with open(index_dir / DOCS_FILE, "w", encoding="utf-8", newline="\n") as f:
        for d in docs:
            f.write(json.dumps(d, ensure_ascii=False, sort_keys=True) + "\n")
    (index_dir / BM25_FILE).write_text(json.dumps([tokenize(d["text"]) for d in docs]), encoding="utf-8")
    faiss.write_index(build_faiss(vectors), str(index_dir / FAISS_FILE))

    info = {
        "attack_version": version,
        "attack_bundle_modified": modified,
        "attack_bundle_sha256": sha256(mitre_path),
        "built_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M"),
        **stats,
        "embedding_model": model_name,
        "embedding_dim": int(vectors.shape[1]),
        "faiss_index": "IndexFlatIP over L2-normalized vectors (exact cosine)",
        "bm25": "rank_bm25.BM25Okapi, default k1=1.5, b=0.75, tokens [a-z0-9]+ lowercased",
        "docs_sha256": sha256(index_dir / DOCS_FILE),
    }
    (index_dir / INFO_FILE).write_text(json.dumps(info, indent=2), encoding="utf-8")
    return info


def main():
    settings = yaml.safe_load(SETTINGS.read_text(encoding="utf-8"))
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--mitre", default=settings["paths"]["mitre"])
    parser.add_argument("--out", default=settings["paths"]["index"])
    args = parser.parse_args()
    model = settings["retrieval"]["embedding_model"]

    info = build(args.mitre, args.out, model)
    print(f"ATT&CK version: {info['attack_version']} (bundle modified {info['attack_bundle_modified']})")
    print(f"attack-pattern objects found: {info['attack_patterns_found']}")
    print(f"Revoked skipped: {info['revoked_skipped']}")
    print(f"Deprecated skipped: {info['deprecated_skipped']}")
    print(f"Without an ATT&CK ID skipped: {info['no_attack_id_skipped']}")
    print(f"Documents indexed: {info['indexed']}")
    print(f"Embedding model: {model} (dim {info['embedding_dim']})")
    for name in (DOCS_FILE, FAISS_FILE, BM25_FILE, INFO_FILE):
        print(f"Wrote {Path(args.out) / name}")


if __name__ == "__main__":
    main()
