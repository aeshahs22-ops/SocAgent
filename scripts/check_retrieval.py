"""Measure retrieval alone: for each malicious labeled alert, is its technique in the top 5?

Usage (from the project root, after the labels are frozen with the tag labels-v1):
    python scripts/check_retrieval.py                 # writes eval/results/retrieval_v1.txt
    python scripts/check_retrieval.py --dry-run       # prints only, writes nothing, no freeze needed
    python scripts/check_retrieval.py --run retrieval_v2_bm25 --labels eval/labels_v2.csv \\
        --labels-tag labels-v2 --set v2 --variant bm25_only    # one retrieval variant (D62)

Variants (D62): hybrid (FAISS + BM25 + RRF, the agent's retriever), faiss_only, bm25_only,
strip_encoded (hybrid, encoded blobs removed from the query). D67 adds procedures (RRF of the
procedure-example FAISS and BM25 lists, collapsed to techniques; src/rag/procedures.py) and
hybrid_procedures (RRF of the two technique lists and the two procedure lists). The defaults reproduce
retrieval_v1. Each alert also gets the rank (1-based) of its technique and of its parent in the
top RANK_DEPTH, so hit@10 is reported next to hit@5 without another run.

For every malicious row of eval/labels.csv:
  1. build the query from the UnifiedAlert (src/rag/query.py; never meta, never labels)
  2. run the hybrid retriever (FAISS + BM25 + RRF) for the top 5
  3. exact_hit:  true_technique is one of the 5 IDs
     parent_hit: one of the 5 IDs has the same parent technique (T1059.001 and T1059.003
                 both have parent T1059). Every exact hit is also a parent hit.

Safety checks, so no result is reported on labels that are not real and frozen:
- eval/labels.csv must exist and pass scripts/check_labels.py (else exit 2 / 1);
- without --dry-run, the git tag labels-v1 must exist and eval/labels.csv must be
  unchanged since that tag (plan step 3);
- an existing result file is never overwritten: a changed setting is a new run (rule 8).
Labels are only read. Nothing here changes them or uses them to build the query.
"""
import argparse
import csv
import hashlib
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # so "src" imports work when run as a script

from scripts.check_labels import LABEL_SETS, load_alert_info, load_attack_ids, read_labels, validate  # noqa: E402
from src.schema import UnifiedAlert  # noqa: E402

LABELS = Path("eval/labels.csv")
UNIFIED_DIR = Path("data/unified")
INDEX_DIR = Path("data/index")
RESULTS_DIR = Path("eval/results")
LABELS_TAG = "labels-v1"
K = 5
RANK_DEPTH = 20  # ranks are looked for in this many IDs (= candidates per retriever)
VARIANTS = ("hybrid", "faiss_only", "bm25_only", "strip_encoded", "procedures", "hybrid_procedures")
PROCEDURE_VARIANTS = ("procedures", "hybrid_procedures")


# ---------- scoring (pure functions, unit-tested) ----------

def parent(technique_id):
    return technique_id.split(".")[0]


def score_alert(true_technique, retrieved):
    """Return (exact_hit, parent_hit) for one alert. retrieved: technique IDs, best first."""
    exact = true_technique in retrieved
    parent_hit = parent(true_technique) in {parent(t) for t in retrieved}
    return exact, parent_hit


def ranks(true_technique, ranked):
    """(exact_rank, parent_rank), 1-based, None if not in ranked. ranked: IDs, best first."""
    exact = ranked.index(true_technique) + 1 if true_technique in ranked else None
    parents = [parent(t) for t in ranked]
    par = parents.index(parent(true_technique)) + 1 if parent(true_technique) in parents else None
    return exact, par


def ranked_ids(retriever, query, variant, depth=RANK_DEPTH, procedures=None):
    """Technique IDs best first for one variant. strip_encoded changes the query, not the ranking.

    procedures: a ProcedureRetriever, needed for the D67 variants.
    """
    if variant in PROCEDURE_VARIANTS:
        from src.rag.retriever import rrf_fuse

        lists = [procedures.technique_ranking(query, "faiss", depth),
                 procedures.technique_ranking(query, "bm25", depth)]
        if variant == "hybrid_procedures":
            lists = [[retriever.docs[i]["technique_id"] for i in retriever.faiss_ranking(query, k=depth)],
                     [retriever.docs[i]["technique_id"] for i in retriever.bm25_ranking(query, k=depth)]] + lists
        return [tid for tid, _score in rrf_fuse(lists)[:depth]]
    if variant == "faiss_only":
        return [retriever.docs[i]["technique_id"] for i in retriever.faiss_ranking(query, k=depth)]
    if variant == "bm25_only":
        return [retriever.docs[i]["technique_id"] for i in retriever.bm25_ranking(query, k=depth)]
    return [r.technique_id for r in retriever.search(query, k=depth)]


def evaluate(labels, alerts, retriever, build_query, k=K, variant="hybrid", procedures=None):
    """One result row per malicious label. alerts: alert_id -> UnifiedAlert."""
    rows = []
    for label in labels:
        if label["true_verdict"].lower() != "malicious":
            continue
        query = build_query(alerts[label["alert_id"]])
        ranked = ranked_ids(retriever, query, variant, procedures=procedures)
        retrieved = ranked[:k]
        exact, parent_hit = score_alert(label["true_technique"], retrieved)
        exact_rank, parent_rank = ranks(label["true_technique"], ranked)
        rows.append({"alert_id": label["alert_id"], "true_technique": label["true_technique"],
                     "retrieved": retrieved, "top10": ranked[:10], "exact_hit": exact,
                     "parent_hit": parent_hit, "exact_rank": exact_rank, "parent_rank": parent_rank,
                     "synthetic": label["synthetic"], "query": query})
    return rows


def hits_at(rows, key, k):
    """Rows whose rank under key is k or better."""
    return sum(1 for r in rows if r.get(key) is not None and r[key] <= k)


def summarize(rows):
    n = len(rows)
    exact = sum(r["exact_hit"] for r in rows)
    par = sum(r["parent_hit"] for r in rows)
    exact10, par10 = hits_at(rows, "exact_rank", 10), hits_at(rows, "parent_rank", 10)
    by_source = {}
    for source in sorted({r["alert_id"].split("-")[0] for r in rows}):
        group = [r for r in rows if r["alert_id"].split("-")[0] == source]
        by_source[source] = {"evaluated": len(group),
                             "exact_at_5": hits_at(group, "exact_rank", 5),
                             "exact_at_10": hits_at(group, "exact_rank", 10),
                             "parent_at_5": hits_at(group, "parent_rank", 5),
                             "parent_at_10": hits_at(group, "parent_rank", 10)}
    return {
        "evaluated": n,
        "exact_hits": exact, "exact_hit_at_5": exact / n if n else None,
        "parent_hits": par, "parent_hit_at_5": par / n if n else None,
        "exact_hits_at_10": exact10, "exact_hit_at_10": exact10 / n if n else None,
        "parent_hits_at_10": par10, "parent_hit_at_10": par10 / n if n else None,
        "by_source": by_source,
        "exact_misses": [r["alert_id"] for r in rows if not r["exact_hit"]],
        "parent_misses": [r["alert_id"] for r in rows if not r["parent_hit"]],
    }


def format_report(rows, summary, config):
    lines = [f"Retrieval evaluation: {config['run']}", ""]
    lines += [f"{key}: {value}" for key, value in config.items() if key != "run"]
    lines += ["", "alert_id | true_technique | top-5 retrieved | exact_hit | parent_hit"]
    for r in rows:
        lines.append(f"{r['alert_id']} | {r['true_technique']} | {', '.join(r['retrieved'])} | "
                     f"{'HIT' if r['exact_hit'] else 'miss'} | {'HIT' if r['parent_hit'] else 'miss'}")
    s = summary
    rate = (lambda x: f"{x:.3f}" if x is not None else "n/a")
    lines += [
        "",
        f"Malicious alerts evaluated: {s['evaluated']}",
        f"Exact hit@{config['top_k']}:  {s['exact_hits']}/{s['evaluated']} = {rate(s['exact_hit_at_5'])}",
        f"Parent hit@{config['top_k']}: {s['parent_hits']}/{s['evaluated']} = {rate(s['parent_hit_at_5'])}",
        f"Exact hit@10:  {s['exact_hits_at_10']}/{s['evaluated']} = {rate(s['exact_hit_at_10'])}",
        f"Parent hit@10: {s['parent_hits_at_10']}/{s['evaluated']} = {rate(s['parent_hit_at_10'])}",
    ]
    for source, g in s["by_source"].items():
        lines.append(f"  {source}: {g['evaluated']} alerts; exact @5 {g['exact_at_5']}, @10 {g['exact_at_10']}; "
                     f"parent @5 {g['parent_at_5']}, @10 {g['parent_at_10']}")
    lines += [
        f"Exact misses ({len(s['exact_misses'])}): {', '.join(s['exact_misses']) or '-'}",
        f"Parent misses ({len(s['parent_misses'])}): {', '.join(s['parent_misses']) or '-'}",
    ]
    return "\n".join(lines) + "\n"


# ---------- freeze checks ----------

def git(*args):
    result = subprocess.run(["git", *args], capture_output=True, text=True)
    return result.returncode, result.stdout.strip()


def freeze_problem(labels_path, tag=LABELS_TAG):
    """None if labels_path is committed under the tag (default labels-v1) and unchanged, else the reason."""
    code, _ = git("rev-parse", "--verify", "--quiet", f"refs/tags/{tag}")
    if code != 0:
        return f"git tag {tag} does not exist (labels not frozen yet)"
    code, _ = git("cat-file", "-e", f"{tag}:{labels_path.as_posix()}")
    if code != 0:
        return f"{labels_path} is not part of the tag {tag}"
    code, _ = git("diff", "--quiet", tag, "--", labels_path.as_posix())
    if code != 0:
        return f"{labels_path} changed since the tag {tag}"
    return None


def file_sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


# ---------- main ----------

def main(argv=None):
    parser = argparse.ArgumentParser(description="Retrieval hit@5 on the frozen labels.")
    parser.add_argument("--run", default="retrieval_v1", help="run name; the output is eval/results/<run>.txt")
    parser.add_argument("--labels", type=Path, default=LABELS)
    parser.add_argument("--labels-tag", default=LABELS_TAG, help="git tag the labels file is frozen under")
    parser.add_argument("--variant", choices=VARIANTS, default="hybrid")
    parser.add_argument("--set", dest="label_set", choices=sorted(LABEL_SETS), default="v1",
                        help="labels version for the check_labels.py validation (v1, v2 or wazuh)")
    parser.add_argument("--unified", type=Path, default=UNIFIED_DIR)
    parser.add_argument("--index", type=Path, default=INDEX_DIR)
    parser.add_argument("--dry-run", action="store_true", help="print only; no freeze needed, nothing written")
    args = parser.parse_args(argv)

    if not args.labels.exists():
        print(f"WAITING FOR HUMAN LABELS: {args.labels} does not exist. "
              "No retrieval evaluation was run and no hit@5 is reported.")
        return 2
    alert_info, source = load_alert_info(args.unified)
    header, labels = read_labels(args.labels)
    base_rows = read_labels(LABELS)[1] if args.label_set == "v2" else None  # v1 rows unchanged in v2
    report = validate(header, labels, alert_info, load_attack_ids(), label_set=args.label_set,
                      base_rows=base_rows)
    if report.errors or "MANIFEST.csv only" in source or not alert_info:
        print("Labels or alert data are not ready; run scripts/check_labels.py. No evaluation run.")
        for e in report.errors:
            print(f"  - {e}")
        return 1

    if not args.dry_run:
        problem = freeze_problem(args.labels, args.labels_tag)
        if problem:
            print(f"NOT FROZEN: {problem}. Freeze first (reports/week2_notes.md), or use --dry-run.")
            return 1
    out_txt = RESULTS_DIR / f"{args.run}.txt"
    out_dir = RESULTS_DIR / args.run
    if not args.dry_run and (out_txt.exists() or out_dir.exists()):
        print(f"{out_txt} already exists. Results are never overwritten: use a new --run name.")
        return 1

    from src.rag.query import QUERY_FIELDS, build_query
    from src.rag.retriever import CANDIDATE_K, RRF_K, HybridRetriever

    retriever = HybridRetriever.load(args.index, top_k=K)
    alerts = {}
    for label in labels:
        path = args.unified / f"{label['alert_id']}.json"
        alerts[label["alert_id"]] = UnifiedAlert.model_validate_json(path.read_text(encoding="utf-8"))

    procedures = None
    if args.variant in PROCEDURE_VARIANTS:
        from src.rag.procedures import ProcedureRetriever
        procedures = ProcedureRetriever.load(args.index, embed=retriever.embed)
    strip = args.variant == "strip_encoded"
    rows = evaluate(labels, alerts, retriever, lambda alert: build_query(alert, strip=strip), k=K,
                    variant=args.variant, procedures=procedures)
    changed = sum(build_query(alerts[r["alert_id"]], strip=True) != build_query(alerts[r["alert_id"]])
                  for r in rows)
    summary = summarize(rows)
    _, commit = git("rev-parse", "HEAD")
    config = {
        "run": args.run + (" (DRY RUN: not written, labels may not be frozen)" if args.dry_run else ""),
        "date_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M"),
        "commit": commit or "unknown",
        "labels_file": args.labels.as_posix(),
        "labels_sha256": file_sha256(args.labels),
        "labels_tag": args.labels_tag,
        "variant": args.variant,
        "queries_with_encoded_blobs": changed,
        "rank_depth": RANK_DEPTH,
        "procedure_docs_sha256": procedures.info["docs_sha256"] if procedures else None,
        "procedures_indexed": procedures.info["indexed"] if procedures else None,
        "attack_version": retriever.info["attack_version"],
        "attack_bundle_sha256": retriever.info["attack_bundle_sha256"],
        "documents_indexed": retriever.info["indexed"],
        "embedding_model": retriever.info["embedding_model"],
        "top_k": K,
        "candidate_k_per_retriever": CANDIDATE_K,
        "rrf": f"score += 1 / ({RRF_K} + rank), rank from 0",
        "query_fields": "rule_name, " + ", ".join(label for label, _, _ in QUERY_FIELDS),
    }
    text = format_report(rows, summary, config)
    print(text)
    if args.dry_run:
        return 0

    out_txt.write_text(text, encoding="utf-8")
    out_dir.mkdir(parents=True)  # rule 7: config, commit and outputs of every run
    (out_dir / "config.json").write_text(json.dumps({**config, "summary": summary}, indent=2), encoding="utf-8")
    with open(out_dir / "per_alert.csv", "w", newline="", encoding="utf-8") as f:
        # No query column: queries contain raw command lines, which are never committed (rule 6)
        writer = csv.DictWriter(f, fieldnames=["alert_id", "true_technique", "retrieved", "exact_hit",
                                               "parent_hit", "exact_rank", "parent_rank", "top10",
                                               "synthetic"], extrasaction="ignore")
        writer.writeheader()
        for r in rows:
            writer.writerow({**r, "retrieved": " ".join(r["retrieved"]), "top10": " ".join(r["top10"])})
    print(f"Wrote {out_txt} and {out_dir}/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
