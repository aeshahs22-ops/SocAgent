"""Pull Wazuh alerts for one time window and one agent from the Wazuh Indexer (plan Week 6, D54).

Usage (from the project root, on the lab host, with the settings in .env):
    python scripts/pull_wazuh_alerts.py --name s1_s20 --from-log lab/scenario_log.csv --agent-name Wazuh-Windows-Victim
    python scripts/pull_wazuh_alerts.py --name normal_n1 --from-log lab/normal_activity_log.csv --agent-id 002
    python scripts/pull_wazuh_alerts.py --name custom --start 2026-10-23T12:00:00+03:00 --end 2026-10-23T13:00:00+03:00 --agent-name Wazuh-Windows-Victim

Settings (environment or .env, never on the command line, never printed):
    WAZUH_HOST          Indexer host name as in its certificate (e.g. wazuh.indexer)
    WAZUH_INDEXER_PORT  default 9200
    WAZUH_USER          an Indexer user that may read wazuh-alerts-*
    WAZUH_PASS          its password
    WAZUH_CA_CERT       path to the lab root CA (root-ca.pem) that signed the Indexer certificate

Output in data/detections/wazuh/ (raw events, ignored by git; rule 6):
- <name>.jsonl       one Indexer hit per line, exactly as returned (_index, _id, _source, sort)
- <name>.pull.json   what was asked and what came back: window, agent, query, pages, counts
                     per index/agent/rule, first/last timestamp, sha256 of the .jsonl

Safety:
- TLS is always verified against WAZUH_CA_CERT; there is no switch to turn it off.
- An existing <name>.jsonl or <name>.pull.json is never overwritten: use a new --name.
- Nothing is saved unless the number of alerts collected equals the total the Indexer reports
  (no silent truncation). Pages are fetched with search_after on (timestamp, id), so equal
  timestamps cannot be skipped or repeated at a page border.
- Errors are printed without the password (it is also never put in a URL).

Exit codes: 0 = saved, 1 = refused or failed (nothing saved).
"""
import argparse
import hashlib
import json
import os
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # so "scripts" imports work when run as a script

from scripts.check_lab_logs import NORMAL_COLUMNS, SCENARIO_COLUMNS, check_file, parse_time  # noqa: E402

OUT_DIR = Path("data/detections/wazuh")
INDEX = "wazuh-alerts-*"
PAGE_SIZE = 500
TIMEOUT_S = 60
TIME_FIELD = "timestamp"   # when the Wazuh manager wrote the alert (UTC); Sysmon UtcTime is about 1 s earlier
SORT = [{TIME_FIELD: {"order": "asc"}}, {"id": {"order": "asc"}}]   # id: the Wazuh alert id, unique


class PullError(Exception):
    pass


# ---------- settings and inputs ----------

def load_settings(env=None):
    """Indexer settings from the environment (after .env). Raises PullError if one is missing."""
    env = os.environ if env is None else env
    missing = [k for k in ("WAZUH_HOST", "WAZUH_USER", "WAZUH_PASS", "WAZUH_CA_CERT") if not env.get(k)]
    if missing:
        raise PullError(f"missing settings in .env: {', '.join(missing)}")
    ca = Path(env["WAZUH_CA_CERT"])
    if not ca.is_file():
        raise PullError(f"WAZUH_CA_CERT does not point to a file: {ca}")
    port = env.get("WAZUH_INDEXER_PORT") or "9200"
    return {"url": f"https://{env['WAZUH_HOST']}:{port}", "auth": (env["WAZUH_USER"], env["WAZUH_PASS"]),
            "ca": str(ca)}


def window_from_log(path, pad_minutes):
    """(start, end) covering every row of a scenario or normal-activity log, padded on both sides."""
    for columns, id_column, prefix in ((SCENARIO_COLUMNS, "scenario_id", "S"), (NORMAL_COLUMNS, "activity_id", "N")):
        rep = check_file(path, columns, id_column, prefix, technique=id_column == "scenario_id")
        if not rep.errors:
            break
    else:
        raise PullError(f"{path} is not a valid scenario or normal-activity log: " + "; ".join(rep.errors))
    pad = timedelta(minutes=pad_minutes)
    start = min(parse_time(r["start_time"]) for r in rep.rows) - pad
    end = max(parse_time(r["end_time"]) for r in rep.rows) + pad
    return start, end


def utc_text(dt):
    """2026-10-23T09:26:33.963Z (millisecond precision, the Indexer's own)."""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.astimezone(timezone.utc).microsecond // 1000:03d}Z"


def build_query(start, end, agent_name=None, agent_id=None):
    if not agent_name and not agent_id:
        raise PullError("give --agent-name or --agent-id: alerts of other agents must not be mixed in")
    filters = [{"range": {TIME_FIELD: {"gte": utc_text(start), "lte": utc_text(end),
                                       "format": "strict_date_optional_time"}}}]
    if agent_name:
        filters.append({"term": {"agent.name": agent_name}})
    if agent_id:
        filters.append({"term": {"agent.id": agent_id}})
    return {"bool": {"filter": filters}}


# ---------- Indexer calls ----------

def redact(text, settings):
    password = settings["auth"][1]
    return text.replace(password, "<WAZUH_PASS>") if password else text


def search_page(session, settings, query, search_after=None, page_size=PAGE_SIZE):
    body = {"size": page_size, "query": query, "sort": SORT, "track_total_hits": True}
    if search_after is not None:
        body["search_after"] = search_after
    try:
        r = session.post(f"{settings['url']}/{INDEX}/_search", json=body, auth=settings["auth"],
                         verify=settings["ca"], timeout=TIMEOUT_S)
    except requests.exceptions.SSLError as exc:
        raise PullError(f"TLS verification against WAZUH_CA_CERT failed: {redact(str(exc), settings)}") from None
    except requests.exceptions.RequestException as exc:
        raise PullError(f"request failed: {type(exc).__name__}: {redact(str(exc), settings)}") from None
    if r.status_code == 401:
        raise PullError("HTTP 401: the Indexer rejected WAZUH_USER/WAZUH_PASS")
    if r.status_code != 200:
        raise PullError(f"HTTP {r.status_code}: {redact(r.text[:300], settings)}")
    data = r.json()
    if data.get("timed_out") or (data.get("_shards") or {}).get("failed"):
        raise PullError("the Indexer reported a timed-out or partially failed search")
    total = data["hits"]["total"]
    if total.get("relation") != "eq":
        raise PullError(f"the Indexer gave only a lower bound for the total ({total}); refusing")
    return data["hits"]["hits"], total["value"]


def pull(session, settings, query, page_size=PAGE_SIZE):
    """Every hit of the query, in (timestamp, id) order. Returns (hits, total, pages)."""
    hits, total, pages, after = [], None, 0, None
    while True:
        page, page_total = search_page(session, settings, query, after, page_size)
        pages += 1
        if total is None:
            total = page_total
        elif page_total != total:
            raise PullError(f"the total changed during the pull ({total} -> {page_total}); pull again later")
        hits.extend(page)
        if len(page) < page_size or len(hits) >= total:
            break
        after = page[-1]["sort"]
    if len(hits) != total:
        raise PullError(f"collected {len(hits)} alerts but the Indexer reports {total}; nothing saved")
    ids = Counter(h["_id"] for h in hits)
    repeated = [i for i, n in ids.items() if n > 1]
    if repeated:
        raise PullError(f"{len(repeated)} documents came back twice (e.g. {repeated[0]}); nothing saved")
    return hits, total, pages


# ---------- output ----------

def summary(hits):
    src = [h.get("_source", {}) for h in hits]
    stamps = sorted(s.get("timestamp", "") for s in src)
    return {
        "indices": dict(Counter(h.get("_index") for h in hits)),
        "agents": dict(Counter(f"{s.get('agent', {}).get('id')} {s.get('agent', {}).get('name')}" for s in src)),
        "rules": dict(Counter(str(s.get("rule", {}).get("id")) for s in src).most_common()),
        "first_timestamp": stamps[0] if stamps else None,
        "last_timestamp": stamps[-1] if stamps else None,
    }


def save(name, hits, info, out_dir=OUT_DIR):
    """Write <name>.jsonl and <name>.pull.json. Refuses if either exists."""
    jsonl, meta = out_dir / f"{name}.jsonl", out_dir / f"{name}.pull.json"
    for path in (jsonl, meta):
        if path.exists():
            raise PullError(f"{path} already exists; evidence is never overwritten (use a new --name)")
    out_dir.mkdir(parents=True, exist_ok=True)
    text = "".join(json.dumps(h, ensure_ascii=False) + "\n" for h in hits)
    tmp = jsonl.with_suffix(".jsonl.part")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(jsonl)
    info = dict(info, alerts_file=jsonl.as_posix(),
                alerts_sha256=hashlib.sha256(text.encode("utf-8")).hexdigest())
    meta.write_text(json.dumps(info, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return jsonl, meta


def main(argv=None, session=None, env=None, now=None):
    parser = argparse.ArgumentParser(description="Pull Wazuh alerts for one window and agent (read-only on the Indexer).")
    parser.add_argument("--name", required=True, help="output name: data/detections/wazuh/<name>.jsonl")
    parser.add_argument("--from-log", type=Path, help="lab/scenario_log.csv or lab/normal_activity_log.csv")
    parser.add_argument("--pad-minutes", type=float, default=5.0, help="added before and after the log's window")
    parser.add_argument("--start", help="ISO 8601 with offset, instead of --from-log")
    parser.add_argument("--end", help="ISO 8601 with offset, instead of --from-log")
    parser.add_argument("--agent-name")
    parser.add_argument("--agent-id")
    parser.add_argument("--page-size", type=int, default=PAGE_SIZE)
    parser.add_argument("--out-dir", type=Path, default=OUT_DIR)
    args = parser.parse_args(argv)

    try:
        if env is None:
            from dotenv import load_dotenv
            load_dotenv()
        settings = load_settings(env)
        if args.from_log:
            start, end = window_from_log(args.from_log, args.pad_minutes)
            source = args.from_log.as_posix()
        elif args.start and args.end:
            start, end = parse_time(args.start), parse_time(args.end)
            source = "command line"
        else:
            raise PullError("give --from-log, or --start and --end")
        if end <= start:
            raise PullError("the window ends before it starts")
        if not 0 < args.page_size <= 10000:
            raise PullError("--page-size must be 1-10000 (the Indexer's max_result_window)")
        for path in (args.out_dir / f"{args.name}.jsonl", args.out_dir / f"{args.name}.pull.json"):
            if path.exists():
                raise PullError(f"{path} already exists; evidence is never overwritten (use a new --name)")
        query = build_query(start, end, args.agent_name, args.agent_id)
        hits, total, pages = pull(session or requests.Session(), settings, query, args.page_size)
    except PullError as exc:
        print(f"REFUSED: {exc}")
        return 1

    pulled_at = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%d %H:%M:%S")
    info = {
        "name": args.name, "pulled_at_utc": pulled_at, "indexer": settings["url"],
        "tls": "verified against the lab CA file (WAZUH_CA_CERT)", "index": INDEX,
        "window_start": start.isoformat(), "window_end": end.isoformat(),
        "window_start_utc": utc_text(start), "window_end_utc": utc_text(end),
        "window_source": source, "pad_minutes": args.pad_minutes if args.from_log else 0,
        "time_field": f"{TIME_FIELD} (when the Wazuh manager wrote the alert)",
        "agent_name": args.agent_name, "agent_id": args.agent_id, "query": query, "sort": SORT,
        "page_size": args.page_size, "pages": pages, "total_reported": total, "collected": len(hits),
        **summary(hits),
    }
    try:
        jsonl, meta = save(args.name, hits, info, args.out_dir)
    except PullError as exc:
        print(f"REFUSED: {exc}")
        return 1
    print(f"Saved {len(hits)} alerts ({pages} page(s), total reported {total}) to {jsonl} and {meta}")
    for key in ("indices", "agents"):
        print(f"  {key}: {info[key]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
