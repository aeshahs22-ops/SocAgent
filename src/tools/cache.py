"""On-disk cache for enrichment lookups (plan Week 5, step 1; decision D37).

Every lookup (one IP, one hash) is saved as one JSON file:
    data/cache/<tool>/<sha256 of the key>.json   ->  {"tool", "key", "fetched_at", "result"}

The file name is a hash of the key because IPv6 addresses contain ":", which Windows does not
allow in file names. Entries never expire, so a rerun gives the same enrichment and spends no
API quota. Only successful results are saved: if the function raises (HTTP error, quota
exceeded, no API key), nothing is written and the next call tries again.

Usage:
    @cached("abuseipdb")
    def lookup(ip): ...        # one string argument, already normalized by the caller
"""
import functools
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

CACHE_DIR = Path("data/cache")   # git-ignored; tests point this at a temporary folder


def cache_path(tool, key):
    return CACHE_DIR / tool / f"{hashlib.sha256(key.encode('utf-8')).hexdigest()}.json"


def cached(tool):
    def decorator(func):
        @functools.wraps(func)
        def wrapper(key):
            path = cache_path(tool, key)
            if path.exists():
                return json.loads(path.read_text(encoding="utf-8"))["result"]
            result = func(key)
            entry = {"tool": tool, "key": key,
                     "fetched_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                     "result": result}
            path.parent.mkdir(parents=True, exist_ok=True)
            # Write to a temporary file first, so a crash never leaves half a JSON file behind
            tmp = path.with_suffix(".tmp")
            tmp.write_text(json.dumps(entry, indent=2) + "\n", encoding="utf-8")
            tmp.replace(path)
            return result
        return wrapper
    return decorator
