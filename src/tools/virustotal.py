"""VirusTotal file report for one hash (plan Week 5, step 1; decision D37).

API: VirusTotal API v3, "Get a file report", https://docs.virustotal.com/reference/file-info
(checked on 2026-10-17). GET https://www.virustotal.com/api/v3/files/{id} with header
x-apikey; id is a SHA-256, SHA-1 or MD5. A file VirusTotal has never seen gives HTTP 404
(NotFoundError, https://docs.virustotal.com/reference/errors). Attribute names are from the
File object page, https://docs.virustotal.com/reference/files.

"Not found" is a real answer and is cached like any other. Other errors (401 bad key,
429 QuotaExceededError) raise and are not cached.

The public API allows 4 requests per minute and 500 per day, so real calls are spaced at
least 15 seconds apart. Cached answers do not wait.

The API key comes from VT_API_KEY in .env (never committed).
"""
import os
import re
import time

import requests

from src.tools.cache import cached

URL = "https://www.virustotal.com/api/v3/files/{}"
TIMEOUT_S = 15
MIN_SECONDS_BETWEEN_CALLS = 15             # public API: 4 requests per minute
HASH_PATTERN = re.compile(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}")   # MD5, SHA-1, SHA-256

_last_call = 0.0                           # time.monotonic() of the last real API call


def is_hash(value):
    return isinstance(value, str) and HASH_PATTERN.fullmatch(value.strip().lower()) is not None


def api_key():
    from dotenv import load_dotenv

    load_dotenv()
    key = os.environ.get("VT_API_KEY")
    if not key:
        raise RuntimeError("VT_API_KEY is not set; add it to .env (see .env.example)")
    return key


def wait_for_rate_limit():
    global _last_call
    wait = _last_call + MIN_SECONDS_BETWEEN_CALLS - time.monotonic()
    if wait > 0:
        time.sleep(wait)
    _last_call = time.monotonic()


@cached("virustotal")
def lookup(h):
    """One API call. Raises requests.HTTPError on any error except 404."""
    key = api_key()
    wait_for_rate_limit()
    r = requests.get(URL.format(h), headers={"x-apikey": key}, timeout=TIMEOUT_S)
    if r.status_code == 404:
        return {"hash": h, "checked": True, "found": False}
    r.raise_for_status()
    a = r.json()["data"]["attributes"]
    return {"hash": h, "checked": True, "found": True,
            "stats": a.get("last_analysis_stats"),          # malicious, suspicious, undetected, ...
            "meaningful_name": a.get("meaningful_name"),
            "type_description": a.get("type_description"),
            "last_analysis_date": a.get("last_analysis_date")}   # Unix time, UTC


def check_hash(value):
    """File report for one hash, from the cache or the API. Anything that is not an MD5, SHA-1
    or SHA-256 hex string is not looked up."""
    if not is_hash(value):
        return {"hash": value, "checked": False, "reason": "not an MD5, SHA-1 or SHA-256 hash"}
    return lookup(value.strip().lower())   # one spelling per hash in the cache
