"""AbuseIPDB reputation for one IP address (plan Week 5, step 1; decision D37).

API: AbuseIPDB APIv2 CHECK endpoint, https://docs.abuseipdb.com/ (field names checked on
2026-10-17). GET https://api.abuseipdb.com/api/v2/check with headers Key and
Accept: application/json, and parameters ipAddress and maxAgeInDays (1-365, default 30).

Private, loopback, link-local, reserved and multicast addresses are never sent: AbuseIPDB has
nothing useful on them, and lab alerts are full of them. The result then says checked=False,
so the L2 report can say "no public indicators" instead of inventing a reputation.

The API key comes from ABUSEIPDB_API_KEY in .env (never committed).
"""
import ipaddress
import os

import requests

from src.tools.cache import cached

URL = "https://api.abuseipdb.com/api/v2/check"
MAX_AGE_DAYS = 90     # count reports from the last 90 days (as in the plan)
TIMEOUT_S = 15
FIELDS = ("abuseConfidenceScore", "totalReports", "countryCode", "isp",
          "usageType", "isTor", "lastReportedAt")


def is_public_ip(value):
    """True for a valid, globally routable unicast IP. False for anything else, including text
    that is not an IP at all."""
    try:
        ip = ipaddress.ip_address(value.strip())
    except (ValueError, AttributeError):
        return False
    return ip.is_global and not ip.is_multicast   # Python counts some multicast as global


def api_key():
    from dotenv import load_dotenv

    load_dotenv()
    key = os.environ.get("ABUSEIPDB_API_KEY")
    if not key:
        raise RuntimeError("ABUSEIPDB_API_KEY is not set; add it to .env (see .env.example)")
    return key


@cached("abuseipdb")
def lookup(ip):
    """One API call. Raises requests.HTTPError on any error (401 bad key, 422, 429 daily limit),
    so a failure is never cached."""
    r = requests.get(URL, timeout=TIMEOUT_S,
                     headers={"Key": api_key(), "Accept": "application/json"},
                     params={"ipAddress": ip, "maxAgeInDays": MAX_AGE_DAYS})
    r.raise_for_status()
    data = r.json()["data"]
    return {"ip": ip, "checked": True, **{k: data.get(k) for k in FIELDS}}


def check_ip(value):
    """Reputation of one IP, from the cache or the API. Non-public IPs are not looked up."""
    if not is_public_ip(value):
        return {"ip": value, "checked": False, "reason": "not a public IP"}
    return lookup(str(ipaddress.ip_address(value.strip())))   # one spelling per IP in the cache
