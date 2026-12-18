"""Find IPs and file hashes in an alert with code, and look them up (plan Week 5, step 2; D38).

IPs come from named fields only: the alert's src_ip and dst_ip, and the raw_log fields the
adapters map to them (SourceIp, SourceAddress, IpAddress, DestinationIp, DestAddress; see
src/adapters/sigma_adapter.py). Free text such as CommandLine is not searched: in our data,
version numbers like "1.0.0.0" and "2.5.5.15" look like IPs.

Hashes come from Sysmon's Hashes field, e.g.
    SHA1=8925...,MD5=C648...,SHA256=3FA4...,IMPHASH=239D...
One hash per file is kept (SHA256, else SHA1, else MD5) so each file costs one VirusTotal
lookup. IMPHASH is not a file hash and is ignored.

raw_log field names are matched at any depth and ignoring case. alert.meta is never read (rule 1).
"""
import ipaddress
import re

import requests

from src.tools.abuseipdb import check_ip, is_public_ip
from src.tools.virustotal import check_hash

IP_FIELDS = {"sourceip", "sourceaddress", "ipaddress", "destinationip", "destaddress"}
HASH_FIELDS = {"hashes"}
HASH_LENGTHS = {"SHA256": 64, "SHA1": 40, "MD5": 32}       # in order of preference
HASH_PAIR = re.compile(r"\b(SHA256|SHA1|MD5)=([0-9A-Fa-f]+)", re.IGNORECASE)


def leaf_fields(data, prefix="raw_log"):
    """(path, key, value) for every non-dict value in a nested dict."""
    for key, value in data.items():
        path = f"{prefix}.{key}"
        if isinstance(value, dict):
            yield from leaf_fields(value, path)
        else:
            yield path, str(key), value


def normalize_ip(value):
    """The standard spelling of an IP, or None if value is not one ("-", "", a host name)."""
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None
    if ip.version == 6 and ip.ipv4_mapped:    # "::ffff:8.8.8.8" is the IPv4 address 8.8.8.8
        ip = ip.ipv4_mapped
    return str(ip)


def best_hash(text):
    """(type, lowercase hex) of the preferred hash in a Sysmon Hashes value, or None."""
    found = {}
    for algo, value in HASH_PAIR.findall(str(text)):
        algo = algo.upper()
        if len(value) == HASH_LENGTHS[algo]:
            found.setdefault(algo, value.lower())
    for algo in HASH_LENGTHS:
        if algo in found:
            return algo.lower(), found[algo]
    return None


def add(found, value, field, **extra):
    """Add one indicator to found {value: entry}, merging the field list of duplicates."""
    entry = found.setdefault(value, {"value": value, **extra, "fields": []})
    if field not in entry["fields"]:
        entry["fields"].append(field)


def extract_indicators(alert):
    """{"ips": [...], "hashes": [...]} in the order they appear in the alert.

    ip:   {"value", "public", "fields"}   (public = worth an AbuseIPDB lookup)
    hash: {"value", "type", "fields"}     (type = sha256, sha1 or md5)
    """
    ips, hashes = {}, {}
    candidates = [("src_ip", alert.src_ip), ("dst_ip", alert.dst_ip)]
    candidates += [(path, value) for path, key, value in leaf_fields(alert.raw_log)
                   if key.lower() in IP_FIELDS]
    for field, value in candidates:
        ip = normalize_ip(value) if value else None
        if ip:
            add(ips, ip, field, public=is_public_ip(ip))

    for path, key, value in leaf_fields(alert.raw_log):
        if key.lower() in HASH_FIELDS:
            found = best_hash(value)
            if found:
                add(hashes, found[1], path, type=found[0])
    return {"ips": list(ips.values()), "hashes": list(hashes.values())}


def lookup(tool, value):
    """Call one tool. An error is returned as {"error": ...}, never as a clean result."""
    try:
        return tool(value)
    except (requests.RequestException, RuntimeError, ValueError, KeyError) as exc:
        return {"error": f"{type(exc).__name__}: {exc}"}


def enrich(alert):
    """extract_indicators plus a "lookup" for each indicator: the tool result, an error, or
    None for a non-public IP (not looked up)."""
    found = extract_indicators(alert)
    for ip in found["ips"]:
        ip["lookup"] = lookup(check_ip, ip["value"]) if ip["public"] else None
    for h in found["hashes"]:
        h["lookup"] = lookup(check_hash, h["value"])
    return found
