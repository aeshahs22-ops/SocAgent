"""Indicator extraction and enrichment tests on small hand-made alerts; the tools are mocked."""
from datetime import datetime, timezone

import pytest
import requests

import src.tools.indicators as ind
from src.schema import UnifiedAlert

# Same format as Sysmon's Hashes field in our data (uppercase hex, comma separated)
SHA1 = "892503B20247B341CFD20DDA5FDACFA41527A087"
MD5 = "C648901695E275C8F2AD04B687A68CE2"
SHA256 = "3FA4912EB43FC304652D7B01F118589259861E2D628FA7C86193E54D5F987670"
IMPHASH = "239D911DFA7551A8B735680BC39B2238"
SYSMON_HASHES = f"SHA1={SHA1},MD5={MD5},SHA256={SHA256},IMPHASH={IMPHASH}"


def alert(raw_log, src_ip=None, dst_ip=None, meta=None):
    return UnifiedAlert(alert_id="t-1", timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
                        source="test", rule_name="test rule", rule_severity="high",
                        src_ip=src_ip, dst_ip=dst_ip, raw_log=raw_log, meta=meta or {})


# ---------- hashes ----------

def test_sysmon_hashes_keeps_sha256():
    found = ind.extract_indicators(alert({"EventID": 1, "Hashes": SYSMON_HASHES}))
    assert found["hashes"] == [{"value": SHA256.lower(), "type": "sha256", "fields": ["raw_log.Hashes"]}]


@pytest.mark.parametrize("hashes, expected", [
    (f"MD5={MD5},IMPHASH={IMPHASH}", ("md5", MD5.lower())),      # seen in our data
    (f"SHA1={SHA1},MD5={MD5}", ("sha1", SHA1.lower())),
    (f"sha256={SHA256.lower()}", ("sha256", SHA256.lower())),    # lowercase works too
    (f"IMPHASH={IMPHASH}", None),                                # not a file hash
    (f"SHA256={SHA256[:-1]},MD5=XYZ", None),                     # wrong length, not hex
    ("", None),
    ("-", None),
])
def test_best_hash(hashes, expected):
    assert ind.best_hash(hashes) == expected


def test_same_file_twice_is_one_hash():
    raw = {"Hashes": SYSMON_HASHES, "Parent": {"Hashes": SYSMON_HASHES}}
    found = ind.extract_indicators(alert(raw))
    assert len(found["hashes"]) == 1
    assert found["hashes"][0]["fields"] == ["raw_log.Hashes", "raw_log.Parent.Hashes"]


def test_hash_text_in_other_fields_is_ignored():
    raw = {"CommandLine": f"certutil -hashfile x.exe SHA256 # {SHA256}", "ConfigurationFileHash": SYSMON_HASHES}
    assert ind.extract_indicators(alert(raw))["hashes"] == []


# ---------- IPs ----------

def test_sysmon_network_event():
    raw = {"EventID": 3, "SourceIp": "10.0.2.13", "DestinationIp": "8.8.8.8", "SourceIsIpv6": "false"}
    found = ind.extract_indicators(alert(raw, src_ip="10.0.2.13", dst_ip="8.8.8.8"))
    assert found["ips"] == [
        {"value": "10.0.2.13", "public": False, "fields": ["src_ip", "raw_log.SourceIp"]},
        {"value": "8.8.8.8", "public": True, "fields": ["dst_ip", "raw_log.DestinationIp"]},
    ]


def test_security_logon_ipaddress():
    raw = {"EventID": 4624, "IpAddress": "::ffff:8.8.4.4", "IpPort": "49274"}
    found = ind.extract_indicators(alert(raw))
    assert found["ips"] == [{"value": "8.8.4.4", "public": True, "fields": ["raw_log.IpAddress"]}]


@pytest.mark.parametrize("value", ["-", "", "IEWIN7", "0x00590000", "localhost"])
def test_values_that_are_not_ips_are_skipped(value):
    assert ind.extract_indicators(alert({"IpAddress": value}))["ips"] == []


def test_loopback_is_kept_but_not_public():
    found = ind.extract_indicators(alert({"IpAddress": "::1"}, src_ip="::1"))
    assert found["ips"] == [{"value": "::1", "public": False, "fields": ["src_ip", "raw_log.IpAddress"]}]


def test_free_text_is_not_searched_for_ips():
    """Version numbers look like IPs, so only named IP fields are used."""
    raw = {"FileVersion": "1.0.0.0", "AttributeSyntaxOID": "2.5.5.15",
           "Engine Version": "AM: 1.1.16100.4, NIS: 0.0.0.0", "CommandLine": "nc.exe 8.8.8.8 1337",
           "Details": "192.168.1.1/8000"}
    assert ind.extract_indicators(alert(raw))["ips"] == []


def test_field_names_ignore_case_and_depth():
    raw = {"data": {"win": {"eventdata": {"sourceIp": "1.1.1.1", "hashes": f"MD5={MD5}"}}}}
    found = ind.extract_indicators(alert(raw))
    assert found["ips"][0]["fields"] == ["raw_log.data.win.eventdata.sourceIp"]
    assert found["hashes"][0]["value"] == MD5.lower()


def test_meta_is_never_read():
    """Rule 1: tags and anything else in meta stay out of enrichment."""
    found = ind.extract_indicators(alert({}, meta={"SourceIp": "8.8.8.8", "Hashes": SYSMON_HASHES}))
    assert found == {"ips": [], "hashes": []}


# ---------- enrich ----------

@pytest.fixture
def tools(monkeypatch):
    calls = []

    def fake_ip(ip):
        calls.append(("ip", ip))
        return {"ip": ip, "checked": True, "abuseConfidenceScore": 0}

    def fake_hash(h):
        calls.append(("hash", h))
        return {"hash": h, "checked": True, "found": False}

    monkeypatch.setattr(ind, "check_ip", fake_ip)
    monkeypatch.setattr(ind, "check_hash", fake_hash)
    return calls


def test_enrich_looks_up_only_public_ips(tools):
    raw = {"SourceIp": "10.0.2.13", "DestinationIp": "8.8.8.8", "Hashes": SYSMON_HASHES}
    result = ind.enrich(alert(raw))
    assert tools == [("ip", "8.8.8.8"), ("hash", SHA256.lower())]
    assert result["ips"][0]["lookup"] is None                     # private: not looked up
    assert result["ips"][1]["lookup"]["checked"] is True
    assert result["hashes"][0]["lookup"]["found"] is False


def test_enrich_alert_without_indicators(tools):
    assert ind.enrich(alert({"CommandLine": "whoami"})) == {"ips": [], "hashes": []}
    assert tools == []


@pytest.mark.parametrize("error", [requests.HTTPError("429 Client Error: Too Many Requests"),
                                   requests.ConnectionError("no network"),
                                   RuntimeError("VT_API_KEY is not set")])
def test_enrich_records_tool_errors(monkeypatch, error):
    def failing(_):
        raise error
    monkeypatch.setattr(ind, "check_hash", failing)
    result = ind.enrich(alert({"Hashes": SYSMON_HASHES}))
    lookup = result["hashes"][0]["lookup"]
    assert lookup == {"error": f"{type(error).__name__}: {error}"}
    assert "found" not in lookup                                  # a failure never looks clean
