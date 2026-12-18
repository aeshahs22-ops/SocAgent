"""Cache, AbuseIPDB and VirusTotal tests with saved responses: no network, no real API key.

The fixtures are real responses saved on 2026-10-17 (8.8.8.8, the EICAR test file, an unknown hash).

requests.get is replaced by a fake that records each call and plays back a saved response
from tests/fixtures/. A test fails if a tool makes an HTTP call it should not make.
"""
import json
from pathlib import Path

import pytest
import requests

import src.tools.abuseipdb as abuseipdb
import src.tools.cache as cache
import src.tools.virustotal as virustotal

FIXTURES = Path(__file__).parent / "fixtures"
EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
EICAR_MD5 = "44d88612fea8a8f36de82e1278abb02f"


def fixture(name):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


class FakeResponse:
    def __init__(self, status_code, body):
        self.status_code = status_code
        self.body = body

    def json(self):
        return self.body

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"{self.status_code} error", response=self)


class FakeGet:
    """Stands in for requests.get: returns the scripted responses in order, records every call."""

    def __init__(self, *responses):
        self.responses = list(responses)
        self.calls = []

    def __call__(self, url, **kwargs):
        self.calls.append({"url": url, **kwargs})
        if not self.responses:
            raise AssertionError(f"unexpected HTTP call to {url}")
        return self.responses.pop(0)


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    """Temporary cache folder, fake keys, no real waiting, no real HTTP."""
    monkeypatch.setattr(cache, "CACHE_DIR", tmp_path / "cache")
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "test-abuse-key")
    monkeypatch.setenv("VT_API_KEY", "test-vt-key")
    monkeypatch.setattr(virustotal, "_last_call", 0.0)
    monkeypatch.setattr(virustotal.time, "sleep", lambda s: None)
    monkeypatch.setattr(requests, "get", FakeGet())   # any HTTP call not scripted by a test fails
    return tmp_path / "cache"


def fake_get(monkeypatch, *responses):
    get = FakeGet(*responses)
    monkeypatch.setattr(requests, "get", get)
    return get


# ---------- cache ----------

def test_cache_calls_once_and_saves_a_file(isolated):
    calls = []

    @cache.cached("demo")
    def lookup(key):
        calls.append(key)
        return {"value": key.upper()}

    assert lookup("abc") == {"value": "ABC"}
    assert lookup("abc") == {"value": "ABC"}
    assert calls == ["abc"]
    entry = json.loads(cache.cache_path("demo", "abc").read_text(encoding="utf-8"))
    assert entry["tool"] == "demo" and entry["key"] == "abc" and entry["result"] == {"value": "ABC"}
    assert entry["fetched_at"]


def test_cache_does_not_save_failures(isolated):
    calls = []

    @cache.cached("demo")
    def lookup(key):
        calls.append(key)
        if len(calls) == 1:
            raise RuntimeError("quota exceeded")
        return {"ok": True}

    with pytest.raises(RuntimeError):
        lookup("abc")
    assert not cache.cache_path("demo", "abc").exists()
    assert lookup("abc") == {"ok": True}       # the second call tries again
    assert calls == ["abc", "abc"]


def test_cache_file_name_works_for_ipv6(isolated):
    @cache.cached("demo")
    def lookup(key):
        return {"key": key}

    lookup("2001:4860:4860::8888")
    assert cache.cache_path("demo", "2001:4860:4860::8888").exists()


# ---------- AbuseIPDB ----------

def test_abuseipdb_public_ip(monkeypatch):
    get = fake_get(monkeypatch, FakeResponse(200, fixture("abuseipdb_check.json")))
    result = abuseipdb.check_ip("8.8.8.8")

    assert result == {"ip": "8.8.8.8", "checked": True, "abuseConfidenceScore": 0,
                      "totalReports": 241, "countryCode": "US", "isp": "Google LLC",
                      "usageType": "Content Delivery Network", "isTor": False,
                      "lastReportedAt": "2026-10-16T03:40:29+00:00"}
    call = get.calls[0]
    assert call["url"] == "https://api.abuseipdb.com/api/v2/check"
    assert call["headers"] == {"Key": "test-abuse-key", "Accept": "application/json"}
    assert call["params"] == {"ipAddress": "8.8.8.8", "maxAgeInDays": 90}
    assert call["timeout"] == 15


def test_abuseipdb_second_lookup_comes_from_cache(monkeypatch):
    get = fake_get(monkeypatch, FakeResponse(200, fixture("abuseipdb_check.json")))
    first = abuseipdb.check_ip("8.8.8.8")
    assert abuseipdb.check_ip(" 8.8.8.8 ") == first
    assert len(get.calls) == 1


@pytest.mark.parametrize("value", ["10.0.0.5", "192.168.1.10", "172.16.0.1", "127.0.0.1",
                                   "169.254.1.1", "100.64.0.1", "0.0.0.0", "255.255.255.255",
                                   "224.0.0.251", "239.255.255.250", "192.0.2.1", "::1",
                                   "fe80::1", "fd00::1", "not-an-ip", "", None, "-"])
def test_abuseipdb_skips_non_public_values(value):
    # the autouse fixture's FakeGet has no responses, so any HTTP call would fail the test
    assert abuseipdb.check_ip(value) == {"ip": value, "checked": False, "reason": "not a public IP"}


def test_abuseipdb_http_error_raises_and_is_not_cached(monkeypatch):
    limit = {"errors": [{"detail": "Daily rate limit of 1000 requests exceeded for this endpoint.",
                         "status": 429}]}
    get = fake_get(monkeypatch, FakeResponse(429, limit), FakeResponse(200, fixture("abuseipdb_check.json")))
    with pytest.raises(requests.HTTPError):
        abuseipdb.check_ip("8.8.8.8")
    assert abuseipdb.check_ip("8.8.8.8")["checked"] is True   # retried, not a cached failure
    assert len(get.calls) == 2


def test_abuseipdb_missing_key(monkeypatch):
    monkeypatch.delenv("ABUSEIPDB_API_KEY")
    monkeypatch.setattr("dotenv.load_dotenv", lambda *a, **k: False)   # ignore a real .env
    with pytest.raises(RuntimeError, match="ABUSEIPDB_API_KEY"):
        abuseipdb.check_ip("8.8.8.8")


# ---------- VirusTotal ----------

def test_virustotal_known_hash(monkeypatch):
    get = fake_get(monkeypatch, FakeResponse(200, fixture("virustotal_file.json")))
    result = virustotal.check_hash(EICAR_SHA256)

    assert result["checked"] is True and result["found"] is True
    assert result["hash"] == EICAR_SHA256
    assert result["meaningful_name"] == "eicar.com-10385"
    assert result["type_description"] == "Powershell"
    assert result["last_analysis_date"] == 1792190463
    assert result["stats"]["malicious"] == 66
    assert set(result["stats"]) == {"malicious", "suspicious", "undetected", "harmless", "timeout",
                                    "confirmed-timeout", "type-unsupported", "failure"}
    call = get.calls[0]
    assert call["url"] == f"https://www.virustotal.com/api/v3/files/{EICAR_SHA256}"
    assert call["headers"] == {"x-apikey": "test-vt-key"}
    assert call["timeout"] == 15


def test_virustotal_not_found_is_an_answer_and_cached(monkeypatch):
    unknown = "0" * 64
    get = fake_get(monkeypatch, FakeResponse(404, fixture("virustotal_not_found.json")))
    assert virustotal.check_hash(unknown) == {"hash": unknown, "checked": True, "found": False}
    assert virustotal.check_hash(unknown) == {"hash": unknown, "checked": True, "found": False}
    assert len(get.calls) == 1


def test_virustotal_hash_is_normalized(monkeypatch):
    get = fake_get(monkeypatch, FakeResponse(200, fixture("virustotal_file.json")))
    virustotal.check_hash(EICAR_MD5.upper())
    virustotal.check_hash(f" {EICAR_MD5} ")
    assert len(get.calls) == 1
    assert get.calls[0]["url"].endswith(EICAR_MD5)


@pytest.mark.parametrize("value", ["", None, "abc", "z" * 64, "0" * 63,
                                   f"SHA256={EICAR_SHA256}", "C:\\Windows\\System32\\cmd.exe"])
def test_virustotal_skips_values_that_are_not_hashes(value):
    assert virustotal.check_hash(value) == {
        "hash": value, "checked": False, "reason": "not an MD5, SHA-1 or SHA-256 hash"}


@pytest.mark.parametrize("status", [401, 429])
def test_virustotal_errors_raise_and_are_not_cached(monkeypatch, status):
    error = {"error": {"code": "QuotaExceededError" if status == 429 else "WrongCredentialsError",
                       "message": "error"}}
    fake_get(monkeypatch, FakeResponse(status, error))
    with pytest.raises(requests.HTTPError):
        virustotal.check_hash(EICAR_SHA256)
    assert not cache.cache_path("virustotal", EICAR_SHA256).exists()


def test_virustotal_waits_between_real_calls(monkeypatch):
    slept = []
    monkeypatch.setattr(virustotal.time, "sleep", slept.append)
    fake_get(monkeypatch, FakeResponse(404, {}), FakeResponse(404, {}))
    virustotal.check_hash("1" * 64)
    assert slept == []                                       # first call: no wait
    virustotal.check_hash("1" * 64)                          # cached: no wait, no call
    assert slept == []
    virustotal.check_hash("2" * 64)                          # second real call right away
    assert len(slept) == 1 and 14 < slept[0] <= 15


def test_virustotal_missing_key(monkeypatch):
    monkeypatch.delenv("VT_API_KEY")
    monkeypatch.setattr("dotenv.load_dotenv", lambda *a, **k: False)
    with pytest.raises(RuntimeError, match="VT_API_KEY"):
        virustotal.check_hash(EICAR_SHA256)


def test_no_host_actions_in_tools():
    """Rule 5: tools only read reputation data; they never run commands."""
    for path in Path("src/tools").glob("*.py"):
        text = path.read_text(encoding="utf-8")
        assert "subprocess" not in text and "os.system" not in text, path
