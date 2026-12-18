"""Tests for scripts/pull_wazuh_alerts.py with a fake Indexer session (no network, no real credentials)."""
import json
from datetime import datetime, timezone

import pytest
import requests

from scripts import pull_wazuh_alerts as puller

PASSWORD = "test-password-not-real"


def settings_env(tmp_path):
    ca = tmp_path / "root-ca.pem"
    ca.write_text("test CA", encoding="utf-8")
    return {"WAZUH_HOST": "wazuh.indexer", "WAZUH_USER": "reader", "WAZUH_PASS": PASSWORD, "WAZUH_CA_CERT": str(ca)}


def hit(n):
    return {"_index": "wazuh-alerts-4.x-2026.10.23", "_id": f"doc{n}",
            "_source": {"id": f"1792747929.{n}", "timestamp": f"2026-10-23T09:32:{n:02d}.000+0000",
                        "agent": {"id": "002", "name": "Wazuh-Windows-Victim"},
                        "rule": {"id": "92057", "level": 12}},
            "sort": [n, f"1792747929.{n}"]}


class Response:
    def __init__(self, status, body=None, text=""):
        self.status_code, self._body, self.text = status, body, text

    def json(self):
        return self._body


class FakeSession:
    """Serves the hits in pages honouring size and search_after; records each request."""

    def __init__(self, hits, total=None, relation="eq", totals=None, response=None, error=None):
        self.hits, self.total, self.relation = hits, total, relation
        self.totals, self.response, self.error, self.calls = totals, response, error, []

    def post(self, url, json=None, auth=None, verify=None, timeout=None):
        self.calls.append({"url": url, "body": json, "auth": auth, "verify": verify})
        if self.error:
            raise self.error
        if self.response:
            return self.response
        after = json.get("search_after")
        rest = [h for h in self.hits if after is None or h["sort"] > after]
        total = self.totals[len(self.calls) - 1] if self.totals else (
            len(self.hits) if self.total is None else self.total)
        return Response(200, {"timed_out": False, "_shards": {"failed": 0},
                              "hits": {"total": {"value": total, "relation": self.relation},
                                       "hits": rest[:json["size"]]}})


def run(tmp_path, session, extra=(), name="t1"):
    argv = ["--name", name, "--start", "2026-10-23T12:00:00+03:00", "--end", "2026-10-23T15:00:00+03:00",
            "--agent-name", "Wazuh-Windows-Victim", "--out-dir", str(tmp_path / "out"), *extra]
    return puller.main(argv, session=session, env=settings_env(tmp_path),
                       now=datetime(2026, 10, 23, 12, 0, tzinfo=timezone.utc))


def test_pages_with_search_after_and_saves_hits_unchanged(tmp_path, capsys):
    hits = [hit(n) for n in range(1, 8)]
    session = FakeSession(hits)
    assert run(tmp_path, session, ["--page-size", "3"]) == 0
    assert len(session.calls) == 3
    assert "search_after" not in session.calls[0]["body"]
    assert session.calls[1]["body"]["search_after"] == hits[2]["sort"]
    assert all(c["verify"].endswith("root-ca.pem") for c in session.calls)    # TLS verified with the lab CA
    assert session.calls[0]["url"] == "https://wazuh.indexer:9200/wazuh-alerts-*/_search"
    lines = (tmp_path / "out" / "t1.jsonl").read_text(encoding="utf-8").splitlines()
    assert [json.loads(line) for line in lines] == hits
    meta = json.loads((tmp_path / "out" / "t1.pull.json").read_text(encoding="utf-8"))
    assert meta["collected"] == meta["total_reported"] == 7 and meta["pages"] == 3
    assert meta["window_start_utc"] == "2026-10-23T09:00:00.000Z"
    assert meta["agents"] == {"002 Wazuh-Windows-Victim": 7}
    assert PASSWORD not in json.dumps(meta) and PASSWORD not in capsys.readouterr().out


def test_query_filters_window_and_agent():
    q = puller.build_query(datetime(2026, 10, 23, 9, tzinfo=timezone.utc),
                           datetime(2026, 10, 23, 10, tzinfo=timezone.utc), agent_id="002")
    rng = q["bool"]["filter"][0]["range"]["timestamp"]
    assert rng["gte"] == "2026-10-23T09:00:00.000Z" and rng["lte"] == "2026-10-23T10:00:00.000Z"
    assert {"term": {"agent.id": "002"}} in q["bool"]["filter"]
    with pytest.raises(puller.PullError):
        puller.build_query(datetime(2026, 1, 1, tzinfo=timezone.utc), datetime(2026, 1, 2, tzinfo=timezone.utc))


@pytest.mark.parametrize("session,message", [
    (FakeSession([hit(1), hit(2)], total=3), "collected 2 alerts but the Indexer reports 3"),
    (FakeSession([hit(1)], relation="gte"), "lower bound"),
    (FakeSession([hit(n) for n in range(1, 5)], totals=[4, 5]), "total changed"),
    (FakeSession([], response=Response(401, text="Unauthorized")), "HTTP 401"),
    (FakeSession([], response=Response(500, text=f"boom {PASSWORD}")), "HTTP 500"),
    (FakeSession([], error=requests.exceptions.SSLError("certificate verify failed")), "TLS verification"),
    (FakeSession([], error=requests.exceptions.ConnectionError(f"refused for {PASSWORD}")), "request failed"),
])
def test_refuses_and_saves_nothing(tmp_path, capsys, session, message):
    assert run(tmp_path, session, ["--page-size", "2"]) == 1
    out = capsys.readouterr().out
    assert message in out and PASSWORD not in out
    assert not (tmp_path / "out").exists() or not any((tmp_path / "out").iterdir())


def test_duplicate_documents_are_refused():
    session = FakeSession([hit(1), hit(1)])
    session.post = lambda *a, **k: Response(200, {"hits": {"total": {"value": 2, "relation": "eq"},
                                                           "hits": [hit(1), hit(1)]}})
    with pytest.raises(puller.PullError, match="came back twice"):
        puller.pull(session, {"url": "https://x:9200", "auth": ("u", "p"), "ca": "ca"}, {}, page_size=10)


def test_existing_evidence_is_never_overwritten(tmp_path, capsys):
    out = tmp_path / "out"
    out.mkdir()
    (out / "t1.jsonl").write_text("original\n", encoding="utf-8")
    session = FakeSession([hit(1)])
    assert run(tmp_path, session) == 1
    assert "already exists" in capsys.readouterr().out
    assert session.calls == []    # refused before asking the Indexer
    assert (out / "t1.jsonl").read_text(encoding="utf-8") == "original\n"
    with pytest.raises(puller.PullError, match="already exists"):
        puller.save("t1", [hit(1)], {}, out)


def test_settings_come_from_the_environment_and_need_the_ca_file(tmp_path):
    env = settings_env(tmp_path)
    s = puller.load_settings(dict(env, WAZUH_INDEXER_PORT="9201"))
    assert s["url"] == "https://wazuh.indexer:9201" and s["auth"] == ("reader", PASSWORD)
    with pytest.raises(puller.PullError, match="WAZUH_PASS"):
        puller.load_settings({k: v for k, v in env.items() if k != "WAZUH_PASS"})
    with pytest.raises(puller.PullError, match="WAZUH_CA_CERT does not point to a file"):
        puller.load_settings(dict(env, WAZUH_CA_CERT=str(tmp_path / "missing.pem")))
    assert "--password" not in open(puller.__file__, encoding="utf-8").read()   # never on the command line


def test_bad_window_and_page_size_are_refused(tmp_path, capsys):
    argv = ["--name", "x", "--start", "2026-10-23T12:00:00+03:00", "--end", "2026-10-23T11:00:00+03:00",
            "--agent-id", "002", "--out-dir", str(tmp_path)]
    assert puller.main(argv, session=FakeSession([]), env=settings_env(tmp_path)) == 1
    assert "ends before it starts" in capsys.readouterr().out
    assert run(tmp_path, FakeSession([]), ["--page-size", "20000"]) == 1


def test_window_from_the_scenario_log(tmp_path):
    log = tmp_path / "scenario_log.csv"
    log.write_text("scenario_id,technique_id,scenario_name,command_or_test,start_time,end_time,host,result,notes\n"
                   "S1,T1059.001,a,b,2026-10-23T12:31:33.9632946+03:00,2026-10-23T12:31:34.5+03:00,h,ok,\n"
                   "S2,T1082,a,b,2026-10-23T14:50:00+03:00,2026-10-23T14:50:24.83+03:00,h,ok,\n", encoding="utf-8")
    start, end = puller.window_from_log(log, 5)
    assert puller.utc_text(start) == "2026-10-23T09:26:33.963Z"
    assert puller.utc_text(end) == "2026-10-23T11:55:24.830Z"
