# Test fixtures

Real API response bodies, saved on 2026-10-17 and used by `tests/test_tools.py` (no network, no
API key needed). Only the bodies were saved, never the request headers that carry the keys.

| File | Request | Status |
|---|---|---|
| `abuseipdb_check.json` | AbuseIPDB APIv2 `GET /api/v2/check?ipAddress=8.8.8.8&maxAgeInDays=90` | 200 |
| `virustotal_file.json` | VirusTotal v3 `GET /api/v3/files/275a021b...51fd0f` (EICAR test file, SHA-256) | 200 |
| `virustotal_not_found.json` | VirusTotal v3 `GET /api/v3/files/000...000` (64 zeros, an unknown hash) | 404 `NotFoundError` |

Docs: https://docs.abuseipdb.com/, https://docs.virustotal.com/reference/files,
https://docs.virustotal.com/reference/errors. Only public test indicators belong here, never
indicators taken from alert data.

## Wazuh alerts (Week 6)

`wazuh_alerts_sample.jsonl` holds 7 unchanged lines of `data/detections/wazuh/s1_s20.jsonl`
(sha256 `79d04c38...94e0`, pulled from the lab's Wazuh Indexer on 2026-10-23), used by
`tests/test_wazuh_adapter.py` and `tests/test_make_wazuh_unified.py`. They are lab events from
the isolated victim VM, with no credentials in them:

| Wazuh alert id | Why it is in the sample |
|---|---|
| `1792747929.1030117` | S1: rule 92057, level 12 (high), Base64 PowerShell launched by cmd |
| `1792750091.1108493` | S3: `&amp;` in the escaped command line |
| `1792750091.1119859` | S3: child process `ipconfig /all` (Sysmon field names, parent fields) |
| `1792753220.1277672` | S11: a multi-line command line (Wazuh turned the line breaks into spaces) |
| `1792754079.1345196` | S15 prerequisite check: nested `\""` quotes and an Atomic Red Team path (known_leak) |
| `1792752008.1206611` | sdbinst.exe by svchost as SYSTEM, rule 92058 (benign, D56) |
| `1792748293.1050400` | Vulnerability detector alert (no Windows event, `data.vulnerability`) |
