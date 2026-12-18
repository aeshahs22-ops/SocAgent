# Week 6 Wazuh Lab: Setup Notes

These notes describe the Wazuh lab used for Week 6 of `docs/plan.pdf`: how it is built, how the
S1-S20 scenarios were run, and how alerts get from the lab into the repository. Updated
2026-10-24 after evaluation, security cleanup, and setup evidence capture.

**How to read the status in this file.** Every fact is marked with where it comes from:

- **[evidence]**: seen in a file committed with this repository (the pulled alerts
  `data/detections/wazuh/s1_s20.*`, the scenario workbook, the screenshots listed in
  `lab/evidence_manifest.csv`). The file is named next to the fact.
- **[reported]**: recorded by the lab operator during the hands-on work, not visible in any
  committed file. It was not re-checked when this file was written (the lab machines were not
  reachable), so it describes the lab at that time, not now.

Use the checklist in section I to confirm the current state before any new experiment.

## A. Purpose and scope

The lab produces real Windows telemetry (Sysmon) from Atomic Red Team tests in Wazuh. The Wazuh
alerts are converted by a second Adapter (`src/adapters/wazuh_adapter.py`) into `UnifiedAlert`
and evaluated with the unchanged pipeline as an unseen test set (`docs/plan.pdf`, Week 6;
decisions D6, D33, D51-D59 in `reports/decisions.md`).

**Done:** Wazuh single-node deployment; isolated Hyper-V victim VM with Sysmon and the Wazuh
Agent; S1-S20 scenario log; normal-activity baseline; alert extraction, Adapter, conversion and
correlation; frozen `labels-wazuh-v1`; successful `wazuh_v2` evaluation; error analysis; manual
review of both automatic hallucination flags; and the four setup evidence screenshots. `wazuh_v1`
is retained as the failed quota-limited attempt. See `reports/week6_notes.md` and decision D59.

**Remaining:** review and commit the current setup-evidence package. Verify that the Wazuh
services and Indexer remain healthy after credential rotation before any future collection.
Optional L3 suggestions and an additional repeat evaluation run are deferred.

## B. Environment and components

### Host (Wazuh server)

| Item | Value | Source |
|---|---|---|
| Host OS | Windows 11 Pro, version 25H2 | [reported] |
| Wazuh | Official Wazuh Docker single-node deployment, version 4.14.9 | [reported]; the index name `wazuh-alerts-4.x-2026.10.23` [evidence: `s1_s20.pull.json`] fits 4.x |
| Docker Desktop / Engine | 4.95.0 / 29.8.2 | [reported] |
| Deployment directory | `$HOME\wazuh-docker\single-node` | [reported] |
| Manager name in alerts | `wazuh.manager` | [evidence: `manager.name` in all 85 alerts] |
| Indexer address used for the pull | `https://wazuh.indexer:9200`, TLS verified with the lab root CA | [evidence: `s1_s20.pull.json`] |

**Containers** [reported]

| Container | Role | Published ports (host) |
|---|---|---|
| `single-node-wazuh.manager-1` | Manager: receives agent events, runs decoders and rules, writes alerts | 1514/TCP and 1515/TCP bound to `192.168.250.1` only; Wazuh API container port 55000 published as host port **56000** |
| `single-node-wazuh.indexer-1` | Indexer: stores alerts (`wazuh-alerts-*`) | 9200/TCP |
| `single-node-wazuh.dashboard-1` | Dashboard: web UI at `https://localhost` | 443/TCP. Stopped to save memory while the VM runs; start it only when needed |

Why 56000: on this host 55000 falls inside a port range Windows reserves (an excluded port
range), so Docker could not publish it [reported]. Use `netsh interface ipv4 show
excludedportrange protocol=tcp` to see the ranges before changing a port.

Port bindings of the other services (514/UDP, 9200, 443) were not re-recorded after the move to
the VM; check them with `docker compose ps` (section I). The first single-host setup published
everything on `0.0.0.0`; keep services off external interfaces.

### Victim VM

| Item | Value | Source |
|---|---|---|
| Hyper-V VM | `Wazuh-Windows-Victim`, Generation 2, 4-6 GB RAM | [reported] |
| Network | Hyper-V **Internal** switch `Wazuh-Lab-Internal` | [reported] |
| Addresses | host vEthernet `192.168.250.1/24`; VM `192.168.250.10/24`, static, **no gateway, no DNS** | VM address [evidence: `agent.ip` in all 85 alerts]; the rest [reported] |
| Wazuh Agent | name `Wazuh-Windows-Victim`, ID `002`, manager `192.168.250.1` | name and ID [evidence: alerts]; manager address [reported] |
| Windows computer name | `DESKTOP-2O4T682` | [evidence: `data.win.system.computer`] |
| Operator account | local user `WazuhLab`, scenarios ran in an elevated PowerShell (High integrity) | [evidence: 75 of 78 Windows alerts have `DESKTOP-2O4T682\WazuhLab`, High] |
| Services | `Sysmon64` and `WazuhSvc` running | [evidence: `lab/evidence/00_Lab_Setup/Victim_Services_Status.png`; no host or time visible in it] |
| Sysmon channel | `Microsoft-Windows-Sysmon/Operational`, collected by the Agent | [evidence: `data.win.system.channel`] |
| Sysmon events that produced alerts | Event ID 1 (Process Create) only, with SHA256 hashes | [evidence: all 78 Windows alerts] |
| Sysmon version and current configuration output | Sysmon 15.22; file version 15.22.0.0. `Sysmon64.exe -c` reported service `Sysmon64`, driver `SysmonDrv`, SHA256 hashing, network connection disabled, archive directory disabled, image loading disabled, CRL checking and DNS lookup enabled, and `No rules installed` [evidence: setup screenshots captured 2026-10-24]. The displayed `Config file` value was `"C:\Sysmon\Sysmon64.exe" -accepteula -i`; a separate XML config path was not established | |
| Atomic Red Team | Invoke-AtomicRedTeam v2.3.0 and powershell-yaml 0.4.12, installed offline; atomics from the ART master commit `1edbe50b` | [reported]; paths `C:\AtomicRedTeam\atomics\...` appear in S15 alerts [evidence] |
| Checkpoints | `Wazuh-Clean-Ready` and `Wazuh-Atomic-Ready` are visible in Hyper-V | [evidence: `lab/evidence/00_Lab_Setup/Checkpoint_Atomic_Ready.png`]; the screenshot shows checkpoints in the tree but does not prove which was applied before each run |

**Host firewall:** inbound rule "Wazuh Lab - Agent TCP" allows the Agent ports from the lab
subnet [reported]. The temporary rule "Wazuh Lab TCP Diagnostic" was removed and then queried
again; `Get-NetFirewallRule -DisplayName "Wazuh Lab TCP Diagnostic"` returned no rows on
2026-10-24 [operator-provided verification]. The firewall itself remains enabled.

**Difference from the plan.** The plan uses VirtualBox/VMware; this lab uses Hyper-V with an
Internal switch, which gives the same isolation (the VM reaches only the host's vEthernet
address; there is no route or DNS beyond it). The first single-host setup (Agent
`Wazuh-Local-Windows` on the host itself, manager `127.0.0.1`) was used only to check ingestion.
No scenario ran on it, and its alerts are not part of any data set here.

## C. Architecture and data flow

```text
Atomic Red Team test on the victim VM (Invoke-AtomicTest, operator's elevated PowerShell)
  -> Sysmon: Microsoft-Windows-Sysmon/Operational
  -> Wazuh Agent 002 -> 192.168.250.1:1514 (Internal switch only)
  -> Wazuh Manager: decoders (windows_eventchannel) and rules
  -> Wazuh alerts in the Indexer (wazuh-alerts-4.x-YYYY.MM.DD)
  -> scripts/pull_wazuh_alerts.py      -> data/detections/wazuh/<name>.jsonl + <name>.pull.json
  -> scripts/make_wazuh_unified.py     -> data/unified/wz-*.json + MANIFEST_wazuh.csv
     (src/adapters/wazuh_adapter.py)
  -> scripts/correlate_wazuh.py        -> eval/wazuh_correlation.csv (facts for the label review)
  -> human review                      -> eval/labels_wazuh.csv, tag labels-wazuh-v1
  -> scripts/run_pipeline.py (unchanged) -> scripts/evaluate.py -> eval/results/wazuh_v1/
```

**An event is not an alert.** Sysmon records activity whether or not it is suspicious. Only the
events that match a Wazuh rule at an alerting level become alerts, so a scenario can run and
leave no alert, and an alert's rule can describe something more general than the tested
technique. Of the 20 scenarios, all 20 left at least one related alert, but only S1 was
recognised as the tested behaviour (`eval/wazuh_scenarios.csv`, `reports/week6_notes.md`).

**Project rules on the Wazuh path:**
- Only `src/adapters/` knows Wazuh; `src/agents/` and `src/rag/` were not changed.
- `rule.mitre` goes into `UnifiedAlert.meta` only (rule 1). The Agent name
  `Wazuh-Windows-Victim` is kept in `meta` too, because it names the machine as a victim (D53).
- The agent only recommends; nothing in the repository performs response actions (rule 5).

## D. Repository and configuration locations

| Path | What it is |
|---|---|
| `lab/scenario_log.csv` | S1-S20, exported cell for cell from the workbook (`scripts/export_scenario_log.py`, D52) |
| `lab/evidence/Wazuh_AtomicRedTeam_Scenario_Log_S1-S20.xlsx` | The original scenario record (unchanged) |
| `lab/evidence/scenarios/`, `lab/evidence/00_Lab_Setup/` | Screenshots; hashes, matches and what each shows in `lab/evidence_manifest.csv` |
| `lab/normal_activity_log.csv` | Not created yet: no normal-activity period was recorded (section H) |
| `scripts/check_lab_logs.py` | Read-only validation of both lab logs |
| `scripts/pull_wazuh_alerts.py` | Indexer -> `data/detections/wazuh/` (D54) |
| `scripts/make_wazuh_unified.py`, `src/adapters/wazuh_adapter.py` | Alerts -> `UnifiedAlert` (D51-D53) |
| `scripts/correlate_wazuh.py` | Window and process-tree facts per alert |
| `eval/labels_wazuh.csv`, `eval/labels_wazuh_review.csv`, `eval/wazuh_scenarios.csv` | Labels draft, the review of all 85 alerts, the per-scenario assessment (D56) |
| `.env` (not committed) | `WAZUH_HOST`, `WAZUH_INDEXER_PORT`, `WAZUH_USER`, `WAZUH_PASS`, `WAZUH_CA_CERT` (template: `.env.example`) |

Windows paths [reported]: deployment `$HOME\wazuh-docker\single-node`; Agent configuration on
the VM `C:\Program Files (x86)\ossec-agent\ossec.conf`; the lab root CA is the `root-ca.pem`
generated by the deployment's certificate step (in its `config/wazuh_indexer_ssl_certs/`
folder; confirm the path on the host). Copy only the CA certificate, never a private key.

## E. Starting and verifying the lab

Run in PowerShell on the host. None of these commands deletes containers, volumes, images,
configuration or data.

1. `cd "$HOME\wazuh-docker\single-node"` and `docker compose ps`: manager and indexer `Up`. If
   not, `docker compose up -d` (starts the existing deployment with its data). Start the
   dashboard only when needed: `docker compose start wazuh.dashboard`.
2. Check the bindings: `docker compose ps` must show 1514/1515 on `192.168.250.1` and the API on
   `56000->55000`.
3. Start the VM from the checkpoint you need (Hyper-V Manager). In the VM: `ipconfig /all` shows
   `192.168.250.10` with no default gateway and no DNS server;
   `Test-NetConnection 192.168.250.1 -Port 1514` succeeds; `Test-NetConnection 1.1.1.1 -Port
   443` fails (no route out).
4. `Get-Service WazuhSvc, Sysmon64` in the VM: both `Running`.
5. Confirm ingestion without the Dashboard: open Notepad in the VM, then on the host pull a
   short window into a new name (section F) or check the Dashboard's Threat Hunting view.

`Up` only means the containers run; steps 2-5 check the rest.

## F. Collecting alerts

On the host, from the project root, with `.env` filled in (never on the command line):

```powershell
python scripts/check_lab_logs.py
python scripts/pull_wazuh_alerts.py --name s1_s20 --from-log lab/scenario_log.csv --agent-name Wazuh-Windows-Victim
python scripts/make_wazuh_unified.py --name s1_s20
python scripts/correlate_wazuh.py --dataset s1_s20
```

- The window is the log's first start to last end, padded by 5 minutes (`--pad-minutes`).
- `--agent-name` or `--agent-id` is required, so alerts of other agents are never mixed in.
- TLS is verified with `WAZUH_CA_CERT`; there is no option to turn verification off. The
  Indexer name in `WAZUH_HOST` must match its certificate (`wazuh.indexer`).
- Nothing is saved unless every alert the Indexer counts was collected; an existing
  `<name>.jsonl` or `<name>.pull.json` is never overwritten.
- `make_wazuh_unified.py` refuses a `.jsonl` whose sha256 or line count differs from its
  `.pull.json`.

The pull of 2026-10-23 (`s1_s20.pull.json` [evidence]): window 09:26:33.963Z-11:55:24.830Z,
agent name `Wazuh-Windows-Victim`, 1 page, total reported 85 = collected 85, one index
`wazuh-alerts-4.x-2026.10.23`, first alert 09:32:09.930Z, last 11:50:26.733Z. The `.jsonl`
sha256 matches the record.

## G. Credentials and security

- No password, token, private key or certificate is in this repository, and none may be added.
  Real values go only in `.env` (ignored by git).
- **Indexer admin password:** the operator reports that the password was rotated on
  2026-10-24 after it had been exposed. The password is not recorded here. Verify the Indexer,
  Manager and Dashboard connections after rotation before the next collection.
- **OpenAI API key:** the operator reports that the exposed key was rotated on 2026-10-24. The
  new key must remain only in the local `.env`; never store or print its value.
- **Temporary firewall rule:** `Wazuh Lab TCP Diagnostic` was removed on 2026-10-24. A follow-up
  `Get-NetFirewallRule` query returned no rows. Never disable the firewall.
- Keep the VM on the Internal switch with no gateway or DNS while any scenario runs. Do not add
  shared folders or clipboard sharing. Revert to the clean checkpoint before each new session.
- Raw Wazuh alerts (`data/detections/wazuh/*.jsonl`) and `data/unified/wz-*.json` contain full
  events and are ignored by git; `.pull.json`, `MANIFEST_wazuh.csv` and `RUN_INFO_wazuh.md`
  hold no event values and are committed.

## H. Current status and remaining work

**Done**
- Isolated victim VM, Agent 002 connected, Sysmon events arriving (85 scenario alerts).
- S1-S20 run on 2026-10-23 12:31-14:50 (+03:00); S10 and S16 ended with exit code 1
  ("Partial" in `lab/scenario_log.csv`).
- Pull, Adapter, conversion (85/85 converted, 0 rejected), correlation, and normal baseline
  `normal_n1` (9 activities, 12 alerts).
- Labels signed off and frozen: tag `labels-wazuh-v1` on `bfa362a8`, 40 labels.
- `wazuh_v1` failed with OpenAI `429 insufficient_quota` (40 × `agent_failure`, no metrics);
  `wazuh_v2` is the valid Week 6 evaluation run under D59.
- The 38 error rows are annotated and both automatic hallucination flags were manually reviewed
  as false alarms. See `reports/error_analysis.md` and `eval/results/wazuh_v2/`.
- The four setup screenshots are listed in `lab/evidence_manifest.csv` and stored in
  `lab/evidence/00_Lab_Setup/`.
- Sysmon 15.22 / file version 15.22.0.0 and the visible `Sysmon64.exe -c` configuration output
  were recorded from screenshots on 2026-10-24. The output says `No rules installed`; a separate
  XML configuration path was not identified.
- The operator reports that the Indexer admin password and OpenAI API key were rotated on
  2026-10-24. The temporary firewall rule was removed and a follow-up query returned no rows.

**Remaining operator actions**
1. Review and commit the setup evidence, the updated manifest and this file.
2. After credential rotation, verify Wazuh/Indexer connectivity before any future collection.
3. Leave `.env` and `.venv` out of future archives. Never commit credential values.

**Normal-activity baseline (minimal procedure, D55)** Without it the benign side of the test
set is only 3 alerts of one scheduled task, so verdict and false-positive metrics mean little.

1. Revert the VM to `Wazuh-Clean-Ready` or a later clean checkpoint; keep it isolated.
2. Log in as `WazuhLab`. Do **not** open the Atomic Red Team folder or run Invoke-AtomicTest.
3. For 30-60 minutes do ordinary work, and record each action as one row of
   `lab/normal_activity_log.csv` with the columns
   `activity_id,activity_name,command_or_action,start_time,end_time,host,result,notes`
   (IDs N1, N2, ...; times from `Get-Date -Format o`, as in the scenario log). Examples: open
   and close Notepad, Calculator, File Explorer and Settings; run `ipconfig`, `hostname`,
   `whoami`, `Get-Date`, `tasklist` the way an administrator would; open Event Viewer; restart
   the Print Spooler from Services; let Windows idle for 10 minutes. Note that some admin
   commands overlap the scenarios on purpose: that is what makes a baseline useful.
4. Cover at least one `:40` past the hour, so the hourly `sdbinst.exe -m -bg` task is captured
   again (it was the only benign activity in the S1-S20 window).
5. On the host: `python scripts/check_lab_logs.py`, then
   `python scripts/pull_wazuh_alerts.py --name normal_n1 --from-log lab/normal_activity_log.csv --agent-id 002`,
   `python scripts/make_wazuh_unified.py --name normal_n1` and
   `python scripts/correlate_wazuh.py --dataset normal_n1 --out eval/wazuh_correlation_normal.csv`.
6. Label those alerts by the same guide (`eval/labeling_guide.md`, Wazuh section) before
   freezing.

## I. Reproducibility checklist

Record the date and result of each check before an experiment.

- [ ] `docker version` shows a Server section; `docker compose ps` shows manager and indexer `Up`.
- [ ] Bindings: 1514/1515 on `192.168.250.1`, API on `56000->55000`.
- [ ] Wazuh version still 4.14.9 (`docker compose images`).
- [ ] VM: `192.168.250.10`, no gateway, no DNS; no Internet route; Internal switch only.
- [x] Sysmon version and `Sysmon64.exe -c` output recorded from the 2026-10-24 screenshots; the separately named XML config path remains unknown. Service status was evidenced earlier by `Victim_Services_Status.png`; recheck services after credential rotation before the next collection.
- [ ] Agent 002 `Active`; a Notepad start appears in Wazuh within a minute.
- [ ] VM reverted to a clean checkpoint; checkpoint name recorded in the log's notes.
- [ ] `python scripts/check_lab_logs.py` prints `RESULT: OK` after the session.
