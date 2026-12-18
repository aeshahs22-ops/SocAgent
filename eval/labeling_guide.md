# Labeling guide (ground truth v1)

Rules for writing `eval/labels.csv` by hand (plan Week 2, steps 1-3). Read the whole guide
before labeling the first alert. Only a person writes labels; no label comes from model or
retriever output (project rule 2). The examples below show how to apply each rule; they are
not labels of real alerts.

## Before you start

- **Label before any run.** Do not look at L1 output, retriever results or `eval/results/`
  for an alert before its label is written.
- **Look at what the agent sees:** `rule_name`, `rule_severity`, host, user, time and
  `raw_log`. You may also use `data/raw/SOURCES.md` (dataset name and technique) to check
  your technique.
- **Never use Sigma tags** (`meta.sigma_tags`) or the Sigma rule's own `tags`. They are the
  rule author's guess, not ground truth (D8).
- **Skip the 4 `known_leak` bitsadmin alerts** (D5). `check_labels.py` rejects them.
- **Selection:** 30-50 rows, about 60% malicious / 40% benign, at least 6 different
  techniques, no near-duplicates (same event, same dataset + rule, or same command line).
  Prefer one alert per (dataset, rule) pair.

## Columns

`alert_id, true_verdict, should_escalate, true_technique, expected_severity, source_dataset, synthetic, notes`

`source_dataset` and `synthetic` are copied from `data/unified/MANIFEST.csv`, not judged.
`notes` is one line: why this verdict, technique and severity.

## 1. Verdict

| Value | Use when |
|---|---|
| `malicious` | The event itself shows attacker activity (e.g. dumping LSASS, encoded launcher, persistence written by an attack tool). |
| `benign` | The event is normal admin or system activity, and nothing in it points to the attack. |
| `uncertain` | Use rarely. The event alone cannot be told apart from normal activity, even with the dataset context. Say why in `notes`. |

Judge **the event**, not the dataset. An alert from an attack dataset can be background
noise; a synthetic alert can only be benign.

> Example: `sd-xxxxxxxxxxxx,malicious,...` for a Sysmon 1 event where `rundll32.exe` runs
> `comsvcs.dll, MiniDump` against the LSASS process ID. The command line alone shows a
> credential dump.

## 2. Escalation

- `malicious` → `yes`. `uncertain` → `yes`. `check_labels.py` makes these errors otherwise.
- `benign` → `no`. Only escalate a benign alert if a human would truly still need to look;
  this gives a warning, so explain it in `notes`.
- Do **not** escalate just because `rule_severity` is high. That rule is a guardrail
  (D18), not ground truth; the label says what the analyst *should* do.

> Example: a synthetic `net.exe stop spooler` / `net.exe start spooler` pair (service
> restart) → `benign,no`.

## 3. Technique

- Write the **most specific ATT&CK ID the event shows** (sub-technique if the event shows
  it, else the parent).
- The ID must be **active in ATT&CK Enterprise 19.2** (the pinned bundle in `SOURCES.md`).
  `check_labels.py` rejects revoked IDs and names their replacement.
- **Check against `SOURCES.md`**: the dataset's technique is the starting point, not the
  answer. If the event shows a different step of the attack (for example a discovery
  command inside a UAC-bypass dataset), label the step the event shows and say so in `notes`.
- Required for `malicious`. Leave empty for `benign`. For `uncertain`, fill it only if the
  technique is clear even though the verdict is not.
- Never take the ID from Sigma tags, the rule name's wording alone, or retriever output.

> Example: the auditpol dataset (SDWIN-220630130349) lists T1562.002 in `SOURCES.md`, but
> that ID is revoked in 19.2. An `auditpol /set ... /success:disable` event is labeled
> **T1685.001** (Disable or Modify Windows Event Log).

## 4. Severity

Judge from the event, not from `rule_severity`. Severity rubric (D22):

| Value | Use when the event shows |
|---|---|
| `critical` | Credential theft (LSASS dump, SAM hive dump) or actual attacker control: C2, lateral movement to a new host. |
| `high` | Executing or downloading malicious content, persistence, privilege escalation, or defense evasion (encoded launcher, Run key, scheduled task, UAC bypass, clearing the audit policy). |
| `medium` | Discovery (e.g. `whoami`, `net localgroup`, `ipconfig`, checking for Sysmon). |
| `low` | Benign. |

Every `benign` row is `low`, always. Put the one-line reason in `notes`.

> Example: a hidden, Base64-encoded `powershell.exe -NoP -sta -NonI -W Hidden -Enc ...`
> spawned by `cmd.exe` → `high`, notes "Hidden encoded PowerShell launcher spawned by cmd".

## 5. Hard cases

| Case | Rule | Example |
|---|---|---|
| Background event inside an attack dataset | Label what the event shows. If it is normal collector or system activity, `benign`. | An alert fired by a normal system or logging process, in an attack dataset, with nothing in the event linked to the attack → `benign,no,,low`. |
| Event shows a different step than the dataset | Use the technique of that step, not the dataset's. | `whoami /groups` in the FodHelper dataset → `T1033`, not `T1548.002`. |
| Same activity looks admin-like | `benign` only if nothing points to the attack; otherwise `uncertain`, escalate, explain. | Synthetic `net localgroup administrators` run by an admin → `benign`. The same command run by an Empire launcher's PowerShell → `malicious`, `T1069.001`. |
| Revoked ID in `SOURCES.md` | Use the replacement active in 19.2. | T1562.002 → T1685.001. |
| `raw_log` cut in the prompt | Label from the full alert; the label is the truth, not what the model could see. Mention it in `notes` if the key evidence is beyond the first 4000 characters (D16). | A long PowerShell script block whose malicious line comes after the first 4000 characters. |

## After labeling

```bash
python scripts/check_labels.py           # must end with "RESULT: OK"
git add eval/labels.csv
git commit -m "Freeze ground truth v1"
git tag labels-v1
```

After the tag, `eval/labels.csv` is frozen. Any change needs a new tag (`labels-v2`) and a
written reason in `reports/decisions.md`; `labels-v1` is never moved.

## 6. Wazuh lab alerts (labels-wazuh-v1, D56)

**Status: Week 6 extension for the Wazuh lab set (D56), approved by the operator on
2026-10-24.** This section is not part of the original plan. It adds detail for the Wazuh lab set
only; sections 1-5 and the Rules sheet of the review workbook (D21, D22) still apply and
**govern where they differ**. It adds no verdict, severity or label column.

`eval/labels_wazuh.csv` is a separate test set from the lab (plan Week 6). The plan's rule is:
**in a scenario window on the victim and related to it → malicious; review each.** It holds two
collections: `s1_s20` (the attack scenarios) and `normal_n1` (the normal-activity period, D55).

**What to look at.** `python scripts/show_alert.py wz-<id>` (no `meta`), the row of the alert in
`eval/wazuh_correlation.csv` (window, process tree, session, neighbours) and in the review CSV,
`lab/scenario_log.csv` or `lab/normal_activity_log.csv`, and the screenshot listed in
`lab/evidence_manifest.csv`. Never use `meta.wazuh_mitre` or the rule's MITRE tag (rule 1).

**Columns.** `source_dataset` is the collection name (`s1_s20` or `normal_n1`), `synthetic` is
`false`. The label file has only the 8 standard columns. The review CSV
(`eval/labels_wazuh_review.csv`) keeps every alert of both collections in the review-sheet layout
(`drop` column) plus two review-only fields: `eval_status` (`labeled` / `excluded`, with
`drop = yes` exactly when `excluded`) and `exclusion_reason` (the values in the table below).

| Case | Rule |
|---|---|
| Process of a test: in the scenario's window, or a child of such a process, in the operator's PowerShell session | `malicious`. Technique = **the most specific ID the event shows** (section 3); the scenario log is context, not the answer. If the event shows a different technique than the log, use the event's and say so in `notes` (e.g. `query user` lists logged-on sessions → T1033, although the S10 log names T1087.001). Severity by D22 (discovery `medium`, encoded/obfuscated execution `high`). |
| Test ended with an error (S10, S16: exit code 1) | Still `malicious` if the process ran; mention the exit code in `notes`. |
| A child that repeats its parent's arguments (e.g. `net1.exe` under `net.exe`) | Its own process event: label it like any process of the test. |
| Empty `"cmd.exe" /c` or `"powershell.exe" & {}` from the operator's PowerShell, outside every window | **Exclude** (`harness_noop`): Invoke-AtomicTest `-Cleanup` of a test without a cleanup command. Not benign, not an attack step. |
| `conhost.exe 0xffffffff -ForceV1` started with a cmd launcher | **Exclude** (`companion_console_host`): same action as the launcher row (one alert per event, D22). |
| The event gives away the technique: an Atomic Red Team path (`C:\AtomicRedTeam\atomics\T....`) or the technique ID (e.g. `T1010.exe`) | **Exclude** (`known_leak_D5`); `check_labels.py` rejects it. |
| Vulnerability-detector finding (`data.vulnerability`) | **Exclude** (`out_of_scope_vulnerability_finding`): inventory, not activity. |
| Outside every window, not in the operator's session | **Not benign by default.** `benign` only if the event itself is normal (e.g. `sdbinst.exe -m -bg` by svchost as SYSTEM, recurring hourly); otherwise `uncertain` or exclude, and explain. Separate runs of the same task are separate events and each keeps its own label, as D56 did for the three hourly sdbinst runs (D22's "keep one" covers duplicate alerts of the *same* event). |
| Close in time to a test but outside its process tree (e.g. the sdbinst alert 0.13 s before S7) | Judge by parent, user and logon, not by time alone. |
| Alerts in `lab/normal_activity_log.csv` windows | `benign` only if the activity matches the logged action and nothing points to an attack. |
| Alert in the normal-activity collection that matches no logged action (inside the session but between activities, or in the pull padding after the session) | Not benign by default (row above). Say in `notes` whether it was inside the recorded session or in the padding; a padding alert is **not** activity observed during the session. |
| `uncertain` row and no rule sets its severity | Operator-approved rule D58: the closest D22 category the available behaviour evidence supports, with the reason and the confidence in `notes`. Never infer malicious intent from the uncertainty or the rule title alone. |

Every one of the collection's alerts keeps a row in the review CSV with its `eval_status` and,
if excluded, its `exclusion_reason`, so the denominators can be checked. Rows are never deleted.

**After review** (the operator, not a script and not a model): remove `[PREFILL]` only on the
rows you approved, then

```bash
python scripts/check_labels.py --set wazuh --labels eval/labels_wazuh.csv   # "RESULT: OK"
git add eval/labels_wazuh.csv eval/labels_wazuh_review.csv eval/wazuh_scenarios.csv
git commit -m "Freeze Wazuh labels v1"
git tag labels-wazuh-v1
```
