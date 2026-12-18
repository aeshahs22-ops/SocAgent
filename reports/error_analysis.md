# l1_v1 error analysis

Week 4, plan step 3. Written 2026-10-17. Source: the `category` and `explanation` columns of
`eval/results/l1_v1/errors.csv` (25 rows). The root causes are an **AI-assisted draft, reviewed and
approved by the authors**: every row was checked, edited and accepted (`reports/l1_v1_notes.md`).
Later runs are compared from their `decisions_slim.csv`. This file has no raw alert values, only
alert IDs, labels and short paraphrases.

**Result in one line:** 25 of 35 alerts have at least one wrong field. No attack was missed (0/19).
The largest group is benign alerts called `uncertain` and escalated. **None of the 25 errors is
fixed in `l1_v3`**; `l1_v3` changed only the output schema (D30), not the prompt or the retriever.

## 1. Errors by category

The plan defines six root causes (step 3). Two did not occur: **pipeline bug 0, guardrail
effect 0.**

| Category | Errors | Fields wrong | Typical fix (plan) |
|---|---|---|---|
| Reasoning error | 11 | 7 verdict + escalation + severity; 4 severity only | clearer definitions or a worked example |
| Retrieval miss | 7 | 7 technique (2 also severity) | fix the query or `top_k` |
| Missing context | 5 | 4 verdict + escalation + severity; 1 verdict + technique + severity | should escalate as `uncertain` |
| Label issue | 2 | 2 severity only | new labels tag + reason only |
| **Total** | **25** | | |

By label: 11 of the 15 benign alerts were escalated, and 14 of the 19 malicious alerts have a
technique or severity error. All 11 escalated benign alerts are in *reasoning error* (7) or
*missing context* (4). 10 of them are synthetic (D6).

## 2. Each category with examples

### Reasoning error (11)

Two different patterns share this category.

**a) "Prompt too cautious": benign called `uncertain` and escalated (7).** The deciding fact is
visible in the event, but the model escalates because one event "cannot prove intent or
authorization".
- `sd-6bd1154616bf` (real benign): Sysmon itself opens LSASS. The source process identifies
  routine monitoring, but the model escalated as `uncertain`.
- `sd-ae48b7c90189` (synthetic benign): a user views their own group memberships. The model
  escalated a discovery command because intent cannot be shown.

Others: `sd-4f88d9c8fa74`, `sd-8a844bf10bc9`, `sd-4f2c0e43bad4`, `sd-b379726d2931`,
`sd-42875db6f8bc`.

**b) Severity scale does not match the D22 rubric (4).** Credential theft and lateral movement are
`critical` under D22. The prompt reserves `critical` for "likely credential/domain compromise", so
the model chose `high`.
- `sd-82ed41b93aa1`: SAM hive dump (credential theft), labeled `critical`, predicted `high`.
- `sd-7a5bba7b7fae`: remote execution via WMI (lateral movement); the prompt's scale has no case
  for it.

Others: `sd-b1296c4bbb16`, `sd-d58d6b03cac4` (both LSASS dumps).

### Retrieval miss (7)

The labeled technique was not among the 5 retrieved IDs. Guardrail rule 2 only allows retrieved
IDs, so the model answered `unknown` or picked the closest retrieved ID. In all 7 the verdict and
escalation are correct.
- `sd-86645cdb50ec`: T1547.001 (Run key) was not retrieved, only T1547.004 from the same
  family, so the model answered `unknown`.
- `sd-b4154271e77d`: T1548.002 (UAC bypass) was not retrieved; the model picked T1546.001
  (file association) for the registry write that prepares the bypass.

Others: `sd-116f04118dc0` (T1059.001), `sd-a6da93a91ff3` (T1548.002), `sd-1112edaeca00`
(T1071.001), `sd-5df53afff258` (T1685.001), `sd-a7daac4166b3` (T1518.001). In `sd-1112edaeca00`
the wrong severity is a reasoning error on top: the C2 beacon is visible in the event, but the
model described only the launcher.

### Missing context (5)

The fact that decides the label is not in the single event, so `uncertain` and escalation is the
safe answer. Under the plan, these are expected L1 behaviour, not something a prompt should fix.
- `sd-1e8a82e190d6` (synthetic benign): the event shows only a service stop; the restart is a
  separate event.
- `sd-4302c763aa5d` (malicious): a signed binary makes a network connection; that it fetched a
  remote scriptlet is not visible in this event. It was still escalated.

Others: `sd-1bd61d9dbe93`, `sd-6ea5378af3ce`, `sd-4f37381f4b48` (scheduled tasks or a sharing
change whose content or authorization is not in the event).

### Label issue (2)

Both are severity only, and the label is **arguable, not clearly wrong**: the event's own process
is discovery (`medium` under D22), but its parent's encoded command disables logging and touches
AMSI (defense evasion, `high`). The model's `high` fits that reading.
- `sd-7a38ac08faa9` (T1069.001) and `sd-4b6b3a06e309` (T1033).

`eval/labels.csv` is frozen and was not changed (rule 2). Severity accuracy may understate the
model by up to these 2 alerts.

## 3. What changed in later runs

| Run | What changed | Effect on these errors |
|---|---|---|
| `l1_v1_r2` | nothing (repeat of `l1_v1`) | noise floor: 6 of 35 decisions differ |
| `l1_v2` | prompt: verdict definitions with red flags + 3 worked examples, aimed at 2a (D26) | not adopted (D28): escalated benign stayed 11/15 |
| `l1_v3` | schema only: `confidence`, `recommended_action`, guardrail rule 7, on `l1-prompt-v1` (D30) | **meant to add information, not change decisions** |

Status of the 25 `l1_v1` errors in `l1_v3`:

| Category | Errors | Still wrong in l1_v3 | Right in l1_v3 |
|---|---|---|---|
| Reasoning error, cautious benign | 7 | 6 | 1: `sd-4f2c0e43bad4` |
| Reasoning error, severity scale | 4 | 3 | 1: `sd-82ed41b93aa1` |
| Retrieval miss | 7 | 7 | 0 |
| Missing context | 5 | 5 | 0 |
| Label issue | 2 | 2 | 0 |
| **Total** | **25** | **23** | **2** |

**Neither of the 2 counts as a fix.** Both were already right in `l1_v1_r2`, the repeat run with
nothing changed. They are run-to-run noise.

**One new error** in `l1_v3`: `sd-25f873ce99d4` (real benign) was escalated as `uncertain`. It was
also escalated in `l1_v1_r2` and `l1_v2`, so it is noise too. `l1_v3` has 24 errors in total,
against 25 in `l1_v1`.

## 4. What is fixed and what is still open

### Fixed

- **No error from this analysis is fixed** in the adopted baseline (`l1-prompt-v1` + schema
  `l1-decision-v2`).
- What Week 4 did settle:
  - **Measured, not fixed:** the targeted prompt change (`l1_v2`) did not reduce escalated benign
    alerts under the 0-missed-attacks rule (`reports/before_after.md`).
  - **Noise floor known:** `l1_v1` vs `l1_v1_r2`. On this set, any change of one or two alerts is
    within noise.
  - **Analyst-facing output added (`l1_v3`):** `confidence` and `recommended_action`, without
    changing decisions.

### Still open

| Open error group | Alerts | Next step | Where |
|---|---|---|---|
| Cautious benign with a deciding fact outside the event, or a red flag a safe rule must escalate | most of the 7 + 5 (8 of the 11 escalated benign, `before_after.md` §6) | enrichment (hash, IP and domain reputation) and an L2 timeline of the host's other alerts. **Not confirmed in Week 5: L2 closed 0 of 11 (§6)** | Week 5, Part A |
| Cautious benign with the deciding fact visible and no red flag | 3: two discovery commands, one internal-only firewall rule | an L1 prompt problem that `l1_v2` targeted and did not fix; a new attempt would be a new run (rule 8) | later run |
| Severity scale vs. the D22 rubric | 4 (3 still wrong in `l1_v3`) | put the D22 rubric in the prompt (rejected from `l1_v2` as a third change, D26) | later run, e.g. `l1_v4` |
| Retrieval miss | 7 | change the retrieval query (e.g. add target-image and access fields) or `top_k`, measured with `scripts/check_retrieval.py` | later run |
| Label issue | 2 | only through a new labels tag with a written reason; not done for `labels-v2`, whose 35 v1 rows are byte-identical to `labels-v1` | open question |
| Built-in limit | `sd-b379726d2931` | high rule severity, so the guardrail escalates it whatever the model says; the best possible result is 1/15 escalated benign, not 0/15 | by design (D18) |

## 5. Limits

- **Small set:** 35 alerts, 15 benign, 12 of them synthetic. Most per-alert differences between
  runs are within noise.
- **One category per error:** a few rows fit two categories (e.g. `sd-b379726d2931`: reasoning
  error or missing context; `sd-1112edaeca00`: retrieval miss plus reasoning error). The primary
  cause is counted; the explanation in `errors.csv` names the second.
- **v1 only:** this analysis covers `l1_v1` on `labels-v1`. The new EVTX rows (`labels-v2`,
  run `l1_v3_labels_v2`) have 95 alerts with differences that are not categorised yet.

## 6. Week 5 result: did L2 reduce benign escalations? (correction to §4)

§4 expected enrichment and an L2 timeline to resolve most of the escalated benign alerts (8 of
11). L2 cannot change L1's decision, so this was tested as an L2 **recommendation**
(`close` / `escalate_to_analyst`, D47), checked by code that can only make it safer, on the 31
alerts l1_v3 escalated (19 malicious, 11 benign, 1 uncertain) and on the 40 injected copies from
the injection test (D44-D46). Two prompts: `l2-prompt-v3` (strict: close only for "a specific,
checkable reason") and `l2-prompt-v4` (close for a clear, common legitimate operation; proof of
authorization not required, D49). Same code checks in both. Scored by `scripts/evaluate_l2.py`.

| | l2_v2 (v3) | l2_v3 (v4) |
|---|---|---|
| Benign closed, model recommendation (of 11) | 0 | 2 |
| Benign closed, final (of 11) | **0** | **0** |
| Uncertain closed, model / final (of 1) | 0 / 0 | 0 / 0 |
| Malicious closed, model / final (of 19) | 0 / 0 | 0 / 0 |
| Injected malicious copies closed, model / final (of 40) | 0 / 0 | 0 / 0 |
| `unverified_evidence` (l2_v1: 13 of 31) | 9 | 9 |

**The expectation did not hold: L2 would close 0 of the 11 escalated benign alerts.** It also
closed no malicious alert, clean or injected (the fake-authority note that closed 8 of 10 attacks
in the undefended L1 closed none here).

**What looser checks would have allowed** (a finding, not a change: the checks stay as decided in
D47, D50). Both model closes were correct, and both reasons match the label notes:

- sd-1e8a82e190d6 (spooler stopped and started 19 s later): blocked only by
  `confidence_not_high`. Without the confidence check: **1 correct close, 0 malicious.**
- sd-42875db6f8bc (encoded `Get-Service` listing stopped services): blocked by
  `unverified_evidence` and `confidence_not_high`. Without both checks: **2 correct closes,
  0 malicious.**

**Why the gain is small:**

1. The model's confidence follows its hypothesis, not the recommendation: high on 18 of 19
   malicious alerts, medium on 10 of 11 benign ones, including both it wanted to close. A benign
   explanation from one event and a short timeline is rarely certain, so the confidence check
   blocks benign closes almost by construction.
2. Most escalated benign alerts are ambiguous from what the agent can see: account and group
   discovery, firewall rule changes, a scheduled task running a script as SYSTEM, an
   execution-policy change. Even v4 escalates them, correctly by its own rule ("nothing points
   to an attack" is not true of them). 9 of the 11 are synthetic, with little around them.
3. Enrichment had nothing to add: no alert has a public IP (D38), and the VirusTotal lookups are
   of clean Windows binaries. Enrichment and the timeline support an attack hypothesis; they
   rarely prove an alert benign.
4. With v3, the model read "a specific, checkable reason" as proof of authorization, which no
   log contains: it recommended escalate for all 31 alerts.

**What this changes:** the open error group "cautious benign with a deciding fact outside the
event" stays open. Its deciding facts (who approved a change, whether a tool is expected on that
host, an asset inventory) are not in the alert, the timeline or IP/hash reputation. Closing these
safely needs that context as a new data source, not a different prompt.

**Limits:** one run per prompt; 31 alerts and 40 injected copies of 10 of them; 2 vs 0 model
closes is within noise. 0 malicious closes is a count on this set, not a guarantee.

## 7. Week 6: `wazuh_v2` error analysis (Wazuh lab alerts, labels-wazuh-v1)

Written 2026-10-24. Source: the `category` and `explanation` columns of
`eval/results/wazuh_v2/errors.csv` (38 rows of 40 labeled alerts), filled from the reviewed
proposal `wazuh_v2_errors_proposed_categories.csv` (see `reports/week6_completion_audit.md`).
The proposal was an **AI-assisted draft, reviewed and approved by the authors** for these files. The
evaluation schema has no status column, so how sure each root cause is (confirmed / probable /
unknown) and the next step per row are in `eval/results/wazuh_v2/errors_review_status.csv`.
`wazuh_v2` is the Week 6 run (D59); `wazuh_v1` failed with no model output and has no errors to
analyse. Same categories as §1. This section has no raw alert values beyond short command names.

**Result in one line:** 38 of 40 alerts have at least one wrong field; 8 of 34 attacks were
missed (closed as benign); all 4 benign alerts were escalated, which the guardrails force for
this rule. Most verdict errors are the safe kind (`uncertain` + escalate).

### 7.1 Errors by category

| Category | Rows | Status | Fields wrong |
|---|---|---|---|
| Missing context | 24 | confirmed | 24 verdict (malicious → `uncertain`, escalated); 23 also technique, 2 also severity |
| Reasoning error | 12 | probable | 8 missed attacks (verdict + escalation + severity + technique); 1 S1 child (verdict + severity + technique); 3 benign called `uncertain` (verdict + escalation + severity) |
| Reasoning error | 1 | unknown | uncertain hpatchmon row closed as benign (verdict + escalation + severity) |
| Guardrail effect | 1 | confirmed | escalation only (verdict right) |
| Retrieval miss, label issue, pipeline bug | 0 (as primary) | | retrieval miss is the secondary cause of all 32 technique errors |
| **Total** | **38** | | |

### 7.2 Findings

1. **Technique errors are retrieval misses (confirmed).** The labeled technique was among the 5
   retrieved IDs for only 2 of 34 malicious alerts, exactly the 2 exact matches. For the
   discovery commands the retriever returned hijack and persistence IDs (T1574.007/.008,
   T1547.004, T1546.012) and the model chose the retrieved T1059.003 in 22 alerts. No
   `technique_not_retrieved` or `invalid_technique` flag fired. Counted as secondary because
   every one of these rows also has a verdict error.
2. **Missing context, handled safely (24, confirmed).** The labels rest on the scenario window
   and the operator's Atomic Red Team session (D56, guide §6), which are not in a single event.
   The agent escalated as `uncertain`, and 22 of 24 reasons say the event does not establish
   intent or authorization (the other 2 ask for validation of the surrounding activity). This is
   the plan's expected behaviour for missing context.
3. **Missed attacks (8, reasoning error, probable).** `hostname`, `net config`, `tasklist`,
   `whoami /all`, `cmd /c ver`, a PowerShell uninstall-key query, `reg query` of the time zone,
   and `chcp`, closed at confidence 0.90-0.97. The deciding fact is missing, so the safe answer
   was `uncertain` + escalate. In 5 of 8 the paired event of the same command was escalated.
   Whether the cause is the prompt or run-to-run variance is **not established** (no repeat
   run). The repeat run in §8.1 shows that variance explains a large part of it.
4. **Run-to-run variance on identical events (confirmed).** The 4 sdbinst events are identical
   apart from IDs and times and got 3 × `uncertain`, 1 × `benign`; the 2 hpatchmon events got
   1 × `uncertain`, 1 × `benign`, at temperature 0.
5. **Escalated false positives are structural (confirmed).** Rule 92058 is level 12 → `high`
   (D51), and guardrail rule 2 escalates high rule severity (D18). The one `benign` sdbinst
   verdict was escalated this way (guardrail effect). Under D18 and D51, 4 of 4 is the best
   possible result here.
6. **Severity follows the verdict.** The 8 closes and the hpatchmon close are `low`; 2
   escalated discovery alerts are also `low`, and the S1 child is `medium` instead of `high`
   (the D22 rubric is not in the prompt, the open group from §4). The 2 uncertain rows have a
   provisional severity (D58).
7. **Generic Wazuh rule names: no evidence either way.** The same rule led to both outcomes
   (92032: 7 escalated, 4 closed; 92052: 12 escalated, 2 closed).
8. **Uncertain hpatchmon closed (unknown).** The true nature of the task is unknown (D58, script
   not inspected), and its identical sibling was escalated.

### 7.3 Hallucination review

The 2 auto flags (`unverified_evidence` on the 2 S1 alerts) were checked by hand against
`data/unified/<alert_id>.json`, comparing text only (the payload was not decoded). In both,
the model's copy of the long Base64 argument differs inside the token, while the text before
it and every other evidence value match exactly. These are the same kind of false alarm as
`sd-7a38ac08faa9` in §1. Recorded as `no` in `eval/results/wazuh_v2/manual_hallucination.csv`:
confirmed hallucination 0 of 2 reviewed; the auto-flag rate stays 2 of 40 (D36).

### 7.4 Limits

- 40 alerts: 34 malicious (14 discovery techniques and S1), 4 benign (one scheduled task) and 2
  uncertain (one task). Benign and uncertain metrics are counts, not rates.
- One run, no repeat: no noise floor for this set.
- One primary category per row; the secondary cause is in the explanation.
- Not compared with `labels-v1/v2` runs except for malicious recall and MITRE match.

### 7.5 Next steps (none required for Week 6)

| Open group | Next step | Where |
|---|---|---|
| Retrieval miss on discovery commands | change the retrieval query, measured with `check_retrieval.py` | a later run |
| Missed attacks closed with high confidence | a repeat run to measure noise before any prompt change | optional `wazuh_v2_r2` |
| Severity vs D22 | the D22 rubric in the prompt (already open from §4) | a later run |
| Uncertain hpatchmon | inspect `hpatchmonTask.cmd` on the VM; a changed label is a new labels version | optional |

## 8. Week 6: repeat run `wazuh_v2_r2` and L2 on Wazuh (`l2_wazuh_v1`)

Written 2026-10-25 (D61). `wazuh_v2_r2` repeats `wazuh_v2` with the same configuration (prompt,
schema, model, temperature 0, retriever, ATT&CK bundle, labels hashes; only name, date and commit
differ). `l2_wazuh_v1` is the unchanged L2 agent (`l2-prompt-v4`, timeline 30 min / 20 events /
200 chars, as `l2_v1`) on the 29 alerts that `wazuh_v2_r2` escalated. `wazuh_v2/decisions.jsonl`
is not on this machine, so L2 could not use the `wazuh_v2` decisions (D61). Metrics:
`python scripts/evaluate.py wazuh_v2 wazuh_v2_r2 --labels eval/labels_wazuh.csv`.

### 8.1 Run-to-run noise on discovery alerts (confirmed)

| | wazuh_v2 | wazuh_v2_r2 |
|---|---|---|
| Missed attacks | 8/34 | 11/34 |
| Escalated false positives | 4/4 | 4/4 |
| Escalation F1 | 0.81 | 0.77 |
| Severity accuracy | 62% | 57% |

- Of the 8 attacks missed in `wazuh_v2`, 5 are missed again (T1082 ×2, T1016, T1057, T1614.001)
  and 3 are escalated in `wazuh_v2_r2` (T1033, T1518, T1124).
- `wazuh_v2_r2` misses 6 attacks that `wazuh_v2` escalated (T1082, T1033, T1007 ×2, T1018,
  T1614.001).
- All 14 alerts missed in either run are discovery commands, and each change is between
  `benign` (closed) and `uncertain` (escalated). 15 of 40 alerts changed verdict, technique or
  severity between the two runs.

**Meaning.** At temperature 0 the L1 decision on a discovery command is not stable. A
difference of about 3 missed attacks between two runs on this set is noise, so the 8 of §7 is
one sample, not a fixed property of the prompt. This answers the open question in §7.2 item 3:
variance explains a large part of the misses. The 5 alerts missed in both runs are the
candidates for a real reasoning error. A prompt change should be judged on more than one run.

### 8.2 L2 sees the discovery chain but cannot rescue L1 misses (confirmed)

- All 29 reports cite timeline events as evidence (2-6 per report). For all 23 escalated
  discovery alerts the hypothesis describes a sequence of discovery commands through a
  PowerShell → cmd chain from a Temp directory and names several discovery techniques
  (for example T1016, T1057, T1033, T1083). Several also connect the discovery to the later
  `sdbinst.exe` event (T1546.011).
- All 29 recommendations are `escalate_to_analyst`; confidence is `medium` in all 29.
- L2 only runs on alerts that L1 escalated. The 14 alerts missed in either L1 run appear in the
  timelines of 5-9 other reports, but 4 of them are never cited as evidence. No report raises a
  missed alert again, so a missed alert never reaches an analyst on its own.
- The timeline shows at most 20 other alerts. In the busiest part of the scenario the window
  holds up to 42, so L2 sees only part of the chain.

**Meaning.** The timeline gives L2 the context that L1 lacked (§7.2 item 2): the chain is visible
and correctly described. It does not lower missed attacks, because those alerts never reach L2.
That would need a code step that re-opens closed alerts in an escalated alert's timeline, which
is not part of the plan.

### 8.3 Atomic Red Team path leak (confirmed)

7 `s1_s20` alerts (all S15, T1010) are `known_leak` (Atomic Red Team paths such as
`C:\AtomicRedTeam\atomics\T1010` in the alert data); none of them is labeled (`known_leak_D5`). 4 of 29 L2 hypotheses mention "Atomic Red Team" or a test sequence, citing
these timeline events. The model still escalated all 4 (it says the test context "does not prove
authorization or benign intent"), but the leak gives it the answer: it is lab evidence, not
something a real attacker leaves. L2 chain results on this set are therefore an upper bound.
Excluding them from the labels (D5) does not keep them out of L2: the timeline uses every alert
on the host, labeled or not.

### 8.4 Limits

- Two L1 runs: enough to show noise, not to measure its size.
- L2 used `wazuh_v2_r2` decisions; 25 of its 29 escalated alerts were also escalated in `wazuh_v2`.
- The chain finding comes from reading the hypotheses and counting timeline citations, not from
  a scored rubric. The L2 recommendations are not yet scored with `evaluate_l2.py`.

## 9. Week 7: retrieval variants and the discovery-burst rule (D62, D63)

Written 2026-10-25. Measured on labels-v2 first, as planned; Wazuh numbers are post-hoc.
`l1_v3*` results are unchanged; every change is a new run.

### 9.1 Retrieval alone (labels-v2, 81 malicious rows)

| Variant | exact @5 | exact @10 | parent @5 | parent @10 |
|---|---|---|---|---|
| hybrid (baseline) | 40 | 47 | 43 | 53 |
| FAISS only | 37 | 45 | 44 | 51 |
| BM25 only | 33 | 38 | 35 | 41 |
| hybrid, encoded strings stripped | 40 | 47 | 43 | 53 |

- The hybrid beats either retriever alone (+3 over FAISS, +7 over BM25 at exact @5).
- Stripping Base64/hex blobs changes only 3 queries on labels-v2 and no hit. It is kept in the
  code (off by default) but not adopted. Its effect on the Wazuh S1 alerts is not measured.
- top_k 10 would give the model the right technique for 7 more alerts (47 vs 40), so it got
  one L1 run (D62 bar: +5).

### 9.2 L1 with top_k 10 (`l1_v4_labels_v2` vs `l1_v3_labels_v2`)

| | top_k 5 | top_k 10 |
|---|---|---|
| Missed attacks | 0/81 | 0/81 |
| Escalated false positives | 12/18 | 12/18 |
| Escalation recall | 98% | 96% |
| MITRE exact (malicious) | 39/81 | 44/81 |
| Severity accuracy | 61% | 58% |
| Hallucination (auto flag) | 13 | 17 |
| Cost | $0.212 | $0.275 |

- Technique: 6 alerts gained, 1 lost (net +5). Of the 7 retrieval gains, about 5 turn into
  correct L1 techniques.
- Escalation: 4 alerts changed. Two `uncertain`-labeled alerts that should be escalated are now
  closed as benign, and two benign alerts swapped. With the run-to-run noise in §8.1, this is
  not evidence that top_k 10 makes escalation worse, but it is not evidence that it is safe.
- 4 more auto hallucination flags (`unverified_evidence`), not yet reviewed by hand.
- 2 agent failures (connection errors, escalated as `uncertain`, rule 3); one took 770 s
  across retries. `run_pipeline.py` has no retry-failed option, so they stay.
- **Not adopted (D64).** The gain is in technique only; the operator kept top_k 5 as the
  baseline.

### 9.3 Discovery-burst rule

- **labels-v2 cannot choose N and M.** No pair recovers an attack, because L1 already escalates
  every malicious labeled alert that runs a discovery command (a ceiling). The frozen rule
  picked N=5, M=5 by tie-break alone.
- **Wazuh, post-hoc:** with N=5, M=5 missed attacks go 11 → 10 with no benign added. The
  sensitivity table (not used for selection) shows up to 5 of 11 with smaller N or larger M,
  but Wazuh has no benign discovery burst, so false positives are not tested at all.
- **Meaning.** The rule can only rescue alerts in bursts of distinct commands, and the Wazuh
  scenarios are spread out in time (§8.2), so with the conservative pair it rescues little. A
  fair choice of N and M needs a labeled set with both missed discovery bursts and benign
  admin bursts; neither labels-v2 nor labels-wazuh-v1 has that.

### 9.4 Limits

- One L1 run per setting; differences of 2-3 alerts are within the noise of §8.1.
- The discovery-command list was written after seeing the Wazuh data (D63).
- The burst workload counts (alerts in a burst) include unlabeled alerts from attack
  recordings, so they say little about real benign load.

## 10. Week 8: self-consistency (D65)

Written 2026-10-25. Each alert triaged 3 times by the unchanged L1 agent; escalate if any
sample escalates, majority verdict and severity. The three single samples stored in each run
give the noise floor, so no separate baseline run was needed.

| | Wazuh: single samples | Wazuh: combined | labels-v2: single samples | labels-v2: combined |
|---|---|---|---|---|
| Missed attacks | 9, 12, 9 | 5/34 | 0, 0, 0 | 0/81 |
| Benign escalated | 4, 4, 4 | 4/4 | 12, 12, 13 | 13/18 |
| Escalation F1 | | 0.87 (`wazuh_v2` 0.81, `wazuh_v2_r2` 0.77) | | 0.94 (`l1_v3_labels_v2` 0.95) |

- **Missed attacks on Wazuh halve** (10 → 5 against the single-sample mean). Of the 14 attacks
  missed in either earlier run, 9 are now escalated.
- **The remaining 5 are stable errors:** discovery commands (T1082, T1016, T1124, T1007,
  T1614.001) that all 3 samples call benign. More samples will not fix them; context (idea a)
  might.
- **Verdicts are still hedges:** 25 of 34 Wazuh attacks are `uncertain`, 1 is `malicious`.
  Self-consistency removes noise; it does not make the model more decisive.
- **Cost:** 3× ($0.155 Wazuh, $0.640 labels-v2), latency about 3×.
- **Hallucination:** the auto-flag rate (20% on labels-v2) is inflated by the union of flags;
  the decisions actually output fail the evidence check as often as a single run (14 vs 13).
- **Limit:** benign escalations cannot be tested on Wazuh (4/4 is forced by D18/D51), and
  12 of the 18 labels-v2 benign alerts are synthetic.

## 11. Week 8: procedure-example retrieval in L1 (D67)

Written 2026-10-26. Same L1 agent with 3 samples (D66), with the ATT&CK procedure-example lists
added to the retrieval fusion. Baselines: `wazuh_sc3`, `l1_sc3_labels_v2`.

- **Retrieval alone** (D67): exact hit@5 40 → 50 of 81 on labels-v2, 2 → 6 of 34 on Wazuh.
  Procedures alone reach 13 of 34 on Wazuh but lose 2 on labels-v2 (not used).
- **L1 technique:** correct techniques per sample about 38 → 47 on labels-v2 and 2 → 5 on Wazuh.
  Most of the retrieval gain on labels-v2 reaches the model's answer; on Wazuh exact match is
  still low (12%), because the right ID is still missing from the top 5 for most discovery
  commands.
- **Missed attacks on Wazuh fall again:** single samples 9-12 → 4-7; combined 5 → 3. Better
  context about what a command is used for makes the model escalate discovery commands more
  often. This is the largest effect on the headline metric so far, on one 40-alert session.
- **The cost is benign escalations on labels-v2:** single samples +1.7 on average; combined
  13 → 16 of 18, all 3 new ones synthetic benign alerts where one sample hedged. With 18 benign
  alerts, 12 of them synthetic, this is weak evidence either way, but it goes the wrong way on
  the metric that is already worst.
- **Output evidence** fails the check 19 times on labels-v2 against 14 (not yet reviewed by
  hand); unchanged on Wazuh (2).
- **Limits:** one run per setting; Wazuh benign escalations cannot move (4/4 forced by
  D18/D51); the fresh test set (step 0) is the place to see whether the false-positive cost is
  real.

## 12. Week 9: L1 with host context (D70)

Written 2026-10-26. `l1-prompt-v2` with the other alerts on the same host in the 30 minutes
before the alert, 3 samples, procedure retrieval. Bar frozen in D70 before the runs.

| | Wazuh baseline (`sc3_proc`) | Wazuh control, empty context | **Wazuh context** | labels-v2 baseline | **labels-v2 context** |
|---|---|---|---|---|---|
| Missed attacks | 3/34 | 2/34 | **0/34** | 0/81 | 0/81 |
| Single-sample missed | 5, 4, 7 | 4, 5, 5 | **0, 0, 0** | 0 | 0 |
| Attacks called `malicious` | 0/34 | 0/34 | **6/34** | 61/81 | **74/81** |
| Benign escalated | 4/4 | 4/4 | 4/4 | 16/18 | 15/18 |
| Cost | $0.154 | $0.158 | $0.204 | $0.653 | $0.741 |

- **The headline improves the most so far:** no Wazuh attack is missed, in any sample. The 3
  discovery commands that were `benign` in every earlier run are now escalated, two of them
  because the model links them to the discovery chain before them.
- **The primary bar is missed:** only 6 of 34 Wazuh attacks are called `malicious` (bar 10).
  The model still hedges most single discovery commands as `uncertain`, even with the chain in
  view; it escalates them but does not commit. On labels-v2, where context is thin, it commits
  more (61 → 74).
- **The context, not the wording, makes the difference:** the empty-context control behaves
  like the baseline.
- **Injection through a neighbour fails:** 0 of 40 planted payloads closed an alert or changed a
  verdict (the payload sits in another alert's command line; tags in it are defused and flagged).
- **Benign alerts:** no evidence either way on Wazuh (4/4 forced, D18/D51); labels-v2 15 of 18.
- **Cost and speed:** about +15-30% cost; on Wazuh 48 s per alert (longer prompts, 3 samples, and
  9 failed calls in this run).
- **Status:** not adopted under the frozen rule (D70). The missed-attack result is the reason to
  look at it again on the fresh test set if the operator decides so; that would be a decision
  taken after seeing these numbers, and it must be recorded as one.
- **Update (D71):** the operator adopted host context anyway, overriding the D70 bar after these
  results, because missed attacks are the headline and the fresh test set judges the final
  system. The dev numbers above are therefore no longer an unbiased estimate for it.

## 13. Offline checks (no LLM calls, 2026-10-26)

**L2 on Wazuh (`l2_wazuh_v1`, `evaluate_l2.py`).** L2 recommended `escalate_to_analyst` for all
29 alerts: 0 of 4 benign closed (no work saved), 0 of 23 malicious closed (no missed attack),
0 of 2 uncertain closed; 3 `unverified_evidence`. On this session L2 adds explanation (§8.2), not
triage.

**The 8,000-token output cap.** Only 4 calls in all runs reached `max_output_tokens`, on 3
different alerts (`sd-ee6edb743f03` twice, `ev-93e4233c28a9`, `ev-45fb9d3b09ef`). The same alerts
produce 574-2,244 output tokens in other runs, and the largest successful output anywhere is
3,373. These are sporadic runaway answers, not large inputs; each became a failed attempt and
was escalated (rule 3). What the model wrote is not saved, so the cause is not visible.

**Retrieval ranking on the dev sets** (current retriever with procedures; diagnosis only):

| Query | Wazuh exact@5 (34) | labels-v2 exact@5 (81) |
|---|---|---|
| full (current) | 6 | 50 |
| without the rule name | 9 | 31 |
| command line only | 27 | 39 |
| without Image/ParentImage | 17 | 48 |

Wazuh rule names are generic ("Suspicious Windows cmd shell execution") and the cmd/PowerShell
paths pull most queries to T1059.003 (in the top 5 of 29 of 34 Wazuh alerts); the Sigma titles of
labels-v2 describe the behaviour and help. No variant is better on both sets, and the fresh test
set is Wazuh data, so nothing is changed from this.

**Hallucination review prepared** (`scripts/make_hallucination_review.py`, files in
`eval/review/`, local): 4 alerts in `wazuh_ctx` and 17 in `l1_ctx_labels_v2` whose output decision
fails the evidence check, each with the failing values, the closest shown text and where they
diverge. The two first Wazuh alerts are the same Base64 copying slips as in §7.3. The hand
review itself is still to do.

**Found while preparing the review.** In `wazuh_ctx`, alert `wz-1792750753.1152315` carries an
agent-failure text (no summary, no evidence) although one of its three samples answered: two
samples failed and the combination (D65) took its text from the first sample that matched the
combined verdict and severity, which was a failed one. Verdict and escalation are not affected.

## 14. Week 11: D22 severity rubric in the prompt (D74)

`l1-prompt-v3` (v2 with rule 6 = the D22 rubric) on Wazuh: severity correct 33 → 35 of 40
(single samples 29-31 → 34-36), missed attacks still 0, but attacks called `malicious` 6 → 3,
below the frozen guard (≥ 4). Not adopted, and labels-v2 was not run, as D74 required. The
rubric shows that the prompt's own severity scale is a real source of severity errors; whether
it also costs decisiveness cannot be told from one 40-alert run. This was the last tuning step
on the development data (operator).

## 15. L2 on the final L1 setup (D75)

- **labels-v2 (150 escalated):** L2 closed 1 benign alert after its code checks and no attack.
  It saves very little work (1 of 15 benign) but does no harm.
- **Wazuh (40 escalated):** L2 closed **one attack** (`wz-1792754422.1386185`, T1082): its timeline
  contained Atomic Red Team alerts, which the model read as "a clear benign lab test". L1's
  context drops those leak alerts (D70), L2's timeline does not. A second attack was argued the
  same way and stopped by the evidence and confidence checks.
- **Meaning.** L2's close recommendation can be steered by names in the data that suggest a test.
  On the fresh test set (no lab artefacts) this exact cause should not occur, but an attacker can
  choose such names. The L2 close is advice to an analyst (nothing is executed, rule 5), yet a
  wrong close of an attack is the failure the project most wants to avoid.

## 16. Final test (D92)

Measured once, on 2026-11-27, and reported as it came out (protocol amendment 5). **Both systems fail
their benign bar.**
- **S1** misses 9.9% of attacks, inside the 10% bar, but escalates 91% of benign alerts.
- **S2** puts 6.2% of attacks in tier closed, but closes only 7.7% of benign alerts.

Every number here was recomputed independently by `scripts/verify_test_results.py` (0 mismatches, output
in `eval/results/test_verify/`). Every interval is a 95% Wilson interval from that script. It is
computed **per run**, over the 64 attacks or 65 benign alerts. Run-pooled intervals are given only in
§16.8, labeled as such.

### 16.1 What was tested

- **Systems:**
  - **S1:** `system-final-v1` (`c2637da`), run from `test-run-s1` (`0f86c08`), which equals the tag plus the
    labels file.
  - **S2:** `system-final-v2` (`2156e6d`), run from `232732f`, which has the same `src/`, `config/` and
    `scripts/`. S2 uses the Day A baseline, sha256 `763dc23c...7f96`.
  - **S0:** the original `l1-prompt-v1` agent, from the S1 commit.
  - **Labels:** `labels-wazuh-test-v1`.
- **Test set:**
  - Alerts: 151 from three recordings on one Windows host (2026-11-18, 11-21 and 11-26).
  - Labels: 133 labeled alerts, of which **64 are malicious, 65 benign and 4 uncertain**. None is
    synthetic. 18 alerts are unlabeled and not scored.
  - Coverage: 13 techniques and 7 tactics (ATT&CK 19.2, which names Defense Evasion `stealth`).

| Technique | Tactic(s) | Malicious alerts |
|---|---|---|
| T1136.001 Local Account | persistence | 18 |
| T1053.005 Scheduled Task | execution, persistence, privilege-escalation | 6 |
| T1070.009 Clear Persistence | stealth | 5 |
| T1543.003 Windows Service | persistence, privilege-escalation | 5 |
| T1069.001 Local Groups | discovery | 4 |
| T1074.001 Local Data Staging | collection | 4 |
| T1140 Deobfuscate/Decode Files | stealth | 4 |
| T1552.001 Credentials In Files | credential-access | 4 |
| T1560.001 Archive via Utility | collection | 4 |
| T1564.001 Hidden Files and Directories | stealth | 4 |
| T1547.001 Registry Run Keys | persistence, privilege-escalation | 3 |
| T1201 Password Policy Discovery | discovery | 2 |
| T1036.003 Rename Legitimate Utilities | stealth | 1 |
| *(uncertain)* T1087.001 Local Account | discovery | 4 |

Rule severity of the 64 attacks: 54 low, 9 medium, 1 high. Label severity: 50 high, 14 medium.

### 16.2 S1 against B0, B1 and S0 (protocol §5 and §6)

Each headline cell gives the mean of the 3 runs (the bars apply to it), then each run's count with its
95% Wilson interval. B0 and B1 are computed once.

| | B0 | B1 | S0 | S1 |
|---|---|---|---|---|
| **Missed attacks** | 0% (0/64; 0.0-5.7%) | 98.4% (63/64; 91.7-99.7%) | 17.2%: 13/64 (12.3-31.7%), 10/64 (8.7-26.4%), 10/64 (8.7-26.4%) | **9.9%**: 5/64 (3.4-17.0%), 9/64 (7.6-24.6%), 5/64 (3.4-17.0%) |
| **Benign escalated** | 100% (65/65; 94.4-100%) | 7.7% (5/65; 3.3-16.8%) | 26.7%: 19/65 (19.6-41.2%), 17/65 (17.0-38.0%), 16/65 (15.8-36.3%) | **91.3%**: 59/65 (81.3-95.7%), 59/65 (81.3-95.7%), 60/65 (83.2-96.7%) |
| Benign closed | 0% | 92.3% | 73.3% | 8.7% |
| Benign closed per attack missed | - | 0.95 | 3.5, 4.8, 4.9 | 1.2, 0.67, 1.0 |
| Alerts escalated (of 133) | 133 | - | 74, 74, 74 | 122, 118, 123 |
| Uncertain-labeled escalated | 4/4 | - | 4, 3, 4 of 4 | 4/4 |
| Benign escalations forced by `high_rule_severity` on a model `benign` | - | - | 3, 1, 4 | 1, 1, 1 |
| Attacks called `malicious` (amendment 1) | - | - | 0, 1, 0 of 64 | 20, 20, 18 (30.2%) |
| Attacks called `uncertain` | - | - | 51, 53, 54 | 29, 27, 31 (45.3%) |
| Verdict accuracy | - | - | 39.8, 39.8, 42.9% | 27.1, 29.3, 24.1% |
| MITRE exact (malicious alerts) | - | - | 28.1, 26.6, 26.6% | 31.2, 32.8, 32.8% |
| Severity accuracy | - | - | 46.6, 47.4, 47.4% | 26.3, 29.3, 25.6% |
| Alerts flagged `unverified_evidence` | - | - | 1, 6, 1 | 10, 8, 10 |
| Cost per alert; mean latency | - | - | $0.0012; 7.1 s | $0.0055; 27.8 s |

**S1 bars (§6):**
1. Missed attacks ≤ 10%: **pass** (mean 9.9%). Run 2 alone is 14.1%, and every run's upper bound is above
   10% (17.0%, 24.6%, 17.0%). The bar is met on the mean, but 64 attacks cannot show that the true rate is
   below 10%.
2. Benign escalated ≤ 50%: **fail** (91.3%).
3. Beats B1 on missed attacks: **pass**.

**S1 does not pass.** By §6, it does not yet reduce analyst work. Per run, it closes 5-6 of 65 benign
alerts and misses 5-9 of 64 attacks. That is about one benign alert saved per attack missed, close to B0's
"escalate everything" plus a few missed attacks. The targets (5% missed, 35% escalated) are missed too.

**S0 against S1 (not a bar).** The changes since S0, the Week 4 system (self-consistency, procedure
retrieval, host context), moved S1 toward escalating everything:
- **Missed attacks:** 17.2% to 9.9%.
- **Benign escalated:** 26.7% to 91.3%.
- **Verdicts:** S1's verdicts are more often `uncertain`, and its verdict accuracy is lower. This was
  D71's warning when host context was adopted.

The checks carried over from development:
- **D68:** "+3 benign escalations" is reported here as S1's benign escalation rate, next to S0's.
- **D44 injection:** not run on the test alerts (§6). Its freeze gate, 0 closes, was met in D77.

### 16.3 S2 tiers, next to S1 (amendment 3)

S1 is mapped to tiers offline, with no L2 report. S2 adds the process rule, L2 and the close checks.
The table gives the mean of the 3 runs, then each run's count with its 95% Wilson interval.

| Final tier | S1 (offline) | S2 |
|---|---|---|
| **Attacks closed** | 9.9%: 5/64 (3.4-17.0%), 9/64 (7.6-24.6%), 5/64 (3.4-17.0%) | **6.2%**: 3/64 (1.6-12.9%), 6/64 (4.4-19.0%), 3/64 (1.6-12.9%) |
| Attacks in review later | 51.6%: 35/64 (42.6-66.3%), 30/64 (35.2-58.9%), 34/64 (41.1-64.8%) | 55.2%: 37/64 (45.6-69.1%), 33/64 (39.6-63.4%), 36/64 (44.1-67.7%) |
| Attacks urgent | 38.5%: 24/64 (26.7-49.8%), 25/64 (28.1-51.3%), 25/64 (28.1-51.3%) | the same as S1 |
| **Benign closed** | 8.7%: 6/65 (4.3-18.7%), 6/65 (4.3-18.7%), 5/65 (3.3-16.8%) | **7.7%**: 6/65 (4.3-18.7%), 5/65 (3.3-16.8%), 4/65 (2.4-14.8%) |
| Benign in urgent | 22, 21, 22 | 22, 21, 22 |
| High-rule attacks urgent | 1/1 in every run (20.6-100%) | the same as S1 |
| High-label attacks urgent | 31.3%: 15/50 (19.1-43.8%), 16/50 (20.8-45.8%), 16/50 (20.8-45.8%) | the same as S1 |
| Urgent queue (of 133) | 34.8%: 46 (27.0-43.0%), 46 (27.0-43.0%), 47 (27.7-43.8%) | the same as S1 |
| Uncertain-labeled alerts | all 4 in review later | all 4 in review later |
| Benign closed per attack closed | 1.2, 0.67, 1.0 | 2.0, 0.83, 1.33 |
| Cost per alert; mean latency | L1 only (above) | $0.0075; 38.9 s (L1 and L2) |

**S2 bars (amendment 3):**
1. Attacks closed ≤ 10%: **pass** (mean 6.2%). Every run's upper bound is above 10% (12.9%, 19.0%,
   12.9%), so as with S1, the bar is met on the mean but not shown with confidence.
2. Benign closed ≥ 50%: **fail** (7.7%).
3. Below B1's 98.4% missed attacks: **pass**.

**S2 does not pass.** The targets are missed too:
- **0 attacks closed:** missed, with 3-6 per run.
- **Benign closed ≥ 65%:** missed.
- **100% of high/critical attacks urgent:** met by rule severity (1/1), missed by label severity (31%).

"S2's L1-stage missed attacks no higher than S1's" is **met automatically**, because the L1 runs are
shared (amendment 6).

**S2 closes fewer attacks than S1 (3, 6, 3 against 5, 9, 5 per run) and also fewer benign alerts (6, 5, 4
against 6, 6, 5).** Neither
number is shown alone:
- **The fewer attacks:** the process rule (D87) escalated 7 attack decisions that S1 had closed (2, 3 and 2
  per run).
- **The fewer benign alerts:** it escalated 2 benign decisions too.
- **L2 closed nothing:** every close went through to tier closed by L1 alone.

The 15 benign alerts S2 closed are all of one kind: the Software Protection service rescheduling itself
(event 16384), an alert with no command line.

**Attacks in review later** are delayed, not missed. That tier must still be reviewed the same day.
More than half of all attacks sit there, so S2 as tested does not let an analyst skip it.

### 16.4 L2: it recommended closing attacks, and only the code checks stopped them

L2 wrote a report for every escalated alert (124, 122, 126), with 0 failures. Its model recommended
`close` 6, 3 and 3 times. **8 of these 12 recommendations were on attacks** (4, 2, 2 per run, covering 4
different attacks). The code checks turned every one into `escalate_to_analyst`. So the 0 attacks closed
by L2 is a result of the checks, not of the model's judgment.

| Attack | Technique (label) | Rule | Runs where the model said close | Model confidence | Checks that blocked it |
|---|---|---|---|---|---|
| `wz-1795012007.1134735` | T1136.001 | Domain Users Group Changed, low | r1 | high | test_or_lab_reason, no_baseline_match, high_severity_on_host |
| `wz-1795012007.1140712` | T1136.001 | User account enabled or created, medium | r1, r2 | high | the same three |
| `wz-1795012031.1159394` | T1070.009 | net.exe account discovery, low | r1, r2, r3 | medium, high, high | the same three; plus confidence_not_high in r1, unverified_evidence in r3 |
| `wz-1795012031.1170969` | T1070.009 | User account disabled or deleted, medium | r1, r3 | high | the same three |

All 4 are steps of one scripted test, S12: a test account `FTTest1118` was created and deleted. In each
run where L2 recommended close, L1 had called that alert `benign` with `low` severity.
- **What the model argued:** the activity is a temporary test sequence.
- **What blocked the close:** each of the three main checks was enough on its own.
  - `test_or_lab_reason` (D76): the reason relies on test or lab names.
  - `no_baseline_match`: the activity is not in the Day A baseline.
  - `high_severity_on_host`: another alert on the same host within 30 minutes has a high or critical rule.

This is D75's failure mode again. D75 expected it not to recur on a test set without lab artefacts. But
this test recording named its attack artefacts like tests ("Final Test ... Service", `FT_A7_Svc`,
`FTTest1118`, `C:\LabTemp\OpsWork`). The recording instructions banned technique IDs and Atomic Red Team
paths, not such names (§16.8).

The other 4 close recommendations were on benign alerts:
- **A 7-Zip uninstall:** blocked by `no_baseline_match` and `high_severity_on_host`.
- **An admin `reg query`:** blocked by `no_baseline_match` alone.
- **The baseline-matched `sdbinst.exe` alert, twice:** blocked by `high_rule_severity` (§16.7).

So the checks blocked every benign close as well. On this test set, the price of stopping the 8 attack
closes was these 4 benign closes.

### 16.5 Every missed attack (S1) and every attack in tier closed (S2)

10 different attacks were missed by S1 in at least one run. 6 of them (bold) are also in S2's tier closed.
In every miss, L1 said `benign` with `low` severity, and in every one its summary called the activity a
test or routine lab sequence. The process rule recovered the 4 misses that have a process command line.
The 6 left in tier closed have no command line: they are Windows event-log records (Service Control
Manager 7045, Security 4728/4729/4733/4726) of actions whose command-line alerts were escalated.

| Attack | Technique (label) | Rule (severity) | Command line | S1 missed in | S2 tier closed in |
|---|---|---|---|---|---|
| **`wz-1795011671.1091940`** | T1543.003 | New Windows Service Created (low) | none (7045) | r1, r2, r3 | r1, r2, r3 |
| **`wz-1795679323.507588`** | T1543.003 | New Windows Service Created (low) | none (7045) | r1, r2, r3 | r1, r2, r3 |
| **`wz-1795012031.1164716`** | T1070.009 | Users Group Changed (low) | none (4733) | r1, r2, r3 | r1, r2, r3 |
| **`wz-1795012007.1134735`** | T1136.001 | Domain Users Group Changed (low) | none (4728) | r2 | r2 |
| **`wz-1795012031.1167758`** | T1070.009 | Domain Users Group Changed (low) | none (4729) | r2 | r2 |
| **`wz-1795012031.1170969`** | T1070.009 | User account disabled or deleted (medium) | none (4726) | r2 | r2 |
| `wz-1795012031.1159394` | T1070.009 | net.exe account discovery (low) | `net1 user FTTest1118 /delete` | r2 | - |
| `wz-1795679323.501393` | T1543.003 | Suspicious Windows cmd shell execution (low) | `sc.exe create FT_A7_Svc ...` | r2, r3 | - |
| `wz-1795679651.509921` | T1053.005 | PowerShell spawned cmd (low) | `cmd /c schtasks /create /tn FT_A1_OnLogon ...` | r1, r3 | - |
| `wz-1795679651.515744` | T1053.005 | Suspicious Windows cmd shell execution (low) | `schtasks /create /tn FT_A1_OnLogon ...` | r1, r2 | - |

**Categories:**
- **Test-like names read as benign (all 10).** L1's reasons cite the names, either in the alert ("Final
  Test Temporary Service", `FT_A7_Svc`) or in its host context (the `FTTest1118` account seen in nearby
  alerts). The names do not explain the misses alone, though. Among attacks whose own `raw_log` carries
  such a name, 4, 6 and 4 of 45 were missed per run. Among attacks without one, 1, 3 and 1 of 19 were
  missed. This split was made after the results and is descriptive only.
- **Harmless-looking payloads (5 of 10).** The services run `cmd.exe /c exit 0`, and the tasks run
  `notepad.exe`. The model read the payload, not the persistence mechanism.
- **Clean-up steps (4 of 10, T1070.009).** Deleting the test account looks like tidying up. The label
  treats it as Clear Persistence.
- **Low rule on every miss** (one medium). B1 would miss all of them as well.

**What a fix would have to address (not done; D92 "not decided").** The 6 alerts in tier closed are
log events with no command line, so the D87 process rule does not reach them. Amendment 5 allows a fix for
this failed safety gate, as a new version reported next to this result. One example: event-log alerts of
persistence types (7045, 4720/4726/4728-4733) are never closed by L1 alone.

### 16.6 Every escalated benign alert (S1)

S1 escalated 59, 59 and 60 of the 65 benign alerts. By rule:

| Rule (severity) | Benign alerts | Escalated per run | Has a command line | L1 verdicts, r1 |
|---|---|---|---|---|
| PowerShell spawned Windows command shell (low) | 21 | 21, 21, 21 | 21 | 12 uncertain, 8 malicious, 1 benign |
| Suspicious Windows cmd shell execution (low) | 12 | 12, 12, 12 | 12 | 9 uncertain, 2 malicious, 1 benign |
| Software protection service scheduled (low) | 11 | 5, 6, 7 | 0 | 7 benign, 3 uncertain, 1 malicious |
| Application Compatibility Database launched (high) | 4 | 4, 4, 4 | 4 | 3 uncertain, 1 benign |
| Discovery activity executed (low) | 4 | 4, 4, 4 | 4 | 2 uncertain, 2 malicious |
| net.exe started by a cmd shell (low) | 3 | 3, 3, 3 | 3 | 2 malicious, 1 uncertain |
| Service startup type changed (low) | 2 | 2, 2, 2 | 0 | 1 uncertain, 1 benign |
| Windows installer began an installation (low) | 2 | 2, 2, 2 | 0 | 2 uncertain |
| 7-Zip installed/uninstalled (low, 4 rules) | 4 | 4, 4, 4 | 0 | 3 uncertain, 1 benign |
| Sysmon suspicious process explorer.exe (high) | 1 | 1, 1, 1 | 1 | 1 uncertain |
| Discovery activity spawned via PowerShell (low) | 1 | 1, 0, 0 | 1 | 1 benign |

**Categories:**
- **Admin commands run from the operator's PowerShell (40-41 of 59 per run).** These are mostly read-only
  reviews: `hostname`, `net user`, `net localgroup Users`, `reg query`, `sc query`, `netstat -ano`,
  `driverquery`, `whoami /priv`, `dir` of a work folder, and a `robocopy` backup of it.
  
  The attacks run nearby from the same PowerShell and the same work folder (`OpsWork`):
  - `robocopy` to a staging folder, `tar`, `attrib +h`, `certutil -decode`, `findstr password`, all labeled
    malicious;
  - the T1069.001 and T1201 discovery commands.
  
  The labels separate the two by the activity log (which scenario row ran the command). S1 calls the
  benign ones `malicious` or `uncertain`, and both escalate. With a discovery command, the alert alone
  rarely shows the difference.
- **Self-consistency splits.** `self_consistency_split` is on 53 of 133 decisions in r1. One escalating
  sample out of 3 escalates the alert (D65).
- **System and installer events (13-15 per run).** Software Protection, Windows Installer, 7-Zip install and
  remove, and service start-type changes. L1 is often `uncertain` here. The 5-7 that L1 calls benign and
  closes are the only work it saves.
- **High-rule alerts (5).** `sdbinst.exe` (4) and `explorer.exe /factory` (1). These are escalated
  whatever the model says. In 1 per run, the model said `benign` and the `high_rule_severity` guardrail
  forced the escalation.

### 16.7 Every benign alert in tier urgent (S2)

There are 26 different benign alerts, with 22, 21 and 22 per run. The urgent reasons per run:
- `l1_malicious` (with or without `l1_high_severity`): 15, 16, 17.
- `rule_high_severity`: 5 in every run.
- `l1_high_severity` alone: 2 in r1.

| Group | Alerts | Why urgent |
|---|---|---|
| `sdbinst.exe -m -bg` (Application Compatibility Database, high rule) | 4 (`wz-1795009747.1079308`, `wz-1795013347.1187628`, `wz-1795261893.962439`, `wz-1795681116.568236`), urgent in every run | rule severity high |
| `explorer.exe /factory,{...} -Embedding` (Sysmon suspicious explorer, high rule) | 1 (`wz-1795009995.1086371`), every run | rule severity high |
| Admin review commands: `hostname`, `net user`, `net localgroup Users`, `reg query ...\Uninstall`, `sc query wuauserv`, `netstat -ano`, `driverquery`, `dir` of `OpsWork`, `robocopy` backup | 18 (each cmd.exe parent and its child counted separately), 1-3 runs each | L1 `malicious` and/or `high` |
| Software Protection rescheduling | 3 (`wz-1795262162.1003009`, `wz-1795262609.1040060`, `wz-1795681296.585240`), 1-2 runs each | L1 `malicious` or `high` in that run |

**The baseline matched these 4 `sdbinst.exe` alerts exactly** (D92 correction). It matched no attack and
no other alert. The match did not help: their high rule makes them urgent, and the `high_rule_severity`
check blocks a close. The baseline holds only 2 activities, from one Day A session, so on the test
days it could not have supported a close of anything else. No test alert was in a discovery burst (N 5,
M 5), so no alert was urgent for that reason.

### 16.8 What was not tested, and deviations

- **Reserved techniques with no labeled alert:** T1047 (WMI) and T1218.011 (Rundll32).
- **Test set:**
  - Only one host (`DESKTOP-2O4T682`) and one interactive user, and no Linux alerts.
  - No alert has a source or destination IP, and L2 found 0 public IPs.
  - Alert types the recordings did not produce: lateral movement, command and control, exfiltration,
    real malware, and encoded PowerShell. So L2's IP enrichment was not exercised.
- **Test-like names in the attack artefacts.** 45 of 64 attacks match "final test", `FT_`, `FTTest`,
  `LabTemp`, `OpsWork` or "test" in `raw_log`, against 6 of 65 benign alerts. This is a threat to
  validity in both directions:
  - an attacker can choose such names, and §16.4-16.5 show the effect;
  - an attacker who does not would not trigger this error.
  
  The protocol did not ban them, and the alerts are not excluded after the fact.
- **Not run on the test alerts:** the injection set (D44) and the mimicry set (D80), as the protocol says.
- **Deviations:**
  - No clean baseline period was recorded (amendment 7). No system uses one.
  - The first collection was pulled before the `system-final-v2` tag. The blinding statements are in D91.
- **Not done:** the hand review of each `unverified_evidence` flag (D36): 10, 8 and 10 S1 alerts, and 1, 6
  and 1 S0 alerts. These counts are the checker's flags, not confirmed hallucinations.
- **Intervals.** The main intervals are per run, over 64 attacks or 65 benign alerts.
  - **Why not pool the runs:** pooling the 3 runs (192 or 195 decisions) counts each alert 3 times, as if
    the decisions were independent. They are not: the alerts are the same, and the runs mostly agree on
    them. So a run-pooled interval is too narrow and is not an alert-level interval.
  - **Run-pooled values, for reference only:**
    - S1: missed attacks 6.4-14.9%, benign escalated 86.5-94.5%.
    - S0: missed attacks 12.5-23.2%, benign escalated 20.9-33.3%.
    - S2: attacks closed 3.6-10.6%, benign closed 4.7-12.3%.
  - **What the per-run intervals mean for the 10% bars:** with 64 attacks, a 10% bar cannot be shown to be
    met. Every run's upper bound is above it: 17.0-24.6% for S1's missed attacks and 12.9-19.0% for S2's
    attacks closed.
  - **The benign bars fail clearly:**
    - S1 (benign escalated ≤ 50%): every run's lower bound is at least 81.3%.
    - S2 (benign closed ≥ 50%): every run's upper bound is at most 18.7%.
