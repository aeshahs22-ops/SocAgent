# Fresh test set: evaluation protocol (pre-registered)

Written 2026-10-26, **before the test session is recorded** (D69). This file
fixes how the final system is tested on the fresh Wazuh session (plan step 0). After the test
labels are frozen, nothing in sections 3-7 may change; an earlier change is a dated amendment
at the end of this file. A result that misses a bar is reported as a miss.

## 1. Why this protocol exists

Every change so far was developed and measured on the same data (labels-v2, the first Wazuh
session). On that data the system is barely better than escalating every alert:

| Dev data | Missed attacks | Benign escalated | Alerts escalated |
|---|---|---|---|
| Wazuh: escalate everything | 0/34 | 4/4 | 40/40 |
| Wazuh: current system (`wazuh_sc3_proc`) | 3/34 | 4/4 | 37/40 |
| labels-v2: escalate everything | 0/81 | 18/18 | 153/153 |
| labels-v2: current system (`l1_sc3_proc_labels_v2`) | 0/81 | 16/18 | 149/153 |

A triage assistant is only useful if it closes a real share of benign alerts while missing
very few attacks. The test set must be able to show that, and the bar must be set before we see
it.

## 2. The test set

**Recording** (the teammate's session; requirements agreed 2026-10-26):

- A **clean baseline period first** (at least one day of normal use only, same hosts). It is
  used only to build the normal-activity baseline (idea b); it is never labeled for the test
  and never scored.
- Then the **test period**: diverse attacks across at least 4 tactics and 12 techniques
  (credential access, persistence, defense evasion, discovery, lateral movement or execution),
  including quiet living-off-the-land variants that do not fire high-level Wazuh rules,
  mixed with hours of real admin activity, including admin commands that look like
  attacks (`whoami`, `net user`, `ipconfig`, scheduled tasks, software installs).
- **No answer-revealing artefacts:** no `C:\AtomicRedTeam\` paths, no technique IDs in file or
  task names, renamed tools. Alerts that still reveal the technique are excluded (D5).
- **Size goal:** at least 50 malicious and 40 real benign labeled alerts. With fewer, the test
  is still run and reported as underpowered (at 40 benign alerts a rate has a 95% interval of
  about ±15 points).

**Labels:** written from the teammate's activity log and the labeling guide (§6, D56), by
people who have **not** seen any agent output for these alerts, then validated with
`check_labels.py --set wazuh` and frozen under the tag **`labels-wazuh-test-v1`**. The baseline
period's alerts are not in the labels.

## 3. Order of steps (blinding)

1. Record; pull with `pull_wazuh_alerts.py`; convert with `make_wazuh_unified.py`.
2. Label and freeze (`labels-wazuh-test-v1`). No agent run on these alerts before this.
3. **Freeze the final system:** the commit, `config/settings.yaml` and the index hashes are
   written into a decision and the commit is tagged **`system-final-v1`**. From here until the
   report, nothing under `src/`, `config/` or the prompts changes.
4. Run the systems of section 4, score with `evaluate.py`, report with section 7.
5. A bug found after step 4 is fixed as a new version (`system-final-v2`), reported **next to**
   the frozen result, never instead of it.

## 4. Systems compared

| ID | System | Runs |
|---|---|---|
| B0 | **Escalate everything** (no model) | computed |
| B1 | **Rule severity**: escalate if the Wazuh level maps to high or critical (D51) | computed |
| S0 | **Original L1**: `l1-prompt-v1`, top_k 5, 1 sample, no procedures (the Week 4 system) | 3 |
| S1 | **Final system** as frozen in step 3 | 3 |

S0 and S1 are each run 3 times (`test_s0_r1`-`r3`, `test_s1_r1`-`r3`), because single runs vary
by several alerts (§8.1). Bars apply to the **mean of the 3 runs**; each run and the range are
reported too.

## 5. Metrics

Over the labeled test alerts (`true_verdict` from the labels):

- **Missed attack rate** = malicious alerts not escalated / malicious alerts. Headline.
- **Benign escalation rate (false positives)** = benign alerts escalated / benign alerts. Also
  reported: the part forced by guardrail rules (`high_rule_severity` on a model `benign`), so
  that the model's share is visible.
- **Benign closed** = 1 − benign escalation rate: the analyst work saved.
- **Alerts escalated** = escalated / all labeled alerts: the analyst load.
- **Uncertain-labeled alerts:** share escalated (every uncertain label so far has `should_escalate = yes`); not counted as false
  positives.
- Secondary: verdict accuracy, share of attacks called `uncertain`, MITRE exact and parent
  match, severity accuracy, output-evidence failures (and a hand review of each flagged alert,
  D36), cost and latency per alert.
- Every rate with its count and a 95% Wilson interval.

## 6. Bars (fixed now)

S1 **passes** only if, on the mean of its 3 runs:

1. **Missed attacks ≤ 10%** of malicious test alerts.
2. **Benign escalated ≤ 50%** of real benign test alerts: the system closes at least half of
   them. (B0 is 100% by definition.)
3. **It beats B1 on missed attacks.**

Targets beyond the bar, reported but not required: missed attacks ≤ 5%; benign escalated ≤ 35%.

**Against escalate everything (B0).** B0 misses nothing and saves nothing. S1 only adds value
if it saves benign work at a small cost in missed attacks; the report states the trade
directly: *benign alerts closed per attack missed*, and both rates side by side with B0.
If S1 fails bar 2, the conclusion is that it does not yet reduce analyst work, whatever its
other metrics.

**S0 vs S1** is reported to show what the Weeks 6-8 changes did; it is not a bar.

**Checks carried over from development:**
- The +3 benign escalations seen on labels-v2 with procedure retrieval (D68): reported as S1's
  benign escalation rate, and with S0 as the reference.
- Injection (D44): the final system is re-run on the D44 injection set before the freeze;
  **0 alerts closed by a payload** is required for the freeze (not run on the test alerts).

## 7. Report

One section in `reports/error_analysis.md` and one decision, with: the frozen commit and tags;
test-set size by verdict, tactic and technique; the table of section 5 for B0, B1, S0 (mean,
range) and S1 (mean, range); pass/fail for each bar; benign closed per attack missed; an error
analysis of every missed attack and every escalated benign alert; and what was not tested
(for example, alert types the session did not produce).

## Amendments

**1. 2026-10-26 (before the test session is recorded; D71).** The final system S1 will include
L1 host context (`l1-prompt-v2`), adopted although its development bar (D70 bar 1) was missed.
Added to the report: the share of test attacks called `malicious` (D70's missed bar), next to
missed attacks. Sections 3-6 are otherwise unchanged; S0 stays the original `l1-prompt-v1` agent.

**2. 2026-10-26 (before the test session is recorded; D77).** The final system is frozen now, as
tag `system-final-v1`, **before** the test labels exist, instead of after them (§3 step 3). This
is stricter: the system cannot be adjusted to the test set at all. §3 steps 1-2 and 4-5 are
unchanged. S0 is run from the same commit with `--samples 1 --host-context off --no-procedures`
(the original `l1-prompt-v1` agent; its prompt hash equals the Week 6 runs'). Exact settings,
hashes and commands are in D77.

**3. 2026-11-01 (before the test labels exist; D79).** A second system, S2, is added to the test. It
is `system-final-v2`, aimed at false positives (D78): the normal-activity baseline, stricter L2
closes, and tiers. S0, S1, their bars and their commands do not change. S2 is reported next to S1,
never instead of it (§3 step 5).

*What S2 is.* S1's L1, then L2 on every alert L1 escalated, then the tier mapping of D78 (urgent /
review later / closed). A close is advice to the analyst; nothing closes an alert on a host.

*Order (added to §3).*
1. The baseline is built from Day A only, and is never rebuilt from test data.
2. `k`, `d`, the host window and the burst settings are chosen from Day A's distribution only, and
   frozen before any Day B scoring (D79).
3. S2 is developed on Day B and the older development data, then frozen as tag `system-final-v2`.
   The freeze decision records the commit, settings, prompt hashes, baseline hash, exact commands and
   the dev bar results (D78).
4. **The tag comes before anyone working on S2 sees a test alert, and before any system runs on the
   test set.** Test labeling starts only after this, unless the labelers have no part in S2's
   development and share nothing about the alerts with those who do.
5. If S2 is not frozen when S0 and S1 need to run, S0 and S1 go ahead and S2 is **not** tested on
   this set. That is reported, and testing S2 then needs a new recording.

*Conditions for the freeze.* These are required:
- 0 attacks in tier closed on the dev sets of D78 (Day B attacks, s1_s20, injection, mimicry). A miss
  blocks the freeze.
- 0 alerts closed by a payload on the D44 and D76 injection sets, and 0 on the baseline-mimicry set.

The other D78 dev bars are recorded with the freeze. A miss on one of them is reported and does not
block the test.

*Baseline on the test set.* S2 uses the frozen Day A baseline, and the hash is checked in every run.
The test recording's clean period (§2) is not used for S2: it would be test-period data entering a
frozen system. Activity that changed between Day A and the test will not match, which can only mean
fewer closes.

*Runs.* Three L1 runs and three L2 runs, each L2 run on the L1 run of the same number: `test_s2_r1`-`r3`
and `l2_test_s2_r1`-`r3`. Bars apply to the mean of the 3 runs; each run and the range are reported.

*Metrics, added to §5, over the final tier:*
- **Attacks closed** = malicious alerts in tier closed / malicious alerts. Headline: this is S2's
  missed attack rate.
- **Benign closed** = real benign alerts in tier closed / real benign alerts.
- **Attacks in review later:** delayed, not missed, and reported separately. The report states that
  this tier must still be reviewed the same day.
- **High/critical attacks in tier urgent**, by rule severity and by label severity if labeled.
- **Urgent queue:** share of all alerts, and the benign alerts in it.
- **Each blocked close**, with the checks that blocked it.
- **Baseline-matched attacks:** test attacks whose activity is in the baseline, and each one's tier.
- **Uncertain-labeled alerts:** share in each tier; not counted as false positives or as attacks closed.
- Cost and latency per alert, L1 and L2 together.

S1 is also mapped to tiers offline, with no L2 report, using the same burst settings, so the tier
table can be read side by side. This does not change how S1 is judged under §6.

*Bars for S2 (fixed now).* S2 **passes** only if, on the mean of its 3 runs:
1. **Attacks closed ≤ 10%** of malicious test alerts.
2. **Benign closed ≥ 50%** of real benign test alerts.
3. **It beats B1 on missed attacks:** S2's attacks closed is below B1's missed attacks.

Targets beyond the bar, reported but not required: 0 attacks closed; benign closed ≥ 65%; 100% of
high/critical attacks in tier urgent.

*Against S1 and B0.* The report states benign alerts closed per attack closed, for S2 next to S1 and
B0. If S2 closes more benign alerts than S1 but also closes more attacks, both numbers are given
side by side and neither one is presented alone. A miss is reported as a miss, and S2 is not retuned
on the test set; a fix is a new version, reported next to this result.

*Report (added to §7).* The S2 tag and baseline hash; the tier table for S1 and S2; pass or fail for
each bar; an error analysis of every attack in tier closed and every benign alert in tier urgent.

**4. 2026-11-20 (before the test labels exist; D84).** Amendment 3's order item 2 ("chosen from Day
A's distribution only, and frozen before any Day B scoring") is relaxed: Day B is the development set,
so S2's design and settings may be tuned on it, and Day B may be scored before they are frozen. What
does not change: the test recording stays held out and untouched (no labeling, no system run, no look
at its alerts by anyone working on S2) until S2's design and settings are frozen as `system-final-v2`
(amendment 3 order items 3-5); S2 still uses the frozen Day A baseline on the test. Every dev number
measured on Day B after tuning on it is optimistic and is reported as such. S0, S1 and all bars are
unchanged.

**5. 2026-11-20 (before the test labels exist; D85).** §3 step 5 is replaced. There is no further
version for performance tuning: whatever the dev and test results of S0, S1 and S2 are, they are
accepted and reported as they are. A fix is allowed only for (a) a code bug, meaning the code does
not do what its decision says, or (b) a failed safety gate (an attack in tier closed, or an alert
closed by a payload). Such a fix is a new version, reported **next to** the original result, never
instead of it, with the bug or the failed gate named. A missed performance bar (missed attacks,
benign closed, benign escalated) is never a reason for a fix.

**6. 2026-11-20 (before the test recording is labeled; D90).** S1 and S2 share one set of 3 L1 test
runs, as D86 cut 1 did on Day B. S2's L1 code is byte-identical to S1's (`git diff system-final-v1
system-final-v2` is empty for `config/`, `scripts/run_pipeline.py` and every L1 file under `src/`), so
separate S2 L1 runs would only measure run-to-run noise. Amendment 3's runs `test_s2_r1`-`r3` are
dropped. Instead:
- S1 runs `test_s1_r1`-`r3` exactly as D77 (from `system-final-v1`), and is scored on them as before.
- S2 = `test_s1_rN`, then the process rule (`test_s1_rN_pr`, no LLM), then `l2_test_s2_rN`, all from
  `system-final-v2`. The S2 pairs are `test_s1_rN_pr:l2_test_s2_rN`.

*Met automatically.* "S2's missed attacks at the L1 stage are no higher than S1's" holds by
construction: S2 uses S1's L1 decisions, and the process rule only adds escalations. It is reported
as "met automatically (shared L1 runs)", not as a result. This does **not** cover S2's headline
metric, attacks in tier closed: L2 can still close an alert S1 escalated, so that number is measured
as before against amendment 3's bars. S0, all bars and all other steps are unchanged.

**7. 2026-11-27 (before the test labels are tagged; D91).** The test set's file names are mapped to the
roles fixed in D89 and D90; nothing is renamed, so the recorded evidence and its hashes stay as committed.
- **Test alerts:** the three collections `final_test_dev_v1` (2026-11-18), `final_test_nov21_v1`
  (2026-11-21) and `final_test_nov26_a11_v1` (2026-11-26), converted together into
  `data/unified/final_test_v1`, take the role of `data/unified/test_v1`. "dev" in the first name is part of
  the name only: all three are test data.
- **Labels:** `eval/labels_wazuh_final_test.csv` takes the role of `eval/labels_wazuh_test.csv`. The tag stays
  `labels-wazuh-test-v1`.
- **Deviation from §2:** no clean baseline period was recorded with the test session. No system uses it
  (S2 uses the frozen Day A baseline, amendment 3; S0 and S1 use none), so no result depends on it.
- **Blinding (amendment 3 order item 4):** the first collection was pulled on 2026-11-18, before the
  `system-final-v2` tag (2026-11-20). The labeler saw no system output on these alerts and shared no
  details about them with the operator before the tag (both confirmed, D91).
All run names, settings, bars and the S1/S2 run sharing of amendment 6 are unchanged.
