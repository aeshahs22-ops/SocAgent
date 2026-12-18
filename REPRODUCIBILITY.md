# Reproducing the paper's results

This repository is a release copy of a private development repository. It holds the code exactly
as it was frozen for the final test, the frozen labels, and the per-alert results of every run
reported in the paper. This file says which run produced each result, how it was made, and what
you can check with this repository alone.

## Provenance

- The code is the state of the development repository at commit `e9de93d`.
- The systems tested in the final test were frozen as tags in that repository:
  - **S1** = `system-final-v1` (`c2637da`), run from commit `0f86c08`;
  - **S2** = `system-final-v2` (`2156e6d`), run from commit `232732f`, which has the same `src/`,
    `config/` and `scripts/`.
- The `commit` field in each `eval/results/<run>/config.json` refers to the development repository.
  Those commits are not part of this release, which has a single commit.
- The labels were frozen under git tags before the runs. The same tags are recreated in this
  repository on identical file content:

| Labels file | Tag | Rows | SHA-256 (as stored) | Used by |
|---|---|---|---|---|
| `eval/labels_wazuh_final_test.csv` | `labels-wazuh-test-v1` | 133 | `dbec5806...e5272` | final test |
| `eval/labels_v2.csv` | `labels-v2` | 153 | `490f094a...c8dbd` | Table X, retrieval |
| `eval/labels_wazuh.csv` | `labels-wazuh-v1` | 40 | `0e222636...00763` | development session 1, retrieval |

Every run's `config.json` records the SHA-256 of the labels file it used, and `evaluate.py` refuses
a labels file with a different hash. These files are stored byte for byte (`.gitattributes`), so
the hashes match on Windows, macOS and Linux. Do not edit them or convert their line endings.

## What you can check, and with what

| Level | What | Needs |
|---|---|---|
| 1 | Rescore every L1 result from the published per-alert decisions | this repository |
| 2 | Rescore the S2 tiers and L2 results; run `scripts/verify_test_results.py` | the test data package |
| 3 | Re-run the agents | the test data package, an OpenAI API key, the ATT&CK index |

The **test data package** (raw lab alerts, the Day A baseline `day_a.json`, and the full
`decisions.jsonl` / `reports.jsonl` files, which quote raw event values) is not published. It is
available from the authors on request.

Level 3 does not give identical decisions. The model is called at temperature 0, but its output still
varies between calls. That is why the final test reports three runs per system with a 95% Wilson
interval for each run.

## Final test (`reports/error_analysis.md` §16, `reports/test_protocol.md`)

151 alerts from three recordings on one isolated Windows host. 133 are labeled: 64 malicious,
65 benign, 4 uncertain.

| System | Runs | Level 1 command |
|---|---|---|
| S0: `l1-prompt-v1`, 1 sample, no host context, no procedures | `test_s0_r1`-`r3` | `python scripts/evaluate.py test_s0_r1 test_s0_r2 test_s0_r3 --labels eval/labels_wazuh_final_test.csv` |
| S1: final L1 (host context, procedures, 3 samples) | `test_s1_r1`-`r3` | `python scripts/evaluate.py test_s1_r1 test_s1_r2 test_s1_r3 --labels eval/labels_wazuh_final_test.csv` |
| B0 (escalate everything), B1 (rule severity) | computed | in `eval/results/test_tiers_s1/` and `test_verify/` |
| S2: S1 + process rule + L2 with close checks | `test_s1_r1`-`r3_pr`, `l2_test_s2_r1`-`r3`, `test_tiers_s2` | level 2 (see below) |
| Independent recomputation of every number | `test_verify` | level 2: `python scripts/verify_test_results.py` |

`evaluate.py` rewrites `metrics.json` and `errors.csv` in the run folder. The rescored values
equal the published ones.

How the runs were made (level 3; `<L>` = `--labels eval/labels_wazuh_final_test.csv
--labels-tag labels-wazuh-test-v1 --unified data/unified/final_test_v1`; N = 1, 2, 3):

```bash
# S1 and S0
python scripts/run_pipeline.py --run-name test_s1_rN <L>
python scripts/run_pipeline.py --run-name test_s0_rN <L> --samples 1 --host-context off --no-procedures
# S2
python scripts/build_baseline.py --name day_a --dataset day_a_dev_v1 --unified data/unified/day_a_dev_v1
python scripts/apply_process_rule.py --source-run test_s1_rN --labels eval/labels_wazuh_final_test.csv \
    --unified data/unified/final_test_v1 --run-name test_s1_rN_pr
python scripts/run_l2.py --run-name l2_test_s2_rN --l1-run test_s1_rN_pr <L> \
    --baseline data/index/baseline/day_a.json \
    --baseline-sha256 763dc23ca5c347f60e1a9d904f8ff5fdad25412b6f1f0cbd07703399421f7f96 \
    --min-count 3 --min-hours 3 --close-window-minutes 30 --burst-n 5 --burst-minutes 5
# Tiers
python scripts/evaluate_tiers.py --name test_tiers_s1 --runs test_s1_r1 test_s1_r2 test_s1_r3 \
    --labels eval/labels_wazuh_final_test.csv --unified data/unified/final_test_v1 --burst-n 5 --burst-minutes 5
python scripts/evaluate_tiers.py --name test_tiers_s2 \
    --runs test_s1_r1_pr:l2_test_s2_r1 test_s1_r2_pr:l2_test_s2_r2 test_s1_r3_pr:l2_test_s2_r3 \
    --labels eval/labels_wazuh_final_test.csv --unified data/unified/final_test_v1 --burst-n 5 --burst-minutes 5 \
    --baseline data/index/baseline/day_a.json --bars test
```

Before any run, build the indexes: `python scripts/download_attack.py`, `python -m src.rag.build_index`,
`python -m src.rag.procedures`. The runners need a clean git tree and the labels tag.

Each run's exact settings (model, prices, prompt version and hash, retrieval settings, ATT&CK
version and bundle hash, labels hash) are in its `config.json`.

## Development results

These come from development sets, not the final test. Their runs are included as per-alert
results without raw event values.

| Paper | Runs in `eval/results/` | Level 1 |
|---|---|---|
| Table VIII: prompt injection | `inj_baseline`, `inj_defended`, `inj_context`, `inj_context_s1`(`_pr`), `inj_context_names`(`_pr`), `l2_v21_inj_context_s1`, `l2_v21_inj_names`, `inj_tiers_v21`, `inj_names_tiers_v21`; payloads in `eval/injection/` | read only (the base alerts and their labels are not in this release) |
| Table VIII: baseline mimicry | `l1_mimicry_s1s20`(`_pr`), `l2_v21_mimicry_s1s20`, `mimicry_s1s20_tiers_v20`, `mimicry_s1s20_tiers_v21`, `l1_mimicry_dayb`(`_pr`), `l2_v21_mimicry_dayb`, `mimicry_dayb_tiers_v21` | read only |
| Table X: L1 ablations on the public-log set | `l1_v3_labels_v2`, `l1_v4_labels_v2` (top_k 10), `l1_v3_labels_v2_burst`, `l1_sc3_labels_v2`, `l1_sc3_proc_labels_v2`, `l1_ctx_labels_v2` | `python scripts/evaluate.py <run> --labels eval/labels_v2.csv` |
| Retrieval hit@5 | `retrieval_v2_faiss`, `retrieval_v2_bm25`, `retrieval_v2_hybrid`, `retrieval_v3_hybrid_procedures`, `retrieval_wz_hybrid`, `retrieval_wz_hybrid_procedures` (per-alert ranks in `per_alert.csv`, summary in `<run>.txt`) | read only |
| Development session 1 (Wazuh S1-S20) | `wazuh_v2`, `wazuh_v2_r2`, `wazuh_sc3`, `wazuh_sc3_proc`, `wazuh_ctx` | `python scripts/evaluate.py <run> --labels eval/labels_wazuh.csv` |
| Day B, S2 | `dayb_l1_r1`-`r3_pr`, `l2_dayb_v21_r1`-`r3`, `dayb_tiers_v21` | read only |

The public-log set (`labels_v2.csv`) was built from Security-Datasets and EVTX-ATTACK-SAMPLES alerts
detected with Sigma rules and Chainsaw, plus 12 synthetic benign alerts. The scripts that rebuild
those alerts are not part of this release. The scenario log of development session 1 is
`lab/scenario_log.csv`.

## Checks done on this release

- `pytest`: 546 passed, 1 skipped (it needs the ATT&CK index).
- `evaluate.py` on the 17 rescorable runs above, in clones made with Windows, macOS and Linux
  line-ending settings: every published metric reproduced. The only exception is the
  hallucination-review counts of `l1_v3_labels_v2`, which come from a later manual review.
