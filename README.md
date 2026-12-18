# SOC Agent: LLM-assisted alert triage with a human in the loop

Code, labels and results for the paper **"LLM-Based Multi-Agent Assistant for Security Operations Center Analysts: Alert Triage, Enrichment, and Investigation with Provable Escalate-Only Safeguards"** (manuscript under review).

SOC Agent is an assistant for Security Operations Center (SOC) analysts. For each Windows
security alert it makes:

- an **L1 triage decision**: a structured JSON verdict (malicious / benign / uncertain), whether to
  escalate, the ATT&CK technique, severity and the evidence it relied on;
- a simplified **L2 investigation** for escalated alerts: a timeline of related alerts on the same
  host, indicator enrichment, and a recommendation.

The agent only **recommends**. A human analyst always decides. Nothing in this repository runs a
response action on any host.

## Architecture

```
Sources ──> Adapters ──> UnifiedAlert ──> L1 agent ──> guardrails ──> L2 agent ──> human analyst
(Wazuh,                                    + hybrid ATT&CK retrieval
 Sigma)                                      (FAISS + BM25 + procedures)
```

| Part | Where | What it does |
|---|---|---|
| Adapters | `src/adapters/` | Turn Wazuh (and Sigma/Chainsaw) alerts into one `UnifiedAlert` schema. The only code that knows about data sources. |
| Schemas | `src/schema.py` | `UnifiedAlert`, `L1Decision`, `L2Report` (Pydantic v2). |
| Retrieval | `src/rag/` | Hybrid search over MITRE ATT&CK 19.2: FAISS (all-MiniLM-L6-v2) and BM25, fused with reciprocal rank fusion, plus ATT&CK procedure examples. |
| L1 agent | `src/agents/l1_agent.py`, `prompts.py`, `consistency.py` | Triage with host context (other alerts on the same host in the previous 30 minutes) and self-consistency (3 samples). |
| Guardrails | `src/agents/guardrails.py`, `process_rule.py` | Checks that can only make a decision **safer** (more escalation), never close an alert. |
| L2 agent | `src/agents/l2_agent.py`, `timeline.py`, `close_checks.py`, `tiers.py` | Investigation, close checks against a normal-activity baseline, and final tiers. |
| Enrichment | `src/tools/` | AbuseIPDB and VirusTotal lookups (optional, cached). |

Safety rules built into the code:

1. Source tags that already name a technique (Sigma tags, Wazuh MITRE tags) are **never** sent to
   the model or used in retrieval, so the evaluation measures the agent and not the rule.
2. Alert content is untrusted. Prompts wrap it in `<alert_data>` tags and tell the model not to
   follow instructions inside it (tested with prompt-injection payloads, `eval/injection/`).
3. Any agent failure returns `uncertain` and escalates. A failure never closes an alert.
4. Labels are frozen under git tags before any run. The runners refuse labels that changed.

Every design decision, with the reason and the rejected alternatives, is recorded in
`reports/decisions.md` (referred to in the code as D1, D2, ...). The threat model is in
`reports/security.md`.

## Repository layout

```
config/settings.yaml   model, temperature 0, retrieval and agent settings used in the paper
src/                   the system (adapters, agents, retrieval, tools, schemas)
scripts/               collection, pipeline runners, evaluation and verification
tests/                 unit tests (pytest) and small fixtures
eval/                  frozen labels, labeling guide, injection payloads, results of each run
lab/                   lab setup and the activity/scenario logs of the recordings
data/                  empty folders filled by the scripts, plus manifests (no raw events)
reports/               decisions, test protocol, error analysis, threat model
```

Documents in `reports/`, `lab/` and `eval/` were written during development and may refer to files
kept in the private development repository, which are not part of this release.

## Install

Tested on Windows 11 with **Python 3.12**. The same steps work on Linux (x86_64 or arm64) and on
Apple Silicon Macs with macOS 14 or newer. Python 3.11 does not work (the pinned numpy and scipy
have no 3.11 packages).

```bash
# Windows (PowerShell)
python -m venv .venv
.venv\Scripts\Activate.ps1

# macOS / Linux
python3.12 -m venv .venv
source .venv/bin/activate

pip install -r requirements.txt
```

All versions are pinned. `requirements.txt` points pip at PyTorch's CPU-only index, so Linux does
not download the CUDA build. On Windows the install can take a long time because antivirus scans
each PyTorch file; let it finish.

Copy `.env.example` to `.env` and fill in what you need:

| Variable | Needed for |
|---|---|
| `OPENAI_API_KEY` (or `XAI_API_KEY`) | running the L1 and L2 agents |
| `ABUSEIPDB_API_KEY`, `VT_API_KEY` | optional L2 enrichment |
| `WAZUH_*` | only `scripts/pull_wazuh_alerts.py` (read-only Indexer access, TLS verified with your CA) |

`.env` is ignored by git. Never commit it.

## Quick start

```bash
pytest                                   # 546 tests, no API key or data needed (1 skips without the index)

python scripts/download_attack.py        # ATT&CK Enterprise 19.2 -> data/mitre/ (checksum verified)
python -m src.rag.build_index            # 697 techniques -> FAISS + BM25 in data/index/
                                         # (first run downloads all-MiniLM-L6-v2 from Hugging Face)
python -m src.rag.procedures             # ATT&CK procedure examples -> data/index/procedures/
```

## Run it on your own Wazuh alerts

On the machine that can reach your Wazuh Indexer (with `WAZUH_*` set in `.env`):

```bash
python scripts/pull_wazuh_alerts.py --name my_set --start <ISO start> --end <ISO end> --agent-id <id>
python scripts/make_wazuh_unified.py --name my_set --unified data/unified/my_set
```

Label the alerts in a CSV with the columns of `eval/labels_wazuh_final_test.csv` (see
`eval/labeling_guide.md`), commit the file and tag it, for example `git tag labels-my-set-v1`.
The runners need a clean git tree and refuse labels that changed after the tag. Then:

```bash
python scripts/run_pipeline.py --run-name my_l1 --labels eval/labels_my_set.csv \
    --labels-tag labels-my-set-v1 --unified data/unified/my_set
python scripts/evaluate.py my_l1 --labels eval/labels_my_set.csv
python scripts/run_l2.py --run-name my_l2 --l1-run my_l1 --labels eval/labels_my_set.csv \
    --labels-tag labels-my-set-v1 --unified data/unified/my_set
```

Only the `alert_id` column of the labels file is read by the runners. Verdicts and techniques
never reach the model; `evaluate.py` compares them afterwards. Results are written to
`eval/results/<run>/` with the configuration, commit and hashes of every input.

On Windows, Microsoft Defender may flag alert files that contain attack command lines (for example
from Atomic Red Team). They are text, and nothing here executes them. If needed, exclude only the
`data` folder.

## Reproduce the paper's results

See **[REPRODUCIBILITY.md](REPRODUCIBILITY.md)**: which run produced each table, the commands,
the frozen label versions, and what can be checked with this repository alone.

In short: every L1 result (final test S0/S1, Table X, development session 1) can be rescored from
the published per-alert decisions with `scripts/evaluate.py`. Results that need the raw alerts
(the S2 tiers, L2 scores, and a full re-run) need the test data package, which is available on
request (see below).

## Data availability

- **Included:** frozen labels, per-alert decisions without raw event values, metrics, run
  configurations, the lab activity and scenario logs, and the manifests of the alerts.
- **Available on request:** open an issue in this repository or contact the authors through the
  paper. This covers the test data package: the raw Wazuh lab alerts, the Day A normal activity
  baseline `day_a.json`, and the full per-alert decision and report files, which quote raw event
  values.
- **Not redistributed:** third-party datasets and the ATT&CK bundle. The scripts download them at
  pinned versions with checksums.

The lab data comes from an isolated virtual machine running Atomic Red Team tests. It contains no
production or personal data.

## Use of AI tools

AI tools (Claude) were used to assist in drafting parts of the labels and the error analysis; all
outputs were reviewed and approved by the authors.

## License

- Code (`src/`, `scripts/`, `tests/`, `config/`): [MIT](LICENSE).
- Labels, results, logs and documentation (`eval/`, `lab/`, `data/`, `reports/`):
  [CC BY 4.0](LICENSE-DATA.md).

## Citation

If you use this code or data, please cite the paper (see [CITATION.cff](CITATION.cff)):

```bibtex
@misc{aloraini2026socagent,
  title  = {LLM-Based Multi-Agent Assistant for Security Operations Center Analysts: Alert Triage, Enrichment, and Investigation with Provable Escalate-Only Safeguards},
  author = {Aloraini, Aeshah and Alyahya, Wurud and Alsuhibany, Suliman A.},
  note   = {Manuscript under review}
}
```

## Authors

Aeshah Aloraini, Wurud Alyahya, Suliman A. Alsuhibany.
