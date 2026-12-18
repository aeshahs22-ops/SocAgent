"""Self-consistency for L1: triage an alert N times and combine the decisions (D65).

Usage (the batch runner does this with --samples 3):
    result = triage_consistent(alert, retriever, llm, attack_names, settings, samples=3)

Each sample is a full, unchanged triage() call: retrieval, LLM, guardrails. Temperature 0 does
not make the model's answer stable (15 of 40 Wazuh alerts changed between two identical runs,
§8.1), so the samples can differ. They are combined like this:

- escalate: True if ANY sample escalated. A failed sample is uncertain + escalate (D19), so
  one failure escalates the alert. This can only make the decision safer (rule 3).
- verdict: the majority (more than half of the samples); with no majority, "uncertain".
- severity: the majority; with no majority, the highest severity among the samples.
- everything else (summary, evidence, technique, confidence, advice) comes from one sample,
  the first that agrees with the combined verdict and severity (else verdict only, else the
  first sample), chosen among the samples that answered when any did (D73: before, a failed
  sample's "Agent failure" text could be kept). Its evidence was already checked by its own
  guardrails.
- guardrail_flags: the chosen sample's flags, plus the flags of the other samples that are
  about the alert or the escalation (e.g. high_rule_severity, not_benign, agent_failure), plus
  self_consistency_split when the samples did not all agree on verdict and escalate. Flags
  about one sample's own output (SAMPLE_OUTPUT_FLAGS: its evidence and technique) come from the
  chosen sample only, because only its output is kept (D66: before, the union made the
  hallucination flag count samples whose text was thrown away).
- if the combined decision escalates and the chosen sample's advice is "close", the advice
  becomes "escalate_to_l2" and close_on_escalated is flagged (as guardrail 7).

The result's calls are all calls of all samples, so tokens and cost are counted in full.
error is set only when every sample failed (then the alert is an agent failure as before).
"""
from collections import Counter

from src.agents.l1_agent import TriageResult, triage

SEVERITY_ORDER = ["low", "medium", "high", "critical"]
SPLIT_FLAG = "self_consistency_split"
SAMPLE_OUTPUT_FLAGS = {"unverified_evidence", "invalid_technique", "technique_not_retrieved", "close_on_escalated"}


def majority(values):
    """The value held by more than half of values, else None."""
    value, count = Counter(values).most_common(1)[0]
    return value if count * 2 > len(values) else None


def combine(results):
    """One TriageResult from several samples of the same alert (see the module docstring)."""
    decisions = [r.decision for r in results]
    escalate = any(d.escalate for d in decisions)
    verdict = majority([d.verdict for d in decisions]) or "uncertain"
    severity = (majority([d.severity for d in decisions])
                or max((d.severity for d in decisions), key=SEVERITY_ORDER.index))

    # the text comes from a sample that answered, if any did (D73): a failed sample has no claims
    answered = [r for r in results if r.error is None] or results
    chosen = (next((r for r in answered if r.decision.verdict == verdict and r.decision.severity == severity), None)
              or next((r for r in answered if r.decision.verdict == verdict), None)
              or answered[0])
    flags = list(chosen.decision.guardrail_flags)
    for d in decisions:
        flags += [f for f in d.guardrail_flags if f not in flags and f not in SAMPLE_OUTPUT_FLAGS]
    if len({(d.verdict, d.escalate) for d in decisions}) > 1:
        flags.append(SPLIT_FLAG)

    update = {"escalate": escalate, "verdict": verdict, "severity": severity}
    if escalate and not chosen.decision.escalate:
        note = f"self-consistency: {sum(d.escalate for d in decisions)} of {len(decisions)} samples escalated"
        reason = chosen.decision.escalation_reason
        update["escalation_reason"] = f"{reason} ({note})" if reason else note
    if escalate and chosen.decision.recommended_action == "close":
        update["recommended_action"] = "escalate_to_l2"
        if "close_on_escalated" not in flags:
            flags.append("close_on_escalated")
    update["guardrail_flags"] = flags
    decision = chosen.decision.model_copy(update=update)

    ok = [r for r in results if r.error is None]
    return TriageResult(
        decision=decision,
        retrieved_ids=chosen.retrieved_ids,
        latency_s=round(sum(r.latency_s for r in results), 3),
        error=None if ok else results[-1].error,
        calls=[c for r in results for c in r.calls],
        model_decision=chosen.model_decision,
        samples=[{"verdict": r.decision.verdict, "escalate": r.decision.escalate,
                  "severity": r.decision.severity, "technique": r.decision.mitre_technique_id,
                  "error": r.error is not None} for r in results],
    )


def triage_consistent(alert, retriever, llm, attack_names, settings, samples=3, context=None):
    """Triage the alert `samples` times with the normal L1 agent and combine the results.
    context: the same HostContext for every sample (D70), or None."""
    return combine([triage(alert, retriever, llm, attack_names, settings, context=context)
                    for _ in range(samples)])
