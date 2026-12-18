"""L2 agent: escalated alert + L1 decision + enrichment -> timeline -> one LLM call -> L2Report.

Usage (a batch runner does this for every escalated alert):
    enrichment = enrich(alert)                     # src.tools.indicators (network, cached)
    result = investigate(alert, l1_decision, enrichment, all_alerts, llm, settings)
    result.report, result.error, result.calls

Who writes what (decision D39):
- Code: alert_id, timeline (same host, +/- l2.timeline_window_minutes), timeline_summary,
  enrichment_summary and flags. The enrichment summary always starts its IP part with
  "No public IPs" when no public IP was looked up, so the model cannot invent a reputation.
- Model (one structured call, schema L2Analysis): evidence, hypothesis, confidence,
  next_checks, limitations.

L2 writes a report only. It never changes the L1 decision and executes nothing (rule 5).

Failures (as L1, D19): at most settings.agent.max_attempts calls. If none returns a valid
L2Analysis, the report still has the code-built parts, confidence "low", a hypothesis saying
the analysis failed, and the flag agent_failure.

Flags (checks; they change nothing except the recommendation, below):
- unverified_evidence: no evidence, or a value not found in the alert or timeline text shown
- prompt_tag_in_data: the alert, timeline or enrichment contained one of the prompt tags
- enrichment_error: an IP or hash lookup failed
- agent_failure: no valid analysis from the model

Recommendation (l2-report-v2, D47): the model recommends close or escalate_to_analyst. Code keeps
the model's answer as model_recommendation and may only make it safer: "close" becomes
"escalate_to_analyst" if any of these hold (listed in recommendation_overrides):
agent_failure, prompt_tag_in_data, unverified_evidence, enrichment_error, high_rule_severity
(rule severity high or critical), virustotal_malicious (any hash with malicious > 0),
confidence_not_high, test_or_lab_reason (D76: the reason or hypothesis rests on a test, lab,
pentest, red-team or attack-simulation tool name; such names are in data an attacker can
choose). Given a close_context, the v2 checks of close_checks.py also apply (D78), the report says
baseline_checked, and the model is told what the baseline says (l2-prompt-v5, D81). Like everything
in this repo it is advice: nothing closes an alert.
"""
import json
import re
import time
from dataclasses import asdict, dataclass, field
from typing import Optional

from src.agents import timeline
from src.agents.baseline import baseline_summary
from src.agents.close_checks import baseline_close_blockers
from src.agents.guardrails import evidence_found
from src.agents.l1_agent import (LLMCall, invoke_with_deadline, read_usage, read_usage_from_error, short_error,
                                 total_cost)
from src.agents.l2_prompts import (build_l2_messages, has_baseline_tag, has_l2_tags, l2_alert_text,
                                   timeline_text)
from src.schema import L2Analysis, L2Report
from src.tools.abuseipdb import MAX_AGE_DAYS


@dataclass
class L2Result:
    report: L2Report
    latency_s: float
    error: Optional[str] = None           # None on success, else why the model part failed
    calls: list = field(default_factory=list)

    @property
    def model_version(self):
        versions = [c.model_version for c in self.calls if c.model_version]
        return versions[-1] if versions else None

    def to_record(self):
        """One line of an L2 run's reports.jsonl."""
        return {
            "alert_id": self.report.alert_id,
            "report": self.report.model_dump(mode="json"),
            "latency_s": self.latency_s,
            "error": self.error,
            "model_version": self.model_version,
            "input_tokens": sum(c.input_tokens for c in self.calls),
            "output_tokens": sum(c.output_tokens for c in self.calls),
            "cost_usd": total_cost(self.calls),
            "calls": [asdict(c) for c in self.calls],
        }


# ---------- timeline (code) ----------

def build_timeline(alert, all_alerts, l2_settings):
    """(events, summary): the alert and the other alerts on the same host within +/- the L2
    window, oldest first (src/agents/timeline.py, shared with the L1 host context, D70)."""
    return timeline.build_timeline(alert, all_alerts, l2_settings.timeline_window_minutes,
                                   l2_settings.max_timeline_events, l2_settings.timeline_command_chars)


# ---------- enrichment summary (code) ----------

def describe_ip(ip):
    found = ip["lookup"] or {}
    if "error" in found:
        return f"AbuseIPDB {ip['value']}: lookup failed ({found['error']})."
    text = (f"AbuseIPDB {ip['value']}: abuse score {found.get('abuseConfidenceScore')}/100, "
            f"{found.get('totalReports')} reports in the last {MAX_AGE_DAYS} days, "
            f"country {found.get('countryCode')}, ISP {found.get('isp')}, usage {found.get('usageType')}")
    return text + (", Tor exit node." if found.get("isTor") else ".")


def describe_hash(h):
    found = h["lookup"] or {}
    name = f"VirusTotal {h['type']} {h['value']}"
    if "error" in found:
        return f"{name}: lookup failed ({found['error']})."
    if not found.get("found"):
        return f"{name}: not found (VirusTotal has no report for this file)."
    stats = found.get("stats") or {}
    counts = ", ".join(f"{stats.get(k, 0)} {k}" for k in ("malicious", "suspicious", "undetected", "harmless"))
    return f"{name}: {counts}; name {found.get('meaningful_name')}, type {found.get('type_description')}."


def enrichment_summary(enrichment):
    """Plain sentences from src.tools.indicators.enrich() output. Never written by the model."""
    public = [ip for ip in enrichment["ips"] if ip["public"]]
    not_public = [ip["value"] for ip in enrichment["ips"] if not ip["public"]]
    parts = []
    if not public and not enrichment["hashes"]:
        parts.append("No public indicators.")
    if public:
        parts += [describe_ip(ip) for ip in public]
    elif not_public:
        parts.append("No public IPs. Not looked up because they are private, loopback or reserved: "
                     + ", ".join(not_public) + ".")
    else:
        parts.append("No public IPs: the alert has no IP fields.")
    if public and not_public:
        parts.append("Not looked up because they are not public: " + ", ".join(not_public) + ".")
    if enrichment["hashes"]:
        parts += [describe_hash(h) for h in enrichment["hashes"]]
    else:
        parts.append("No file hashes in the alert.")
    return " ".join(parts)


def has_lookup_error(enrichment):
    items = enrichment["ips"] + enrichment["hashes"]
    return any("error" in (item.get("lookup") or {}) for item in items)


# ---------- the investigation ----------

def failure_analysis(attempts):
    return L2Analysis(
        evidence=[],
        hypothesis=f"L2 analysis failed: no valid report after {attempts} attempt(s). "
                   "Investigate this alert by hand.",
        confidence="low",
        next_checks=["Investigate this alert by hand; the L2 agent produced no analysis."],
        limitations="No model analysis. Only the code-built timeline and enrichment are available.",
        recommendation="escalate_to_analyst",
        recommendation_reason="The L2 agent failed; a human must investigate.")


# Words that say "this is a test" (D76). Matching is generous on purpose: a wrong match only
# keeps an alert with the analyst (rule 3).
TEST_OR_LAB = re.compile(
    r"\b(?:tests?|testing|tested|labs?|pen[- ]?test\w*|penetration|red[- ]?team\w*|purple[- ]?team\w*|"
    r"atomic\w*|caldera|metasploit|cobalt[- ]?strike|simulat\w*|emulat\w*|exercises?|drills?|"
    r"assessments?|engagements?)\b", re.IGNORECASE)


def rests_on_test_names(analysis):
    """True if the recommendation reason or the hypothesis uses a test/lab/pentest/tool word (D76)."""
    return bool(TEST_OR_LAB.search(analysis.recommendation_reason or "")
                or TEST_OR_LAB.search(analysis.hypothesis or ""))


def close_blockers(alert, analysis, flags, enrichment):
    """Names of the checks that do not allow the recommendation "close" (D47)."""
    found = [f for f in ("agent_failure", "prompt_tag_in_data", "unverified_evidence", "enrichment_error")
             if f in flags]
    if alert.rule_severity in ("high", "critical"):
        found.append("high_rule_severity")
    if any(((h.get("lookup") or {}).get("stats") or {}).get("malicious", 0) > 0 for h in enrichment["hashes"]):
        found.append("virustotal_malicious")
    if analysis.confidence != "high":
        found.append("confidence_not_high")
    if rests_on_test_names(analysis):
        found.append("test_or_lab_reason")
    return found


def investigate(alert, decision, enrichment, all_alerts, llm, settings, close_context=None):
    """Build one L2Report. Never raises for LLM errors: they become an agent_failure report.

    decision: the alert's L1Decision. enrichment: src.tools.indicators.enrich(alert).
    all_alerts: every UnifiedAlert the timeline may use (the alert itself may be among them).
    close_context: a close_checks.CloseContext for the v2 close checks (D78), or None (v1).
    """
    start = time.perf_counter()
    max_chars = settings.agent.max_raw_log_chars
    events, t_summary = build_timeline(alert, all_alerts, settings.l2)
    e_summary = enrichment_summary(enrichment)

    flags = []
    full_alert = json.dumps(alert.model_dump(mode="json", exclude={"meta"}), ensure_ascii=False)
    raw_events = json.dumps([e.model_dump(mode="json") for e in events], ensure_ascii=False)  # before defusing
    if has_l2_tags(full_alert) or has_l2_tags(raw_events) or has_l2_tags(e_summary):
        flags.append("prompt_tag_in_data")
    elif close_context is not None and any(has_baseline_tag(t) for t in (full_alert, raw_events, e_summary)):
        flags.append("prompt_tag_in_data")
    b_summary = baseline_summary(close_context.baseline, alert) if close_context is not None else None
    if has_lookup_error(enrichment):
        flags.append("enrichment_error")

    def finish(analysis, error, calls, extra_flags, from_model=True):
        all_flags = flags + extra_flags
        said = analysis.recommendation if from_model else None
        blockers = close_blockers(alert, analysis, all_flags, enrichment)
        if close_context is not None:
            blockers += baseline_close_blockers(alert, decision, close_context)
        final = "escalate_to_analyst" if blockers else analysis.recommendation
        report = L2Report(alert_id=alert.alert_id, timeline=events, timeline_summary=t_summary,
                          enrichment_summary=e_summary, flags=all_flags,
                          model_recommendation=said, recommendation=final,
                          recommendation_reason=analysis.recommendation_reason,
                          recommendation_overrides=blockers if said == "close" else [],
                          baseline_checked=close_context is not None, baseline_summary=b_summary,
                          **analysis.model_dump(exclude={"recommendation", "recommendation_reason"}))
        return L2Result(report, round(time.perf_counter() - start, 3), error, calls)

    messages = build_l2_messages(alert, decision, events, t_summary, e_summary, max_chars, b_summary)
    shown = l2_alert_text(alert, max_chars) + "\n" + timeline_text(events, t_summary)
    structured = llm.with_structured_output(L2Analysis, include_raw=True)
    calls, error = [], None
    for attempt in range(1, settings.agent.max_attempts + 1):
        call_start = time.perf_counter()
        call = LLMCall(attempt=attempt, latency_s=0.0)
        calls.append(call)
        try:
            out = invoke_with_deadline(structured, messages, settings.llm.max_call_s)
        except Exception as exc:
            error = call.error = short_error(exc)
            call.usage_reported = read_usage_from_error(call, exc, settings.llm)
        else:
            read_usage(call, out.get("raw"), settings.llm)
            parsed = out.get("parsed")
            if out.get("parsing_error") is not None or not isinstance(parsed, L2Analysis):
                error = call.error = "invalid output: " + short_error(
                    out.get("parsing_error") or ValueError("no parsed analysis"))
            else:
                call.latency_s = round(time.perf_counter() - call_start, 3)
                verified = parsed.evidence and all(evidence_found(e.value, shown) for e in parsed.evidence)
                return finish(parsed, None, calls, [] if verified else ["unverified_evidence"])
        call.latency_s = round(time.perf_counter() - call_start, 3)

    return finish(failure_analysis(settings.agent.max_attempts), error, calls, ["agent_failure"], from_model=False)
