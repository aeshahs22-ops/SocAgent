"""Shared data models for the pipeline.

UnifiedAlert (week 1), L1Decision (week 3; confidence and recommended_action added for
l1_v3, D30), and TimelineEvent, L2Analysis and L2Report (week 5, D39).
"""
from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

Severity = Literal["low", "medium", "high", "critical"]
RecommendedAction = Literal["close", "escalate_to_l2", "investigate_manually"]

# Change this with any change to L1Decision or Evidence: the schema is part of what the model is
# sent, so a change is a new run (rule 8). Its sha256 is saved in each run's config.json (D30).
SCHEMA_VERSION = "l1-decision-v2"


class UnifiedAlert(BaseModel):
    """One alert in a source-independent format. Every Adapter outputs this."""

    # Reject unknown fields, so a typo in an Adapter fails loudly instead of losing data.
    model_config = ConfigDict(extra="forbid")

    alert_id: str
    timestamp: datetime
    source: str
    host: Optional[str] = None
    user: Optional[str] = None
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    rule_name: str
    rule_severity: Severity
    raw_log: dict
    meta: dict = {}  # Sigma/Wazuh tags. NEVER sent to the LLM or used in retrieval (rule 1).


class Evidence(BaseModel):
    """One alert field the decision is based on, with its value copied exactly."""

    model_config = ConfigDict(extra="forbid")

    field: str = Field(description='Path of the alert field, e.g. "raw_log.CommandLine"')
    value: str = Field(description="The value copied exactly from <alert_data>")


class L1Decision(BaseModel):
    """L1 triage decision for one alert."""

    # The docstring and the Field descriptions are sent to the LLM as the output schema,
    # so they are written for the model. Notes for developers go in comments like this one.
    # Owned by code, not the model (decision D15): alert_id is overwritten with the real ID,
    # guardrail_flags is cleared and then filled by the guardrails, and mitre_technique_name
    # is taken from the ATT&CK index.

    model_config = ConfigDict(extra="forbid")

    alert_id: str
    summary: str = Field(description="One or two sentences on what happened")
    severity: Severity
    mitre_technique_id: str = Field(description='An ID from <attack_context>, or "unknown"')
    mitre_technique_name: str
    verdict: Literal["malicious", "benign", "uncertain"]
    escalate: bool
    escalation_reason: str
    evidence: list[Evidence]
    # Added in l1-decision-v2 (decision D30), after evidence so the fields above are written in the
    # same order as before. confidence is shown and logged only: no code decides anything with it.
    # recommended_action is advice for the analyst: nothing in this repo executes it (rule 5).
    confidence: float = Field(ge=0, le=1, description="How likely your verdict is correct, from 0.0 to 1.0")
    recommended_action: RecommendedAction = Field(
        description="close = no further action; escalate_to_l2 = hand to an L2 investigation; "
                    "investigate_manually = an analyst must check something specific first")
    recommended_action_note: str = Field(
        description="One sentence: what the analyst should check or do next. A recommendation only")
    guardrail_flags: list[str] = []


# ---------- L2 (week 5, decision D39) ----------

# Change this with any change to L2Analysis or Evidence: like L1, the schema is sent to the model.
L2_SCHEMA_VERSION = "l2-report-v2"   # v2 (D47): recommendation and recommendation_reason


class TimelineEvent(BaseModel):
    """One alert on the same host near the investigated alert. Built by code, never by the model."""

    model_config = ConfigDict(extra="forbid")

    timestamp: datetime
    alert_id: str
    rule_name: str
    rule_severity: Severity
    image: Optional[str] = None          # raw_log.Image (process path), if present
    command_line: Optional[str] = None   # raw_log.CommandLine, cut to l2.timeline_command_chars
    current: bool = False                # True for the alert being investigated


class L2Analysis(BaseModel):
    """L2 investigation of one escalated alert. A recommendation for a human analyst only."""

    # The only part of the L2 report the model writes. The docstring and Field descriptions are
    # sent as the output schema. Everything else in L2Report is filled by code (D39).

    model_config = ConfigDict(extra="forbid")

    evidence: list[Evidence] = Field(
        description="Values copied exactly from <alert_data> or <timeline> that support the hypothesis")
    hypothesis: str = Field(
        description="What most likely happened and why, in two to four sentences. Name the most "
                    "likely ATT&CK technique ID, or say it is unclear")
    confidence: Literal["low", "medium", "high"] = Field(
        description="How well the data supports the hypothesis")
    next_checks: list[str] = Field(
        description="Specific things an analyst should check next, most important first. "
                    "Recommendations only; nothing is executed")
    limitations: str = Field(
        description="What the available data cannot show (missing telemetry, no public indicators, ...)")
    # Added in l2-report-v2 (D47), last so the fields above are written in the same order as before.
    # A recommendation for the analyst only: code can turn "close" into "escalate_to_analyst", never back.
    recommendation: Literal["close", "escalate_to_analyst"] = Field(
        description="close = the data shows a specific reason this activity is legitimate; "
                    "escalate_to_analyst = anything else")
    recommendation_reason: str = Field(description="One sentence: the specific reason for the recommendation")


Recommendation = Literal["close", "escalate_to_analyst"]


class L2Report(BaseModel):
    """Final L2 report: code-built facts plus the model's analysis. Never changes the L1 decision."""

    model_config = ConfigDict(extra="forbid")

    alert_id: str
    timeline: list[TimelineEvent]
    timeline_summary: str                # e.g. how many alerts were in the window and how many are shown
    evidence: list[Evidence]
    enrichment_summary: str              # built by code; says "No public IPs" when there are none
    hypothesis: str
    confidence: Literal["low", "medium", "high"]
    next_checks: list[str]
    limitations: str
    flags: list[str] = []                # code checks, e.g. unverified_evidence, agent_failure
    # l2-report-v2 (D47). Defaults keep l2-report-v1 records readable.
    model_recommendation: Optional[Recommendation] = None   # what the model said
    recommendation: Optional[Recommendation] = None         # after the code checks (only ever safer)
    recommendation_reason: str = ""
    recommendation_overrides: list[str] = []                # checks that turned the model's "close" into escalate
    baseline_checked: bool = False                          # the v2 close checks ran (D78); only then can a close count
    baseline_summary: Optional[str] = None                  # the <host_baseline> text the model saw (D81)
