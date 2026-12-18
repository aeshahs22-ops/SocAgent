"""Guardrails: code rules applied to every L1Decision after the LLM call (decision D18).

Rule 3 of the project: guardrails can only make a decision SAFER. They may set
escalate=True, replace a technique ID with "unknown", replace the advice "close" on an
escalated alert, and add flags. They never set escalate=False, never change the verdict or
the severity, and never read confidence (it is shown and logged only, D30).

Rules, in order (flag in brackets):
1. The alert contains a prompt tag such as </alert_data>      -> escalate  [prompt_tag_in_alert]
2. The detection rule's severity is high or critical            -> escalate  [high_rule_severity]
3. The verdict is malicious or uncertain                        -> escalate  [not_benign]
4. The technique ID is not an ATT&CK ID and not "unknown"       -> "unknown" [invalid_technique]
5. A real ATT&CK ID that was not retrieved                      -> flag only [technique_not_retrieved]
6. No evidence, or an evidence value not found in the alert     -> escalate  [unverified_evidence]
7. recommended_action is "close" but the alert is escalated     -> "escalate_to_l2" [close_on_escalated]

Rule 7 runs last, so it also catches advice that became wrong because rules 1-6 escalated.

With a host context (l1-prompt-v2, D70), rule 1 also looks for </host_context> and adds
[prompt_tag_in_context] (escalate) when the context contained a prompt tag, and rule 6 accepts
evidence copied from the context the model saw. Without one, everything is as above.

Rules 2 and 3 add their flag only when they change escalate (otherwise the model already
agreed). Rules 1, 4, 5, 6 and 7 always add their flag, because what they found is worth
reading even when the decision was already escalated.

The technique name is always taken from the ATT&CK index, never from the model.

Evidence check (decision D17): each value must appear in the alert text the model was
shown (alert_text: meta removed, raw_log cut). Both sides are normalized the same way:
JSON escapes decoded (\\\\ -> \\, \\" -> ", \\n -> newline), whitespace collapsed, case ignored.
"""
import json
import re

from src.agents.prompts import alert_text, context_alert_text, has_context_prompt_tags, has_prompt_tags

JSON_ESCAPE = re.compile(r'\\(["\\/bfnrt]|u[0-9a-fA-F]{4})')
ESCAPES = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}


def json_unescape(text):
    """Decode JSON string escapes in one left-to-right pass ("C:\\\\new" -> "C:\\new")."""
    def decode(match):
        code = match.group(1)
        return chr(int(code[1:], 16)) if code.startswith("u") else ESCAPES[code]
    return JSON_ESCAPE.sub(decode, text)


def normalize(text):
    return " ".join(text.split()).casefold()


def evidence_found(value, shown_text):
    """True if value (as written, or JSON-escaped as in the prompt) is in the shown text."""
    haystack = normalize(json_unescape(shown_text))
    candidates = {normalize(value), normalize(json_unescape(value))}
    return any(c and c in haystack for c in candidates)


def apply_guardrails(alert, decision, retrieved_ids, attack_names, max_raw_log_chars, context=None):
    """Return a safer copy of decision. The input decision is not changed.

    retrieved_ids: technique IDs that were in <attack_context>.
    attack_names: {technique_id: name} for every technique in the ATT&CK index.
    context: None (l1-prompt-v1), or the HostContext given to the model (D70).
    """
    d = decision.model_copy(deep=True)
    was_escalated = d.escalate

    def flag(name, escalate=False):
        if name not in d.guardrail_flags:
            d.guardrail_flags.append(name)
        if escalate:
            d.escalate = True

    # 1. prompt tags anywhere in the alert (full alert without meta, before truncation)
    full_alert = json.dumps(alert.model_dump(mode="json", exclude={"meta"}), ensure_ascii=False)
    tags_found = has_context_prompt_tags if context is not None else has_prompt_tags
    if tags_found(full_alert):
        flag("prompt_tag_in_alert", escalate=True)
    if context is not None and context.found_tags:
        flag("prompt_tag_in_context", escalate=True)

    # 2. high-severity rules always go to a human (more false positives, fewer missed attacks)
    if alert.rule_severity in ("high", "critical") and not d.escalate:
        flag("high_rule_severity", escalate=True)

    # 3. only benign alerts may be closed
    if d.verdict != "benign" and not d.escalate:
        flag("not_benign", escalate=True)

    # 4 and 5. technique ID must exist in ATT&CK; the name comes from the index
    tid = d.mitre_technique_id.strip().upper()
    if tid == "UNKNOWN":
        tid = "unknown"
    elif tid not in attack_names:
        flag("invalid_technique")
        tid = "unknown"
    elif tid not in retrieved_ids:
        flag("technique_not_retrieved")
    d.mitre_technique_id = tid
    d.mitre_technique_name = attack_names.get(tid, "unknown")

    # 6. every evidence value must be copied from what the model saw
    if context is None:
        shown = alert_text(alert, max_raw_log_chars)
    else:
        shown = context_alert_text(alert, max_raw_log_chars) + "\n" + context.text
    if not d.evidence or not all(evidence_found(e.value, shown) for e in d.evidence):
        flag("unverified_evidence", escalate=True)

    # 7. an escalated alert must not carry the advice "close" (D30)
    if d.escalate and d.recommended_action == "close":
        d.recommended_action = "escalate_to_l2"
        flag("close_on_escalated")

    if d.escalate and not was_escalated:
        note = "guardrail: " + ", ".join(d.guardrail_flags)
        d.escalation_reason = f"{d.escalation_reason} ({note})" if d.escalation_reason else note
    return d
