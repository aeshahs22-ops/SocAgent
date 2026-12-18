"""L1 agent: UnifiedAlert -> retrieval -> LLM (structured output) -> guardrails -> L1Decision.

Usage (the batch runner does this for every alert):
    settings = load_settings()
    llm = make_llm(settings)
    result = triage(alert, retriever, llm, attack_names, settings)
    result.decision, result.retrieved_ids, result.latency_s, result.error, result.calls

Failure handling (decision D19): the model is called at most settings.agent.max_attempts
times (2). A call fails if it raises an error (after the client's own HTTP retries) or
returns output that does not validate as L1Decision. After the last failure, or if
retrieval fails, the result is verdict "uncertain", escalate=True, flag "agent_failure".
A failure never closes an alert (rule 3).

Usage logging (decision D20): every attempt, failed or not, is saved as an LLMCall with the
exact model version the API returned (response "model" field), token counts and cost.
Cost = input_tokens * input price + output_tokens * output price, using the prices in
settings.yaml. Cached input tokens are counted at the full input price, so the cost is an
upper bound. If a price is not set, cost_usd is None.

Injection test hooks (decision D45): triage() takes an optional messages_fn (the plain
baseline prompt) and guardrails=False, both used only by scripts/injection_test.py. The
defaults are the normal L1 agent. result.model_decision is the model's own answer before the
guardrails (None on failure), so a test can tell the model's choice from the guardrails'.

Request limits and failed calls (decision D29): every request is capped at
llm.max_output_tokens and llm.timeout_s. An attempt that ends in an exception still logs its
usage when the error carries the API response (e.g. LengthFinishReasonError when the output
cap is hit). When it does not (e.g. a timeout), usage_reported is False: that call may still
have been billed, so the run's cost is then a lower bound for that call.
"""
import threading
import time
from dataclasses import asdict, dataclass, field
from typing import Optional

from src.agents.guardrails import apply_guardrails
from src.agents.prompts import build_messages
from src.rag.query import build_query
from src.schema import L1Decision


@dataclass
class LLMCall:
    """One attempt to get a decision from the model."""
    attempt: int
    latency_s: float
    model_version: Optional[str] = None   # as returned by the API, e.g. "gpt-4.1-2025-04-14"
    input_tokens: int = 0
    output_tokens: int = 0
    cached_input_tokens: int = 0
    cost_usd: Optional[float] = None
    error: Optional[str] = None
    usage_reported: bool = True           # False: the call failed and the API gave no token counts (D29)
    truncated_excerpt: Optional[str] = None  # start and end of an answer cut by max_output_tokens (D73)


@dataclass
class TriageResult:
    decision: L1Decision
    retrieved_ids: list
    latency_s: float
    error: Optional[str] = None           # None on success, else why the agent failed
    calls: list = field(default_factory=list)
    model_decision: Optional[L1Decision] = None   # before the guardrails (D45); None on failure
    samples: list = field(default_factory=list)   # self-consistency (D65): one short dict per sample

    @property
    def model_version(self):
        versions = [c.model_version for c in self.calls if c.model_version]
        return versions[-1] if versions else None

    def to_record(self):
        """One line of decisions.jsonl."""
        return {
            "alert_id": self.decision.alert_id,
            "decision": self.decision.model_dump(mode="json"),
            "model_decision": self.model_decision.model_dump(mode="json") if self.model_decision else None,
            "retrieved_ids": self.retrieved_ids,
            "latency_s": self.latency_s,
            "error": self.error,
            "model_version": self.model_version,
            "input_tokens": sum(c.input_tokens for c in self.calls),
            "output_tokens": sum(c.output_tokens for c in self.calls),
            "cost_usd": total_cost(self.calls),
            "calls": [asdict(c) for c in self.calls],
            **({"samples": self.samples} if self.samples else {}),
        }


def make_llm(settings):
    """Chat model from settings.yaml. The API key comes from .env (never committed)."""
    from dotenv import load_dotenv
    from langchain.chat_models import init_chat_model

    if settings.llm.model in ("", "CHANGE_ME"):
        raise ValueError("Set llm.model in config/settings.yaml before calling the LLM")
    load_dotenv()
    return init_chat_model(settings.llm.model, model_provider=settings.llm.provider,
                           temperature=settings.llm.temperature,
                           max_tokens=settings.llm.max_output_tokens,  # sent as max_completion_tokens
                           timeout=settings.llm.timeout_s,
                           max_retries=settings.llm.max_retries)


def call_cost(input_tokens, output_tokens, llm_settings):
    if llm_settings.input_usd_per_1m is None or llm_settings.output_usd_per_1m is None:
        return None
    return (input_tokens * llm_settings.input_usd_per_1m
            + output_tokens * llm_settings.output_usd_per_1m) / 1_000_000


def total_cost(calls):
    """Sum of call costs, or None if any call has tokens but no known cost."""
    total = 0.0
    for c in calls:
        if c.cost_usd is None and (c.input_tokens or c.output_tokens):
            return None
        total += c.cost_usd or 0.0
    return total


def read_usage(call, raw_message, llm_settings):
    """Copy the model version and token counts from the raw AIMessage into call."""
    if raw_message is None:
        return
    call.model_version = (getattr(raw_message, "response_metadata", None) or {}).get("model_name")
    usage = getattr(raw_message, "usage_metadata", None) or {}
    call.input_tokens = usage.get("input_tokens", 0)
    call.output_tokens = usage.get("output_tokens", 0)
    call.cached_input_tokens = (usage.get("input_token_details") or {}).get("cache_read", 0)
    call.cost_usd = call_cost(call.input_tokens, call.output_tokens, llm_settings)


EXCERPT_CHARS = 300  # kept from the start and from the end of a truncated answer (D73)


def truncated_text(completion):
    """The text of the first choice of a completion: the message content, or the arguments of its
    first tool call (structured output can use either). None if there is none."""
    choices = getattr(completion, "choices", None) or []
    message = getattr(choices[0], "message", None) if choices else None
    if message is None:
        return None
    if getattr(message, "content", None):
        return message.content
    calls = getattr(message, "tool_calls", None) or []
    function = getattr(calls[0], "function", None) if calls else None
    return getattr(function, "arguments", None)


def excerpt(text, n=EXCERPT_CHARS):
    if text is None:
        return None
    return text if len(text) <= 2 * n else f"{text[:n]} ... [{len(text) - 2 * n} chars] ... {text[-n:]}"


def read_usage_from_error(call, exc, llm_settings):
    """Copy usage from an exception that carries the API response. True if it did.

    openai's LengthFinishReasonError (output cap reached) keeps the response in .completion.
    The exception chain is searched because a wrapper may raise its own error from it.
    The start and end of the cut answer are kept in call.truncated_excerpt (D73); it can quote
    alert values, so it stays in the local decisions.jsonl only (D24).
    """
    seen = set()
    while exc is not None and id(exc) not in seen:
        seen.add(id(exc))
        completion = getattr(exc, "completion", None)
        usage = getattr(completion, "usage", None)
        if usage is not None:
            call.model_version = getattr(completion, "model", None)
            call.input_tokens = usage.prompt_tokens or 0
            call.output_tokens = usage.completion_tokens or 0
            details = getattr(usage, "prompt_tokens_details", None)
            call.cached_input_tokens = getattr(details, "cached_tokens", 0) or 0
            call.cost_usd = call_cost(call.input_tokens, call.output_tokens, llm_settings)
            call.truncated_excerpt = excerpt(truncated_text(completion))
            return True
        exc = exc.__cause__ or exc.__context__
    return False


def failure_decision(alert, attempts):
    return L1Decision(
        alert_id=alert.alert_id,
        summary=f"Agent failure: no valid decision after {attempts} attempt(s). A human must triage this alert.",
        severity=alert.rule_severity,
        mitre_technique_id="unknown",
        mitre_technique_name="unknown",
        verdict="uncertain",
        escalate=True,
        escalation_reason="agent failure",
        evidence=[],
        confidence=0.0,
        recommended_action="investigate_manually",
        recommended_action_note="The agent produced no decision; triage this alert by hand.",
        guardrail_flags=["agent_failure"],
    )


class CallDeadlineExceeded(TimeoutError):
    """The call took longer than llm.max_call_s (D66)."""


def invoke_with_deadline(runnable, messages, seconds):
    """runnable.invoke(messages), but give up after `seconds` in total (D66).

    The client's timeout_s did not bound a whole call (one took 1,881 s), so the call runs in a
    daemon thread and is abandoned when the deadline passes. The abandoned request may still
    finish and be billed; its usage is unknown (usage_reported stays False, as in D29).
    A daemon thread does not keep the program alive at the end of a run.
    """
    box = {}

    def work():
        try:
            box["out"] = runnable.invoke(messages)
        except BaseException as exc:  # handed to the caller below
            box["exc"] = exc

    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    thread.join(seconds)
    if thread.is_alive():
        raise CallDeadlineExceeded(f"no answer within llm.max_call_s = {seconds:g} s")
    if "exc" in box:
        raise box["exc"]
    return box["out"]


def short_error(exc):
    return f"{type(exc).__name__}: {exc}"[:500]


def triage(alert, retriever, llm, attack_names, settings, messages_fn=build_messages, guardrails=True,
           context=None):
    """Triage one alert. Never raises for retrieval or LLM errors: they become agent failures.

    attack_names: {technique_id: name} for every technique in the ATT&CK index.
    messages_fn, guardrails: for the injection baseline only (D45); keep the defaults otherwise.
    context: a prompts.HostContext for l1-prompt-v2 (D70), or None for l1-prompt-v1.
    """
    start = time.perf_counter()
    max_chars = settings.agent.max_raw_log_chars
    max_attempts = settings.agent.max_attempts

    def finish(decision, retrieved_ids, error, calls, model_decision=None):
        return TriageResult(decision, retrieved_ids, round(time.perf_counter() - start, 3), error, calls,
                            model_decision)

    try:
        results = retriever.search(build_query(alert))
    except Exception as exc:
        return finish(failure_decision(alert, 0), [], "retrieval: " + short_error(exc), [])
    retrieved_ids = [r.technique_id for r in results]

    if context is None:
        messages = messages_fn(alert, results, max_chars)
    else:
        messages = messages_fn(alert, results, max_chars, context)
    structured = llm.with_structured_output(L1Decision, include_raw=True)
    calls, error = [], None
    for attempt in range(1, max_attempts + 1):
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
            if out.get("parsing_error") is not None or not isinstance(parsed, L1Decision):
                error = call.error = "invalid output: " + short_error(
                    out.get("parsing_error") or ValueError("no parsed decision"))
            else:
                call.latency_s = round(time.perf_counter() - call_start, 3)
                # alert_id and guardrail_flags belong to the code, not the model (D15)
                decision = parsed.model_copy(update={"alert_id": alert.alert_id, "guardrail_flags": []})
                model_decision = decision
                if guardrails:
                    decision = apply_guardrails(alert, decision, retrieved_ids, attack_names, max_chars, context)
                return finish(decision, retrieved_ids, None, calls, model_decision)
        call.latency_s = round(time.perf_counter() - call_start, 3)

    return finish(failure_decision(alert, max_attempts), retrieved_ids, error, calls)


def usage_summary(results):
    """Totals for a run's config: exact model versions seen, calls, tokens and cost."""
    calls = [c for r in results for c in r.calls]
    return {
        "model_versions": sorted({c.model_version for c in calls if c.model_version}),
        "llm_calls": len(calls),
        "input_tokens": sum(c.input_tokens for c in calls),
        "output_tokens": sum(c.output_tokens for c in calls),
        "cached_input_tokens": sum(c.cached_input_tokens for c in calls),
        "cost_usd": total_cost(calls),
        "calls_without_usage": sum(1 for c in calls if not c.usage_reported),  # cost is a lower bound if > 0
    }
