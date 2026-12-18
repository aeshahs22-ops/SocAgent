"""L1 agent tests with a fake LLM and a fake retriever: no network, no API key, no data/."""
import pytest
from langchain_core.messages import AIMessage
from pydantic import ValidationError

from src.agents.l1_agent import (call_cost, make_llm, total_cost, triage, usage_summary,
                                 LLMCall)
from src.config import load_settings
from src.rag.retriever import Result
from src.schema import L1Decision, UnifiedAlert

ATTACK_NAMES = {"T1059.001": "Command and Scripting Interpreter: PowerShell"}
MODEL_VERSION = "gpt-test-2026-01-01"


class FakeStructuredLLM:
    """Plays back scripted answers. Each answer is an Exception (raised) or a dict in the
    shape with_structured_output(..., include_raw=True) returns: raw, parsed, parsing_error."""

    def __init__(self, answers):
        self.answers = list(answers)
        self.seen_messages = []
        self.schema = None

    def with_structured_output(self, schema, include_raw=False):
        assert include_raw is True
        self.schema = schema
        return self

    def invoke(self, messages):
        self.seen_messages.append(messages)
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer


class FakeRetriever:
    def __init__(self, ids=("T1059.001",), error=None):
        self.ids, self.error, self.queries = ids, error, []

    def search(self, query):
        self.queries.append(query)
        if self.error:
            raise self.error
        return [Result(technique_id=t, name=ATTACK_NAMES.get(t, t), document=f"{t} doc",
                       score=0.1, faiss_rank=0, bm25_rank=0) for t in self.ids]


def raw_message(input_tokens=1000, output_tokens=200, cached=0):
    return AIMessage(content="", response_metadata={"model_name": MODEL_VERSION},
                     usage_metadata={"input_tokens": input_tokens, "output_tokens": output_tokens,
                                     "total_tokens": input_tokens + output_tokens,
                                     "input_token_details": {"cache_read": cached}})


def good(**overrides):
    fields = {
        "alert_id": "sd-0001", "summary": "Hidden encoded PowerShell.", "severity": "high",
        "mitre_technique_id": "T1059.001", "mitre_technique_name": "PowerShell",
        "verdict": "malicious", "escalate": True, "escalation_reason": "encoded hidden PowerShell",
        "evidence": [{"field": "raw_log.CommandLine", "value": "-nop -w hidden -enc"}],
        "confidence": 0.9, "recommended_action": "escalate_to_l2",
        "recommended_action_note": "Check what started the process.",
    }
    fields.update(overrides)
    return {"raw": raw_message(), "parsed": L1Decision(**fields), "parsing_error": None}


def invalid_output():
    try:
        L1Decision(alert_id="x")
    except ValidationError as exc:
        return {"raw": raw_message(800, 50), "parsed": None, "parsing_error": exc}


def make_alert(**overrides):
    fields = {
        "alert_id": "sd-real-id", "timestamp": "2020-09-21T19:03:43Z", "source": "sigma",
        "rule_name": "Suspicious Encoded PowerShell", "rule_severity": "medium",
        "raw_log": {"CommandLine": "powershell -nop -w hidden -enc SQBFAFgA"},
        "meta": {"sigma_tags": ["attack.t1059.001"], "dataset": "SDWIN-secret"},
    }
    fields.update(overrides)
    return UnifiedAlert(**fields)


@pytest.fixture
def settings():
    s = load_settings()
    s.llm.input_usd_per_1m, s.llm.output_usd_per_1m = 2.0, 8.0  # test prices, not real ones
    return s


def run(answers, settings, alert=None, retriever=None):
    llm = FakeStructuredLLM(answers)
    result = triage(alert or make_alert(), retriever or FakeRetriever(), llm, ATTACK_NAMES, settings)
    return result, llm


# ----- normal path -----

def test_good_answer_passes_through_guardrails(settings):
    result, llm = run([good()], settings)
    d = result.decision
    assert result.error is None
    assert d.verdict == "malicious" and d.escalate is True
    assert d.mitre_technique_name == "Command and Scripting Interpreter: PowerShell"  # from index
    assert result.retrieved_ids == ["T1059.001"]
    assert llm.schema is L1Decision
    assert len(result.calls) == 1


def test_code_owns_alert_id_and_flags(settings):
    result, _ = run([good(alert_id="sd-hallucinated", guardrail_flags=["all_clear"])], settings)
    assert result.decision.alert_id == "sd-real-id"
    assert "all_clear" not in result.decision.guardrail_flags


def test_guardrails_are_applied(settings):
    result, _ = run([good(verdict="benign", escalate=False)], settings,
                    alert=make_alert(rule_severity="high"))
    assert result.decision.escalate is True
    assert "high_rule_severity" in result.decision.guardrail_flags


# ----- what the model sees -----

def test_meta_never_reaches_llm_or_retriever(settings):
    retriever = FakeRetriever()
    _, llm = run([good()], settings, retriever=retriever)
    sent = "\n".join(m.content for m in llm.seen_messages[0])
    for secret in ("attack.t1059.001", "SDWIN-secret"):
        assert secret not in sent
        assert secret not in retriever.queries[0]
    assert "<alert_data>" in sent and "sd-real-id" in sent


# ----- failures -----

def test_two_errors_give_uncertain_escalated_failure(settings):
    result, _ = run([TimeoutError("timed out"), TimeoutError("timed out")], settings)
    d = result.decision
    assert d.verdict == "uncertain" and d.escalate is True
    assert d.guardrail_flags == ["agent_failure"]
    assert d.alert_id == "sd-real-id" and d.severity == "medium"
    assert "TimeoutError" in result.error
    assert len(result.calls) == 2


def test_two_invalid_outputs_give_failure(settings):
    result, _ = run([invalid_output(), invalid_output()], settings)
    assert result.decision.verdict == "uncertain" and result.decision.escalate is True
    assert result.error.startswith("invalid output")


def test_one_failure_then_success(settings):
    result, llm = run([invalid_output(), good()], settings)
    assert result.error is None
    assert result.decision.verdict == "malicious"
    assert [c.error is None for c in result.calls] == [False, True]
    assert llm.answers == []


def test_failure_never_closes_a_benign_looking_alert(settings):
    result, _ = run([RuntimeError("x"), RuntimeError("y")], settings, alert=make_alert(rule_severity="low"))
    assert result.decision.escalate is True


def test_retrieval_error_is_an_agent_failure(settings):
    result, llm = run([], settings, retriever=FakeRetriever(error=OSError("index missing")))
    assert result.decision.verdict == "uncertain" and result.decision.escalate is True
    assert result.error.startswith("retrieval: OSError")
    assert llm.seen_messages == []  # the LLM is not called without ATT&CK context


# ----- usage, cost and model version -----

def test_tokens_cost_and_model_version_are_recorded(settings):
    result, _ = run([good()], settings)
    call = result.calls[0]
    assert call.model_version == MODEL_VERSION
    assert (call.input_tokens, call.output_tokens) == (1000, 200)
    assert call.cost_usd == pytest.approx((1000 * 2.0 + 200 * 8.0) / 1e6)
    record = result.to_record()
    assert record["model_version"] == MODEL_VERSION
    assert record["cost_usd"] == pytest.approx(0.0036)
    assert record["latency_s"] >= 0


def test_failed_attempts_still_count_tokens(settings):
    result, _ = run([invalid_output(), good()], settings)
    record = result.to_record()
    assert record["input_tokens"] == 800 + 1000
    assert record["output_tokens"] == 50 + 200


def test_cost_is_none_without_prices(settings):
    settings.llm.input_usd_per_1m = None
    result, _ = run([good()], settings)
    assert result.calls[0].cost_usd is None
    assert result.to_record()["cost_usd"] is None
    assert result.to_record()["input_tokens"] == 1000  # tokens are still logged


def test_cost_helpers():
    s = load_settings().llm.model_copy(update={"input_usd_per_1m": None, "output_usd_per_1m": None})
    assert call_cost(10, 10, s) is None  # a missing price means no cost, not 0
    assert total_cost([]) == 0.0
    assert total_cost([LLMCall(attempt=1, latency_s=0, error="timeout")]) == 0.0  # no tokens used


def test_usage_summary_for_run_config(settings):
    r1, _ = run([good()], settings)
    r2, _ = run([invalid_output(), good()], settings)
    summary = usage_summary([r1, r2])
    assert summary["model_versions"] == [MODEL_VERSION]
    assert summary["llm_calls"] == 3
    assert summary["input_tokens"] == 2800
    assert summary["cost_usd"] == pytest.approx((2800 * 2.0 + 450 * 8.0) / 1e6)


def test_make_llm_refuses_placeholder_model():
    with pytest.raises(ValueError, match="llm.model"):
        s = load_settings()
        s.llm.model = "CHANGE_ME"  # the placeholder the settings file had before a model was chosen
        make_llm(s)


# ----- request limits and usage of failed calls (D29) -----

def length_error(prompt_tokens=900, completion_tokens=8000, cached=100):
    """The real openai error raised when the output cap is reached, with the API response inside."""
    from openai import LengthFinishReasonError
    from openai.types.chat import ChatCompletion

    completion = ChatCompletion.model_validate({
        "id": "c1", "object": "chat.completion", "created": 0, "model": MODEL_VERSION,
        "choices": [{"index": 0, "finish_reason": "length",
                     "message": {"role": "assistant", "content": "{\"summary\": \"...\""}}],
        "usage": {"prompt_tokens": prompt_tokens, "completion_tokens": completion_tokens,
                  "total_tokens": prompt_tokens + completion_tokens,
                  "prompt_tokens_details": {"cached_tokens": cached}},
    })
    return LengthFinishReasonError(completion=completion)


def test_output_cap_error_still_logs_usage_and_cost(settings):
    result, _ = run([length_error(), good()], settings)
    first = result.calls[0]
    assert "LengthFinishReasonError" in first.error
    assert first.usage_reported is True
    assert (first.input_tokens, first.output_tokens, first.cached_input_tokens) == (900, 8000, 100)
    assert first.model_version == MODEL_VERSION
    assert first.cost_usd == pytest.approx((900 * 2.0 + 8000 * 8.0) / 1e6)
    record = result.to_record()
    assert record["output_tokens"] == 8000 + 200  # the failed attempt is part of the alert's cost
    assert result.decision.verdict == "malicious"  # the second attempt still decides


def test_usage_is_found_when_the_error_is_wrapped(settings):
    try:
        try:
            raise length_error(completion_tokens=500)
        except Exception as inner:
            raise RuntimeError("wrapper") from inner
    except RuntimeError as wrapped:
        result, _ = run([wrapped, good()], settings)
    assert result.calls[0].output_tokens == 500 and result.calls[0].usage_reported


def test_error_without_usage_is_marked_and_counted(settings):
    result, _ = run([TimeoutError("request timed out"), good()], settings)
    first = result.calls[0]
    assert first.usage_reported is False
    assert (first.input_tokens, first.output_tokens, first.cost_usd) == (0, 0, None)
    assert result.calls[1].usage_reported is True
    assert usage_summary([result])["calls_without_usage"] == 1


def test_make_llm_sets_request_limits(monkeypatch):
    """Builds the real chat model (no request is sent) and checks the limits reach the client."""
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-not-a-real-key")
    s = load_settings()
    llm = make_llm(s)
    assert llm.max_tokens == s.llm.max_output_tokens
    assert llm.request_timeout == s.llm.timeout_s
    assert llm.max_retries == s.llm.max_retries


def test_failure_decision_asks_for_manual_triage(settings):
    result, _ = run([RuntimeError("boom"), RuntimeError("boom")], settings)
    d = result.decision
    assert (d.confidence, d.recommended_action) == (0.0, "investigate_manually")
    assert d.escalate and d.verdict == "uncertain"
