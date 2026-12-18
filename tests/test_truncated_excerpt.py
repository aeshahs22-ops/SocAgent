"""Tests for the excerpt of answers cut by max_output_tokens (D73). Objects here are fakes."""
from types import SimpleNamespace as NS

from src.agents.l1_agent import EXCERPT_CHARS, LLMCall, excerpt, read_usage_from_error, truncated_text
from src.config import load_settings

USAGE = NS(prompt_tokens=4000, completion_tokens=8000, prompt_tokens_details=NS(cached_tokens=0))


def completion(content=None, arguments=None):
    calls = [NS(function=NS(arguments=arguments))] if arguments is not None else None
    return NS(model="m", usage=USAGE, choices=[NS(message=NS(content=content, tool_calls=calls))])


class CapError(Exception):
    def __init__(self, c):
        super().__init__("length limit")
        self.completion = c


def test_excerpt_keeps_start_and_end_of_a_long_answer():
    text = "A" * 400 + "B" * 400
    out = excerpt(text)
    assert out.startswith("A" * EXCERPT_CHARS) and out.endswith("B" * EXCERPT_CHARS) and "[200 chars]" in out
    assert excerpt("short") == "short" and excerpt(None) is None


def test_text_from_content_or_tool_call_arguments():
    assert truncated_text(completion(content='{"summary": "x')) == '{"summary": "x'
    assert truncated_text(completion(arguments='{"evidence": [')) == '{"evidence": ['
    assert truncated_text(NS(choices=[])) is None


def test_cap_error_keeps_usage_and_excerpt():
    call = LLMCall(attempt=1, latency_s=1.0)
    looped = '{"evidence": [' + '{"field": "raw_log.CommandLine", "value": "x"}, ' * 40
    assert read_usage_from_error(call, CapError(completion(content=looped)), load_settings().llm) is True
    assert call.output_tokens == 8000 and call.truncated_excerpt.startswith('{"evidence": [')
    plain = LLMCall(attempt=1, latency_s=1.0)
    assert read_usage_from_error(plain, ValueError("other"), load_settings().llm) is False
    assert plain.truncated_excerpt is None
