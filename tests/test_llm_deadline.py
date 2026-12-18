"""Tests for invoke_with_deadline (D66): a call that takes too long fails, others pass through."""
import threading

import pytest

from src.agents.l1_agent import CallDeadlineExceeded, invoke_with_deadline


class Slow:
    def __init__(self, release):
        self.release = release

    def invoke(self, messages):
        self.release.wait(5)  # stands in for a request that never answers in time
        return "late"


class Quick:
    def invoke(self, messages):
        return {"echo": messages}


class Broken:
    def invoke(self, messages):
        raise ValueError("bad output")


def test_answer_within_the_deadline_is_returned():
    assert invoke_with_deadline(Quick(), ["m"], 5) == {"echo": ["m"]}


def test_error_of_the_call_is_raised_unchanged():
    with pytest.raises(ValueError, match="bad output"):
        invoke_with_deadline(Broken(), [], 5)


def test_call_past_the_deadline_fails_as_a_timeout():
    release = threading.Event()
    with pytest.raises(CallDeadlineExceeded) as info:
        invoke_with_deadline(Slow(release), [], 0.05)
    release.set()
    assert isinstance(info.value, TimeoutError) and "max_call_s" in str(info.value)
