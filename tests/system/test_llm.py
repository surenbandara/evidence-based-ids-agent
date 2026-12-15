import time
from pathlib import Path

import numpy as np
import pytest

from system.agent import ACTION_SCHEMA
from system.config import load_config
from system.jsonparse import ParseError, parse_json_object
from system.llm import ContextFull, LlamaChatModel, prepare_messages, split_thinking
from tests.system.conftest import REPO


def test_split_thinking():
    assert split_thinking("<think>\nabc\n</think>\n\n{}") == ("abc", "{}")
    assert split_thinking("<think>\n\n</think>\n\nX") == (None, "X") and split_thinking("X") == (None, "X")
    assert split_thinking("<think>\nstill thinking") == ("still thinking", "")


def test_prepare_messages_no_think():
    msgs = [{"role": "system", "content": "s"}, {"role": "user", "content": "u"}, {"role": "assistant", "content": "a"},
            {"role": "user", "content": "v"}]
    out = prepare_messages(msgs, thinking=False)
    assert out[3]["content"] == "v /no_think" and out[1]["content"] == "u" and msgs[3]["content"] == "v"
    assert prepare_messages(msgs, thinking=True) == msgs


class FakeLlama:
    def __init__(self, error=None):
        self.error, self.kwargs, self.resets = error, None, 0

    def token_eos(self):
        return 3

    def reset(self):
        self.resets += 1

    def create_chat_completion(self, **kw):
        self.kwargs = kw
        if self.error:
            raise self.error
        forced = None
        if kw.get("logits_processor"):
            forced = int(np.argmax(kw["logits_processor"][0](np.array([1, 2]), np.zeros(5))))
        self.forced = forced
        return {"choices": [{"message": {"content": "<think>\nhm\n</think>\n\n{\"a\": 1}"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 11, "completion_tokens": 7}}


SAMPLING = {"temperature": 0.7, "top_p": 0.8, "top_k": 20, "min_p": 0.0, "repeat_penalty": 1.0}


def test_complete_passes_sampling_schema_and_seed():
    fake = FakeLlama()
    m = LlamaChatModel("unused", 8192, 6, 42, SAMPLING, False, llama=fake)
    c = m.complete([{"role": "user", "content": "x"}], max_tokens=10, schema=ACTION_SCHEMA)
    assert fake.kwargs["response_format"] == {"type": "json_object", "schema": ACTION_SCHEMA}
    assert fake.kwargs["seed"] == 42 and fake.kwargs["max_tokens"] == 10 and fake.kwargs["min_p"] == 0.0
    assert fake.kwargs["repeat_penalty"] == 1.0 and fake.kwargs["messages"][-1]["content"] == "x /no_think"
    assert (c.content, c.thinking, c.prompt_tokens, c.completion_tokens, c.finish_reason) == ('{"a": 1}', "hm", 11, 7, "stop")
    m.reset()
    assert fake.resets == 1


def test_deadline_forces_end_of_sequence_when_unconstrained():
    fake = FakeLlama()
    m = LlamaChatModel("unused", 8192, 6, 42, SAMPLING, True, llama=fake)
    c = m.complete([{"role": "user", "content": "x"}], max_tokens=10, deadline=time.monotonic() - 1)
    assert fake.forced == 3 and c.finish_reason == "deadline"
    c = m.complete([{"role": "user", "content": "x"}], max_tokens=10, deadline=time.monotonic() + 60)
    assert fake.forced != 3 and c.finish_reason == "stop"


def test_context_overflow_becomes_context_full():
    m = LlamaChatModel("unused", 8192, 6, 42, SAMPLING, False,
                       llama=FakeLlama(ValueError("Requested tokens (9000) exceed context window of 8192")))
    with pytest.raises(ContextFull):
        m.complete([{"role": "user", "content": "x"}], max_tokens=10)
    other = LlamaChatModel("unused", 8192, 6, 42, SAMPLING, False, llama=FakeLlama(ValueError("something else")))
    with pytest.raises(ValueError, match="something else"):
        other.complete([{"role": "user", "content": "x"}], max_tokens=10)


def test_parse_json_object_skips_chatter_and_thinking():
    assert parse_json_object('<think>x</think> Sure: ```{"a": {"b": "}"}}``` done') == {"a": {"b": "}"}}
    with pytest.raises(ParseError):
        parse_json_object("no object")
    with pytest.raises(ParseError):
        parse_json_object("<think>still going")


@pytest.mark.slow
def test_real_model_returns_an_action():
    m = LlamaChatModel.from_config(load_config(REPO / "configs" / "system.json"))
    c = m.complete([{"role": "system", "content": "Reply with one JSON action."},
                    {"role": "user", "content": "Show flow case-001773."}], max_tokens=200, schema=ACTION_SCHEMA)
    assert parse_json_object(c.content)["action"] in ("query_flows", "answer")
    assert c.completion_tokens > 0 and c.prompt_tokens > 0


@pytest.mark.slow
def test_real_model_stops_at_deadline():
    cfg = load_config(REPO / "configs" / "system.json")
    m = LlamaChatModel(cfg.model_path, cfg.n_ctx, cfg.n_threads, cfg.seed, cfg.sampling, True)
    start = time.monotonic()
    c = m.complete([{"role": "user", "content": "Count slowly from 1 to 500."}], max_tokens=400,
                   deadline=time.monotonic() + 3)
    assert c.finish_reason == "deadline" and c.completion_tokens < 400 and time.monotonic() - start < 30
