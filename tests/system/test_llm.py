import pytest

from system.agent import ACTIONS, action_schema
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
        self.error, self.kwargs = error, None

    def create_chat_completion(self, **kw):
        self.kwargs = kw
        if self.error:
            raise self.error
        return {"choices": [{"message": {"content": "<think>\nhm\n</think>\n\n{\"a\": 1}"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 11, "completion_tokens": 7}}


SAMPLING = {"temperature": 0.7, "top_p": 0.8, "top_k": 20, "min_p": 0.0, "repeat_penalty": 1.0}


def test_complete_passes_sampling_schema_and_seed():
    fake = FakeLlama()
    m = LlamaChatModel("unused", 8192, 6, 42, SAMPLING, False, llama=fake)
    c = m.complete([{"role": "user", "content": "x"}], max_tokens=10, schema=action_schema(None))
    assert fake.kwargs["response_format"] == {"type": "json_object", "schema": action_schema(None)}
    assert fake.kwargs["seed"] == 42 and fake.kwargs["max_tokens"] == 10 and fake.kwargs["min_p"] == 0.0
    assert fake.kwargs["repeat_penalty"] == 1.0 and fake.kwargs["messages"][-1]["content"] == "x /no_think"
    assert (c.content, c.thinking, c.prompt_tokens, c.completion_tokens, c.finish_reason) == ('{"a": 1}', "hm", 11, 7, "stop")
    assert "logits_processor" not in fake.kwargs


def test_complete_takes_no_deadline():
    m = LlamaChatModel("unused", 8192, 6, 42, SAMPLING, False, llama=FakeLlama())
    with pytest.raises(TypeError):
        m.complete([{"role": "user", "content": "x"}], max_tokens=10, deadline=1.0)


def test_context_overflow_becomes_context_full():
    m = LlamaChatModel("unused", 8192, 6, 42, SAMPLING, False,
                       llama=FakeLlama(ValueError("Requested tokens (9000) exceed context window of 8192")))
    with pytest.raises(ContextFull):
        m.complete([{"role": "user", "content": "x"}], max_tokens=10)
    other = LlamaChatModel("unused", 8192, 6, 42, SAMPLING, False, llama=FakeLlama(ValueError("something else")))
    with pytest.raises(ValueError, match="something else"):
        other.complete([{"role": "user", "content": "x"}], max_tokens=10)


class PrefixLlama:
    """Enough of llama_cpp.Llama for begin(): one token per character."""
    def __init__(self):
        self.n_tokens, self.evaluated, self.resets = 0, [], 0

    def tokenize(self, text, add_bos=True, special=False):
        return list(text)

    def reset(self):
        self.resets += 1
        self.n_tokens = 0

    def eval(self, tokens):
        self.evaluated.append(bytes(tokens).decode())
        self.n_tokens += len(tokens)


def _render(messages):
    return "".join(f"<{m['role']}>{m['content']}</{m['role']}>" for m in messages) + "<assistant>"


def test_begin_evaluates_the_system_prompt_once_and_goes_back_to_it_for_each_question():
    fake = PrefixLlama()
    m = LlamaChatModel("unused", 8192, 6, 42, SAMPLING, False, llama=fake, render=_render)
    assert m.begin("SYS") == "evaluated"
    assert fake.evaluated == ["<system>SYS</system><user>"] and fake.n_tokens == 26
    fake.n_tokens = 400  # a question later: the cache holds the system prompt and that conversation
    assert m.begin("SYS") == "cached"
    assert fake.evaluated == ["<system>SYS</system><user>"] and fake.n_tokens == 26  # back to the system prompt only
    m.begin("OTHER")
    assert fake.evaluated[-1] == "<system>OTHER</system><user>" and fake.resets == 2


def test_begin_without_a_chat_template_starts_every_question_from_nothing():
    fake = PrefixLlama()
    m = LlamaChatModel("unused", 8192, 6, 42, SAMPLING, False, llama=fake, render=None)
    fake.n_tokens = 300
    assert m.begin("SYS") == "reset"
    assert fake.n_tokens == 0 and fake.evaluated == []


def test_count_tokens_uses_the_models_tokenizer():
    m = LlamaChatModel("unused", 8192, 6, 42, SAMPLING, False, llama=PrefixLlama(), render=None)
    assert m.count_tokens("abc") == 3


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
                    {"role": "user", "content": "Show flow case-001773."}], max_tokens=200, schema=action_schema(None))
    assert parse_json_object(c.content)["action"] in ACTIONS  # a valid action; which one is the prompt's business
    assert c.completion_tokens > 0 and c.prompt_tokens > 0


@pytest.mark.slow
def test_real_model_gives_the_same_reply_to_the_same_question_after_other_questions():
    """Reproducibility: each question starts from the state saved after the system prompt."""
    m = LlamaChatModel.from_config(load_config(REPO / "configs" / "system.json"))
    system = {"role": "system", "content": "Reply with one JSON action."}

    def ask(text):
        m.begin(system["content"])
        return m.complete([system, {"role": "user", "content": text}], max_tokens=60, schema=action_schema(None)).content

    first = ask("Show flow case-001773.")
    ask("How many flows use port 21?")
    assert ask("Show flow case-001773.") == first


_EVERY_GRAMMAR = """
import json, sys
from llama_cpp import Llama
from system.agent import NOTES_SCHEMA, action_schema, answer_only_schema
from system.categories import CATEGORY_NAMES
llm = Llama(model_path=sys.argv[1], n_ctx=512, n_threads=6, verbose=False, seed=1)
llm.create_chat_completion(messages=[{"role": "user", "content": "Reply in JSON. /no_think"}], max_tokens=4,
                           response_format={"type": "json_object", "schema": NOTES_SCHEMA})  # compaction notes
for category in (None, *CATEGORY_NAMES):
  for fmt in ("thought", "plan"):
    for schema in (action_schema(category, reply_format=fmt), answer_only_schema(category, reply_format=fmt),
                   action_schema(category, reply_format=fmt, tools=("tool_guide",))):
        llm.create_chat_completion(messages=[{"role": "user", "content": "Reply in JSON. /no_think"}], max_tokens=4,
                                   response_format={"type": "json_object", "schema": schema})
print("every grammar ran")
"""


@pytest.mark.slow
def test_every_grammar_runs_in_llama_cpp():
    """llama.cpp crashes the whole process on some grammars (long length limits did), so each runs in a child."""
    import subprocess
    import sys
    cfg = load_config(REPO / "configs" / "system.json")
    done = subprocess.run([sys.executable, "-c", _EVERY_GRAMMAR, str(cfg.model_path)], capture_output=True, text=True,
                          env={"PYTHONPATH": str(REPO / "src"), "PATH": "/usr/bin:/bin"}, timeout=600)
    assert done.returncode == 0 and "every grammar ran" in done.stdout, done.stderr[-2000:]
