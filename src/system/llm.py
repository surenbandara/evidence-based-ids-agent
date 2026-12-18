"""The local LLM: a GGUF model (Qwen3-1.7B by default) through llama-cpp-python on the CPU.

Each question starts from the same state: begin() evaluates the system prompt once, on its own, and for every later
question cuts the model's cache back to it. The question and everything after it are then evaluated the same way
every time, so the same question gives the same reply (same settings, same machine), and the system prompt is not
read again for each question.
"""
import os
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable


@dataclass
class Completion:
    content: str            # the reply after any <think> block
    thinking: str | None    # the thinking text, kept for the trace only
    raw: str
    prompt_tokens: int
    completion_tokens: int
    seconds: float
    finish_reason: str      # "stop" or "length"


class ContextFull(RuntimeError):
    """The conversation no longer fits in the context window."""


_THINK = re.compile(r"<think>(.*?)</think>", re.DOTALL)


def split_thinking(text: str) -> tuple[str | None, str]:
    m = _THINK.search(text)
    if m:
        thinking = m.group(1).strip()
        return (thinking or None), text[m.end():].strip()
    if "<think>" in text:  # stopped while still thinking
        return text.split("<think>", 1)[1].strip() or None, ""
    return None, text.strip()


def prepare_messages(messages: list[dict], thinking: bool) -> list[dict]:
    """Copies; with thinking off, Qwen3's soft switch /no_think goes on the last user message."""
    out = [dict(m) for m in messages]
    if not thinking:
        for m in reversed(out):
            if m["role"] == "user":
                m["content"] = f"{m['content']} /no_think"
                break
    return out


def template_renderer(llama) -> Callable[[list[dict]], str] | None:
    """The prompt text llama-cpp builds from messages with the model's own chat template, or None if the model
    has none (then begin() cannot keep the system prompt and every question starts from nothing)."""
    if getattr(llama, "chat_format", None) != "chat_template.default":
        return None
    from llama_cpp.llama_chat_format import Jinja2ChatFormatter

    def text(token_id):
        return llama._model.token_get_text(token_id) if token_id != -1 else ""

    formatter = Jinja2ChatFormatter(template=llama.metadata["tokenizer.chat_template"],
                                    eos_token=text(llama.token_eos()), bos_token=text(llama.token_bos()))
    return lambda messages: formatter(messages=messages).prompt


class LlamaChatModel:
    def __init__(self, model_path, n_ctx: int, n_threads: int, seed: int, sampling: dict, thinking: bool,
                 llama=None, render="template") -> None:
        if llama is None:
            from llama_cpp import Llama
            llama = Llama(model_path=str(Path(model_path)), n_ctx=n_ctx, n_threads=n_threads, n_gpu_layers=0,
                          seed=seed, verbose=False)
        self.llama, self.seed, self.sampling, self.thinking = llama, seed, dict(sampling), thinking
        self.render = template_renderer(llama) if render == "template" else render
        self._prefix: list[int] | None = None  # the system prompt's tokens, evaluated and kept in the cache

    def _system_prefix(self, system_prompt: str) -> list[int]:
        """The tokens every conversation with this system prompt starts with: the prompt text up to where the
        user's question begins."""
        texts = [self.render([{"role": "system", "content": system_prompt}, {"role": "user", "content": q}])
                 for q in ("a", "b")]
        return list(self.llama.tokenize(os.path.commonprefix(texts).encode("utf-8"), special=True))

    def begin(self, system_prompt: str) -> str:
        """Put the model back to the state right after the system prompt, before each question. Returns what was
        done: "evaluated" (the system prompt was read now: the warm-up), "cached" (kept from an earlier question) or
        "reset" (no chat template: the question starts from nothing)."""
        if self.render is None:
            self.llama.reset()
            return "reset"
        prefix = self._system_prefix(system_prompt)
        if prefix != self._prefix:
            self.llama.reset()
            self.llama.eval(prefix)
            self._prefix = prefix
            return "evaluated"
        # keep only the system prompt's part of the cache; llama-cpp reuses it and evaluates the rest
        self.llama.n_tokens = len(prefix)
        return "cached"

    def count_tokens(self, text: str) -> int:
        return len(self.llama.tokenize(text.encode("utf-8"), add_bos=False, special=True))

    @classmethod
    def from_config(cls, config) -> "LlamaChatModel":
        return cls(config.model_path, config.n_ctx, config.n_threads, config.seed, config.sampling, config.thinking)

    def complete(self, messages: list[dict], *, max_tokens: int, schema: dict | None = None) -> Completion:
        """One reply; with a schema, the output is grammar-constrained to that JSON shape."""
        kwargs = dict(messages=prepare_messages(messages, self.thinking), max_tokens=max_tokens, seed=self.seed,
                      **self.sampling)
        if schema is not None:
            kwargs["response_format"] = {"type": "json_object", "schema": schema}
        start = time.monotonic()
        try:
            out = self.llama.create_chat_completion(**kwargs)
        except ValueError as exc:
            if "exceed context window" in str(exc):
                raise ContextFull(str(exc)) from exc
            raise
        raw = out["choices"][0]["message"].get("content") or ""
        thinking, content = split_thinking(raw)
        usage = out.get("usage") or {}
        return Completion(content=content, thinking=thinking, raw=raw,
                          prompt_tokens=int(usage.get("prompt_tokens", 0)),
                          completion_tokens=int(usage.get("completion_tokens", 0)),
                          seconds=time.monotonic() - start,
                          finish_reason=out["choices"][0].get("finish_reason") or "stop")
