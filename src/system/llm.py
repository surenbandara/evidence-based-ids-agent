"""The local LLM: a GGUF model (Qwen3-1.7B by default) through llama-cpp-python on the CPU."""
import re
import time
from dataclasses import dataclass
from pathlib import Path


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


class LlamaChatModel:
    def __init__(self, model_path, n_ctx: int, n_threads: int, seed: int, sampling: dict, thinking: bool,
                 llama=None) -> None:
        if llama is None:
            from llama_cpp import Llama
            llama = Llama(model_path=str(Path(model_path)), n_ctx=n_ctx, n_threads=n_threads, n_gpu_layers=0,
                          seed=seed, verbose=False)
        self.llama, self.seed, self.sampling, self.thinking = llama, seed, dict(sampling), thinking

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
