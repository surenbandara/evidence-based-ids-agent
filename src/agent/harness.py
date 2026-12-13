"""The investigation loop: one model turn, one checked action, one traced tool call at a time (spec 6.1, 6.3).

The harness, not the model, runs tools, numbers the evidence, validates the final assessment and fills in every
field the model must not author (detector block, status, budgets used, rerun command).
"""
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FuturesTimeout
from dataclasses import asdict, dataclass

from agent.config import TOOL_NAMES
from agent.llm import ContextFull
from agent.observations import render_observation
from agent.prompts import (ASSESSMENT_REQUEST, CLOSING_REQUEST, rejection_message, revision_request, system_prompt,
                           task_message)
from agent.schemas import ACTION_SCHEMA, ASSESSMENT_SCHEMA, ParseError, parse_json_object
from agent.tools import ArgumentError, ToolError
from agent.trace import now_iso
from agent.validate import validate_assessment


@dataclass
class Evidence:
    evidence_id: str
    tool: str
    arguments: dict
    status: str            # ok, error or timeout
    result: dict | None
    error: str | None
    caller: str            # model or harness
    injected: bool = False


@dataclass
class InvestigationResult:
    assessment: dict
    evidence: dict[str, Evidence]
    messages: list[dict]


class _Reject(Exception):
    """The model's turn is not acted on; it is told why."""


class _Stop(Exception):
    """The investigation ends. Budget stops (except context_window) get one closing request first."""

    def __init__(self, status: str, reason: str) -> None:
        super().__init__(reason)
        self.status, self.reason = status, reason


def fallback_assessment(reason: str, evidence: dict[str, Evidence]) -> dict:
    """Written by the harness when the model gives no usable assessment: always insufficient_evidence."""
    listing = "; ".join(f"{eid} {e.tool} ({e.status})" for eid, e in evidence.items()) or "none"
    uncertainty = [{"claim": f"The investigation ended without a usable assessment ({reason}). "
                             f"Evidence gathered: {listing}.", "evidence_ids": list(evidence)}] if evidence else []
    return {"decision": "insufficient_evidence", "certainty": "low", "certainty_reason": f"harness fallback: {reason}",
            "justification": {"observed_behaviour": [],
                              "model_evidence": {"explained_class": None, "output_scale": "probability", "claims": []},
                              "security_interpretation": [], "uncertainty": uncertainty}}


class _Investigation:
    def __init__(self, case_id, config, model, toolbox, trace, run_id, clock) -> None:
        self.case_id, self.config, self.model, self.toolbox, self.trace, self.clock = \
            case_id, config, model, toolbox, trace, clock
        self.investigation_id = f"{run_id}-{case_id}"
        self.budgets = config.budgets
        self.evidence: dict[str, Evidence] = {}
        self.messages: list[dict] = []
        self.step = 0
        self._call_counter = 0
        self.tool_calls = self.model_calls = self.prompt_tokens = self.completion_tokens = 0
        self.assessment: dict | None = None
        self.validation: dict | None = None
        self.started = clock()

    # ---- bookkeeping -------------------------------------------------------------------------------------------
    def _event(self, **fields) -> dict:
        self._call_counter += 1
        return self.trace.event(investigation_id=self.investigation_id, call_id=f"C{self._call_counter}",
                                step=self.step, **fields)

    def _has_ok(self, tool: str) -> bool:
        return any(e.tool == tool and e.status == "ok" for e in self.evidence.values())

    def detector_available(self) -> bool:
        """Decision 9: not switched off, and no run_detector call has failed in this investigation."""
        return "run_detector" not in self.config.unavailable_tools and not any(
            e.tool == "run_detector" and e.status != "ok" for e in self.evidence.values())

    # ---- tools -------------------------------------------------------------------------------------------------
    def run_tool(self, name: str, args: dict, caller: str) -> Evidence:
        timestamp, start = now_iso(), time.perf_counter()
        result = error = None
        injected = False
        timeout = self.budgets.tool_timeout_seconds
        executor = ThreadPoolExecutor(max_workers=1)
        try:
            result, status = executor.submit(self.toolbox.run, name, args).result(timeout=timeout), "ok"
        except FuturesTimeout:
            status, error = "timeout", f"no result within {timeout:g} s"
        except ToolError as exc:
            status, error, injected = "error", str(exc), exc.injected
        finally:
            executor.shutdown(wait=False, cancel_futures=True)  # a stuck tool is abandoned, not waited for
        self.tool_calls += 1
        ev = Evidence(f"E{len(self.evidence) + 1}", name, dict(args), status, result, error, caller, injected)
        self.evidence[ev.evidence_id] = ev
        self._event(type="tool", caller=caller, tool=name, arguments=dict(args), status=status,
                    duration_ms=(time.perf_counter() - start) * 1000, evidence_id=ev.evidence_id,
                    result=result if status == "ok" else {"error": error}, timestamp=timestamp, injected=injected)
        return ev

    def observe(self, ev: Evidence) -> str:
        return render_observation(ev.evidence_id, ev.tool, ev.status, ev.result, ev.error,
                                  self.config.observation_format)

    # ---- model -------------------------------------------------------------------------------------------------
    def ask(self, purpose: str, max_tokens: int, schema: dict | None, deadline: float | None = None):
        timestamp = now_iso()
        self.model_calls += 1
        try:
            completion = self.model.complete(self.messages, max_tokens=max_tokens, schema=schema, deadline=deadline)
        except ContextFull as exc:
            self._event(type="model", caller="harness", status="error", duration_ms=0.0,
                        arguments={"purpose": purpose}, result={"error": f"context window full: {exc}"},
                        timestamp=timestamp)
            raise _Stop("budget_exhausted", "context_window") from exc
        self.prompt_tokens += completion.prompt_tokens
        self.completion_tokens += completion.completion_tokens
        self.messages.append({"role": "assistant", "content": completion.content})  # thinking never goes back
        return completion, timestamp

    def log_model(self, completion, timestamp: str, status: str, purpose: str, error: str | None = None) -> None:
        result = {"content": completion.content, "thinking": completion.thinking,
                  "finish_reason": completion.finish_reason}
        if error:
            result["error"] = error
        self._event(type="model", caller="harness", status=status, duration_ms=completion.seconds * 1000,
                    arguments={"purpose": purpose}, result=result, timestamp=timestamp,
                    tokens={"prompt": completion.prompt_tokens, "completion": completion.completion_tokens})

    def _schema(self, schema: dict) -> dict | None:
        return schema if self.config.constrained_output else None

    @staticmethod
    def parse_action(content: str) -> tuple[str, dict]:
        try:
            obj = parse_json_object(content)
        except ParseError as exc:
            raise _Reject(f"no JSON action found ({exc})") from exc
        name = obj.get("action")
        if name not in TOOL_NAMES + ("final",):
            raise _Reject(f"unknown action {name!r}; use one of {', '.join(TOOL_NAMES)} or final")
        args = obj.get("args", {})
        if not isinstance(args, dict):
            raise _Reject("args must be a JSON object")
        return name, args

    # ---- the loop ----------------------------------------------------------------------------------------------
    def loop(self) -> None:
        b = self.budgets
        rejections, reminded = 0, False
        while True:
            self.check_budgets()
            self.step += 1
            max_tokens = min(b.max_tokens_per_call, b.max_completion_tokens - self.completion_tokens)
            completion, ts = self.ask("action", max_tokens, self._schema(ACTION_SCHEMA),
                                      deadline=self.started + b.wall_seconds)
            if completion.finish_reason == "deadline":
                self.log_model(completion, ts, "timeout", "action", "cut off at the wall-time deadline")
                raise _Stop("budget_exhausted", "wall_time")
            try:
                name, args = self.parse_action(completion.content)
                if name == "final":
                    if self.detector_available() and not self._has_ok("run_detector"):
                        if reminded:
                            self.log_model(completion, ts, "rejected", "action", "final before the detector")
                            raise _Stop("agent_error", "final_before_detector")
                        reminded = True
                        raise _Reject("run the detector first")
                else:
                    args = self.toolbox.check(name, args, self.case_id)
                    if sum(e.tool == name and e.status != "ok" for e in self.evidence.values()) >= 2:
                        raise _Reject(f"{name} has failed twice and will not be run again")
            except (_Reject, ArgumentError) as exc:
                self.log_model(completion, ts, "rejected", "action", str(exc))
                self.messages.append({"role": "user", "content": rejection_message(str(exc))})
                rejections += 1
                if rejections >= 2:
                    raise _Stop("agent_error", "invalid_actions") from exc
                continue
            if name != "final" and self.tool_calls >= b.max_tool_calls:
                self.log_model(completion, ts, "rejected", "action", "tool-call budget exhausted; the call was not run")
                raise _Stop("budget_exhausted", "tool_calls")
            self.log_model(completion, ts, "ok", "action")
            rejections = 0
            if name == "final":
                self.final_assessment(ASSESSMENT_REQUEST)
                return
            self.messages.append({"role": "user", "content": self.observe(self.run_tool(name, args, "model"))})

    def check_budgets(self) -> None:
        """Before each action turn. The tool-call budget is checked when a tool action arrives."""
        b = self.budgets
        if self.model_calls >= b.max_model_calls:
            raise _Stop("budget_exhausted", "model_calls")
        if self.completion_tokens >= b.max_completion_tokens:
            raise _Stop("budget_exhausted", "completion_tokens")
        if self.clock() - self.started >= b.wall_seconds:
            raise _Stop("budget_exhausted", "wall_time")

    def validate(self, assessment: dict) -> dict:
        start = time.perf_counter()
        validation = validate_assessment(assessment, {eid: asdict(e) for eid, e in self.evidence.items()},
                                         self.detector_available())
        self._event(type="validation", caller="harness", status="ok",
                    duration_ms=(time.perf_counter() - start) * 1000, result=validation)
        return validation

    def final_assessment(self, request: str) -> None:
        """Ask for the assessment, validate it, and allow one revision; keep the last one that parsed."""
        self.messages.append({"role": "user", "content": request})
        for attempt in range(2):
            completion, ts = self.ask("assessment", self.budgets.max_tokens_final, self._schema(ASSESSMENT_SCHEMA))
            try:
                candidate = parse_json_object(completion.content)
            except ParseError as exc:
                self.log_model(completion, ts, "rejected", "assessment", str(exc))
                errors = [{"check": 1, "section": None, "index": None,
                           "message": f"the reply was not a JSON object ({exc})"}]
            else:
                self.log_model(completion, ts, "ok", "assessment")
                self.assessment, self.validation = candidate, self.validate(candidate)
                if self.validation["status"] != "fail":
                    return
                errors = self.validation["errors"]
            if attempt == 0:
                self.messages.append({"role": "user", "content": revision_request(errors)})
        if self.assessment is None:
            raise _Stop("agent_error", "unparseable_assessment")

    def closing(self) -> None:
        """Decision 5: one closing request, outside the model-call budget and with no deadline.

        Kept only if it validates; otherwise the harness writes the fallback.
        """
        self.messages.append({"role": "user", "content": CLOSING_REQUEST})
        try:
            completion, ts = self.ask("closing", self.budgets.max_tokens_final, self._schema(ASSESSMENT_SCHEMA))
        except _Stop:
            return
        try:
            candidate = parse_json_object(completion.content)
        except ParseError as exc:
            self.log_model(completion, ts, "rejected", "closing", str(exc))
            return
        self.log_model(completion, ts, "ok", "closing")
        validation = self.validate(candidate)
        if validation["status"] in ("pass", "pass_with_warnings"):
            self.assessment, self.validation = candidate, validation

    # ---- start and finish --------------------------------------------------------------------------------------
    def run(self) -> InvestigationResult:
        self.model.reset()
        prefetched = [self.observe(self.run_tool(t, {"case_id": self.case_id}, "harness"))
                      for t in self.config.prefetch]
        self.messages = [{"role": "system", "content": system_prompt(self.toolbox.names, self.config.constrained_output)},
                         {"role": "user", "content": task_message(self.case_id, prefetched)}]
        try:
            self.loop()
            status, reason = "completed", None
        except _Stop as stop:
            status, reason = stop.status, stop.reason
            if reason == "context_window":
                self.assessment = None  # no closing request: the prompt no longer fits
            elif status == "budget_exhausted":
                self.closing()
        return self.finish(status, reason)

    def finish(self, status: str, reason: str | None) -> InvestigationResult:
        if self.assessment is None:
            assessment, authored_by = fallback_assessment(reason or "no assessment", self.evidence), "harness"
            validation = self.validate(assessment)
        else:
            assessment, authored_by, validation = dict(self.assessment), "model", self.validation
        detector = [e for e in self.evidence.values() if e.tool == "run_detector" and e.status == "ok"]
        det = detector[-1] if detector else None
        assessment.update({
            "investigation_id": self.investigation_id, "case_id": self.case_id, "config": self.config.name,
            "detector": None if det is None else {
                "predicted_class": det.result["predicted_class"], "class_scores": det.result["class_scores"],
                "runner_up": det.result["runner_up"], "margin": det.result["margin"],
                "low_margin": det.result["low_margin"], "model_id": det.result["model_id"],
                "evidence_id": det.evidence_id},
            "status": status, "stop_reason": reason, "authored_by": authored_by, "validation": validation,
            "budgets_used": {"tool_calls": self.tool_calls, "model_calls": self.model_calls,
                             "prompt_tokens": self.prompt_tokens, "completion_tokens": self.completion_tokens,
                             "seconds": self.clock() - self.started},
            "rerun": f"python -m agent.investigate --case {self.case_id} --config {self.config.source_path}",
        })
        self._event(type="final", caller="harness", status="ok", duration_ms=0.0, result=assessment,
                    messages=list(self.messages))
        return InvestigationResult(assessment, dict(self.evidence), list(self.messages))


def investigate(case_id, config, model, toolbox, trace, run_id, clock=time.monotonic) -> InvestigationResult:
    return _Investigation(case_id, config, model, toolbox, trace, run_id, clock).run()
