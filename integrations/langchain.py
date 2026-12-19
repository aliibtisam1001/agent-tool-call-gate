"""Optional LangChain callback; the framework class is loaded on first use."""

from __future__ import annotations

import json
import threading
from dataclasses import replace

from . import _extract_text, _gate_lock, _observe, _resolve
from .errors import GateApprovalRequiredError, GateBlockedError
from .langgraph import _approved, _sync_approval

_class_lock = threading.Lock()

# How many decisions the handler retains (redacted copies; see
# on_tool_start). How many read results may wait for their on_tool_end
# before the oldest is dropped. Both bounds keep a long-running handler
# from growing without limit (Phase 6 review, Codex finding 9). The
# pending-read bound is only reached when a run's on_tool_error is
# never dispatched (a sibling callback failed in on_tool_start while
# the tool body also failed); dropping the oldest entry then loses
# that read's taint, which is the documented price of the bound.
_MAX_STORED_DECISIONS = 256
_MAX_PENDING_READS = 1024


def __getattr__(name: str):
    if name != "GateCallbackHandler":
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    with _class_lock:
        if name not in globals():
            globals()[name] = _make_handler_class()
        return globals()[name]


def _make_handler_class():
    try:
        from langchain_core.callbacks import BaseCallbackHandler
    except ImportError as exc:
        raise ImportError(
            "LangChain integration requires langchain-core: pip install langchain-core"
        ) from exc

    class GateCallbackHandler(BaseCallbackHandler):
        """Fail closed on denied and unapproved LangChain tool calls."""

        raise_error = True

        def __init__(self, gate, *, on_ask=None, agent_id="langchain"):
            self.gate = gate
            self.on_ask = on_ask
            self.agent_id = agent_id
            self.decisions = []
            self._reads = {}
            self._lock = _gate_lock(gate)

        def on_tool_start(
            self, serialized, input_str, *, run_id, parent_run_id=None,
            tags=None, metadata=None, inputs=None, **kwargs,
        ):
            name = serialized.get("name") if isinstance(serialized, dict) else None
            if not isinstance(name, str) or not name:
                # No tool name to evaluate: fail closed instead of
                # returning silently while LangChain executes the tool
                # unchecked and unaudited. The empty-name evaluation
                # records the denial in the audit log; the error
                # carries a deny decision either way.
                with self._lock:
                    decision = self.gate.evaluate(
                        tool="",
                        arguments=inputs if isinstance(inputs, dict) else {},
                        call_id=str(run_id),
                        agent_id=self.agent_id,
                    )
                    if decision.verdict != "deny":
                        decision = replace(
                            decision, verdict="deny", reasons=["input_invalid"]
                        )
                    self._store(decision)
                raise GateBlockedError(decision)
            if isinstance(inputs, dict):
                arguments = inputs
            else:
                try:
                    parsed = json.loads(input_str)
                except (TypeError, ValueError):
                    parsed = None
                if isinstance(parsed, dict):
                    arguments = parsed
                else:
                    # The tool will execute with arguments this callback
                    # cannot see (a bare string for a single-argument
                    # tool): fail closed instead of evaluating {} while
                    # the tool receives the real input (Phase 6 review,
                    # Codex finding 2). The {} evaluation is recorded
                    # in the audit log; the error carries a deny
                    # decision describing the unparseable input.
                    with self._lock:
                        decision = self.gate.evaluate(
                            tool=name,
                            arguments={},
                            call_id=str(run_id),
                            agent_id=self.agent_id,
                        )
                        self._store(decision)
                    if decision.verdict != "deny":
                        decision = replace(
                            decision, verdict="deny", reasons=["input_invalid"]
                        )
                    raise GateBlockedError(decision)
            with self._lock:
                decision = self.gate.evaluate(
                    tool=name, arguments=arguments, call_id=str(run_id), agent_id=self.agent_id
                )
                self._store(decision)
            if decision.verdict == "deny":
                raise GateBlockedError(decision)
            if decision.verdict == "ask":
                approval = _sync_approval(self.on_ask, decision)
                if not _approved(approval) or not _resolve(self.gate, self._lock, decision, approval):
                    raise GateApprovalRequiredError(decision)
            elif decision.verdict != "allow":
                raise GateBlockedError(decision)
            # Classify with the raw tool name from the run, never the
            # decision's sanitised name: sanitising is many-to-one, so
            # a non-read whose name redacts to the same token as a
            # read must not be retained as a pending read.
            if self.gate.is_read_tool(name):
                with self._lock:
                    self._reads[str(run_id)] = (decision, name)
                    while len(self._reads) > _MAX_PENDING_READS:
                        self._reads.pop(next(iter(self._reads)))

        def _store(self, decision):
            """Retain a decision without its raw arguments.

            Decision.checked_arguments can hold a live credential, so
            the retained copy carries the redacted arguments instead
            (Phase 6 review, Codex finding 9). Verdict, tool, reasons
            and risk are kept. The list is bounded; the oldest entry
            is dropped past the cap.
            """
            stored = replace(decision, checked_arguments=decision.redacted_arguments)
            self.decisions.append(stored)
            if len(self.decisions) > _MAX_STORED_DECISIONS:
                del self.decisions[: len(self.decisions) - _MAX_STORED_DECISIONS]

        def on_tool_end(self, output, *, run_id, **kwargs):
            with self._lock:
                entry = self._reads.pop(str(run_id), None)
            if entry is not None:
                decision, name = entry
                # The output may be the tool's raw return (a string)
                # or a ToolMessage (tool-call input shape): extract
                # text from either, including content blocks. A result
                # with no extractable text cannot be observed through
                # a callback (there is no way to withhold it), which
                # is a documented residual in docs/INTEGRATIONS.md.
                content = getattr(output, "content", output)
                text = _extract_text(content)
                if text is not None:
                    _observe(self.gate, self._lock, decision, text, name)

        def on_tool_error(self, error, *, run_id, **kwargs):
            with self._lock:
                self._reads.pop(str(run_id), None)

    GateCallbackHandler.__qualname__ = "GateCallbackHandler"
    return GateCallbackHandler
