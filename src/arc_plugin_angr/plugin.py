"""AngrPlugin — the class arc loads via the `arc.plugins` entry point.

Session-scoped (Shape A): owns one AngrEngine (which caches per-binary angr
Projects — expensive to build) for the session, and contributes the angr tools
bound to it. We register tools unconditionally even if angr isn't importable;
the engine raises a clear ToolError on first use in that case.
"""
from __future__ import annotations

from typing import Any

try:
    from arc.plugin_api import (
        PluginBuildContext,
        RuntimeEvent,
        SessionContext,
        Tool,
        TurnOutcome,
    )
except ImportError:  # pragma: no cover — installable / inspectable without arc
    PluginBuildContext = Any  # type: ignore[misc, assignment]
    RuntimeEvent = Any        # type: ignore[misc, assignment]
    SessionContext = Any      # type: ignore[misc, assignment]
    Tool = Any                # type: ignore[misc, assignment]
    TurnOutcome = Any         # type: ignore[misc, assignment]

from arc_plugin_angr.engine import AngrEngine
from arc_plugin_angr.tools import ToolContext
from arc_plugin_angr.tools.analysis import AngrDescribe, AngrReachable, AngrSolve

_TOOL_CLASSES = (AngrDescribe, AngrSolve, AngrReachable)


class AngrPlugin:
    name = "angr"

    def __init__(self) -> None:
        self._engine = AngrEngine()
        self._ctx = ToolContext(engine=self._engine)
        self._bus: Any = None
        self._tools: list[Any] = []

    def bind_bus(self, bus: Any) -> None:
        self._bus = bus
        self._ctx.bind_bus(bus)

    def on_session_start(self, ctx: SessionContext) -> None:
        self._tools = [cls(self._ctx) for cls in _TOOL_CLASSES]
        self._emit("angr.ready", {"tools": [t.name for t in self._tools]})

    def on_session_end(self, ctx: SessionContext, outcome: TurnOutcome | None) -> None:
        self._tools = []

    def provides_tools(self) -> list[Tool]:
        return list(self._tools)

    def _emit(self, event_type: str, payload: dict[str, Any]) -> None:
        if self._bus is None:
            return
        self._bus.emit(RuntimeEvent(type=event_type, payload=payload, stage="plugin"))


def build(config: dict, build_ctx: PluginBuildContext) -> AngrPlugin:
    plugin = AngrPlugin()
    if getattr(build_ctx, "bus", None) is not None:
        plugin.bind_bus(build_ctx.bus)
    return plugin
