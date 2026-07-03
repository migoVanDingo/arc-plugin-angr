"""Tool context shared by all angr tools — carries the engine + event shim."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from arc_plugin_angr.engine import AngrEngine


@dataclass
class ToolContext:
    engine: AngrEngine
    _bus: Any = None

    def bind_bus(self, bus: Any) -> None:
        self._bus = bus

    def emit(self, event_type: str, payload: dict[str, Any], *, stage: str = "tool") -> None:
        if self._bus is None:
            return
        from arc_plugin_angr.tools._base import make_event

        evt = make_event(event_type, payload, stage)
        if evt is not None:
            self._bus.emit(evt)
