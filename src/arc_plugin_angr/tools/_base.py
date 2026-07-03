"""Shared plumbing for angr tools: arc.plugin_api import guards + the
engine-error -> ToolError mapper."""
from __future__ import annotations

from typing import Any

try:
    from arc.plugin_api import ToolError, ToolInputSchema
except ImportError:  # pragma: no cover — tests / wheel-inspection without arc
    class ToolError(Exception):  # type: ignore[no-redef]
        pass

    class ToolInputSchema:  # type: ignore[no-redef]
        def __init__(self, properties: dict, required: list) -> None:
            self.properties = properties
            self.required = required

        def to_json_schema(self) -> dict:
            return {
                "type": "object",
                "properties": self.properties,
                "required": self.required,
            }


def make_event(event_type: str, payload: dict[str, Any], stage: str) -> Any:
    try:
        from arc.plugin_api import RuntimeEvent
    except ImportError:  # pragma: no cover
        return None
    return RuntimeEvent(type=event_type, payload=payload, stage=stage)


def guard_engine(fn):
    """Run an engine call; map engine/spec failures to ToolError."""
    from arc_plugin_angr.engine import EngineError, EngineUnavailable
    from arc_plugin_angr.spec import SpecError

    try:
        return fn()
    except (EngineUnavailable, EngineError, SpecError) as exc:
        raise ToolError(str(exc)) from exc
