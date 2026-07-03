"""Lifecycle: build -> session start -> tools -> session end."""
from __future__ import annotations

from arc_plugin_angr.plugin import build


def test_session_registers_three_tools(build_ctx, session_ctx):
    plugin = build({}, build_ctx)
    assert plugin.name == "angr"
    assert plugin.provides_tools() == []

    plugin.on_session_start(session_ctx)
    names = [t.name for t in plugin.provides_tools()]
    assert names == ["angr_describe", "angr_solve", "angr_reachable"]
    assert all(n.startswith("angr_") for n in names)


def test_session_start_emits_ready(build_ctx, session_ctx, bus):
    plugin = build({}, build_ctx)
    plugin.on_session_start(session_ctx)
    assert "angr.ready" in bus.types()


def test_session_end_clears_tools(build_ctx, session_ctx):
    plugin = build({}, build_ctx)
    plugin.on_session_start(session_ctx)
    assert plugin.provides_tools()
    plugin.on_session_end(session_ctx, None)
    assert plugin.provides_tools() == []


def test_tools_expose_valid_schemas(build_ctx, session_ctx):
    plugin = build({}, build_ctx)
    plugin.on_session_start(session_ctx)
    for t in plugin.provides_tools():
        s = t.input_schema
        assert hasattr(s, "properties") and hasattr(s, "required")
