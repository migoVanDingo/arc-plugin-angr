"""Tools against a FakeEngine: formatting, arg passing, events, error mapping."""
from __future__ import annotations

import pytest

from arc_plugin_angr.engine import EngineUnavailable
from arc_plugin_angr.tools import ToolContext
from arc_plugin_angr.tools._base import ToolError
from arc_plugin_angr.tools.analysis import AngrDescribe, AngrReachable, AngrSolve


def ctx(fake_engine, bus=None):
    c = ToolContext(engine=fake_engine)
    if bus is not None:
        c.bind_bus(bus)
    return c


def test_describe_formats(fake_engine):
    fake_engine.describe_result = {
        "arch": "AMD64", "bits": 64, "endness": "LE", "entry": "0x100000630",
        "base_addr": "0x100000000", "pic": True, "linked": "dynamic",
        "has_main": False, "input_imports": ["scanf", "fgets"], "import_count": 12,
    }
    out = AngrDescribe(ctx(fake_engine)).execute({"binary": "/bin/x", "base_addr": "0x100000000"})
    assert "AMD64" in out and "0x100000000" in out and "scanf" in out
    assert fake_engine.describe_calls[-1] == ("/bin/x", "0x100000000")


def test_describe_requires_binary(fake_engine):
    with pytest.raises(ToolError):
        AngrDescribe(ctx(fake_engine)).execute({})


def test_solve_reached_formats_input(fake_engine, bus):
    fake_engine.solve_result = {
        "reached": True,
        "input": {"source": "argv", "bytes_len": 5, "hex": "6162636465", "ascii": "abcde"},
        "stdout": "win\n",
        "found_address": "0x401000",
        "stats": {"steps": 12, "seconds": 0.4},
    }
    out = AngrSolve(ctx(fake_engine, bus)).execute(
        {"binary": "b", "find": "0x401000", "input": {"source": "argv", "length": 5}}
    )
    assert "REACHED" in out and "abcde" in out and "6162636465" in out
    assert "angr.solved" in bus.types()
    # the request reached the engine with the right source
    assert fake_engine.solve_calls[-1].input.source == "argv"


def test_solve_not_reached_formats_reason(fake_engine):
    fake_engine.solve_result = {
        "reached": False, "reason": "timeout",
        "stats": {"steps": 99, "active": 40, "deadended": 3, "seconds": 60.0},
    }
    out = AngrSolve(ctx(fake_engine)).execute({"binary": "b", "find": "0x1"})
    assert "NOT reached" in out and "timeout" in out


def test_solve_bad_spec_becomes_tool_error(fake_engine):
    with pytest.raises(ToolError):
        AngrSolve(ctx(fake_engine)).execute({"binary": "b"})  # missing find


def test_engine_unavailable_becomes_tool_error(fake_engine):
    fake_engine.raise_exc = EngineUnavailable("angr is not installed")
    with pytest.raises(ToolError) as ei:
        AngrDescribe(ctx(fake_engine)).execute({"binary": "b"})
    assert "not installed" in str(ei.value)


def test_reachable_wraps_solve(fake_engine):
    fake_engine.solve_result = {
        "reached": True,
        "input": {"source": "stdin", "bytes_len": 3, "hex": "414243", "ascii": "ABC"},
        "found_address": "0x401000", "stats": {"steps": 3, "seconds": 0.1},
    }
    out = AngrReachable(ctx(fake_engine)).execute({"binary": "b", "target": "0x401000"})
    assert "REACHABLE" in out
    assert fake_engine.solve_calls[-1].find == ["0x401000"]
