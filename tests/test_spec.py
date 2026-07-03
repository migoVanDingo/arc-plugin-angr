"""SolveRequest / InputSpec parsing + validation — the schema contract."""
from __future__ import annotations

import pytest

from arc_plugin_angr.spec import SolveRequest, SpecError


def test_minimal_request_ok():
    req = SolveRequest.from_dict({"binary": "/bin/x", "find": "0x401000"})
    assert req.find == ["0x401000"]
    assert req.input.source == "stdin"
    assert req.entry == "auto"


def test_find_string_coerced_to_list():
    req = SolveRequest.from_dict({"binary": "b", "find": "main"})
    assert req.find == ["main"]


def test_find_list_preserved():
    req = SolveRequest.from_dict({"binary": "b", "find": ["a", "b"], "avoid": ["c"]})
    assert req.find == ["a", "b"] and req.avoid == ["c"]


def test_missing_binary_rejected():
    with pytest.raises(SpecError):
        SolveRequest.from_dict({"find": "x"})


def test_missing_find_rejected():
    with pytest.raises(SpecError):
        SolveRequest.from_dict({"binary": "b"})


def test_bad_source_rejected():
    with pytest.raises(SpecError):
        SolveRequest.from_dict({"binary": "b", "find": "x", "input": {"source": "psychic"}})


def test_buffer_requires_address():
    with pytest.raises(SpecError):
        SolveRequest.from_dict({"binary": "b", "find": "x", "input": {"source": "buffer"}})


def test_env_requires_var():
    with pytest.raises(SpecError):
        SolveRequest.from_dict({"binary": "b", "find": "x", "input": {"source": "env"}})


def test_function_entry_requires_address():
    with pytest.raises(SpecError):
        SolveRequest.from_dict({"binary": "b", "find": "x", "entry": "function"})


def test_length_bounds():
    with pytest.raises(SpecError):
        SolveRequest.from_dict({"binary": "b", "find": "x", "input": {"length": 0}})


def test_nested_budget_parsed():
    req = SolveRequest.from_dict(
        {"binary": "b", "find": "x", "budget": {"max_seconds": 5, "max_steps": 10}}
    )
    assert req.budget.max_seconds == 5 and req.budget.max_steps == 10
