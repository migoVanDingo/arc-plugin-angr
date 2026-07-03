"""The three angr tools: describe, solve, reachable.

`angr_solve` is the centerpiece — its schema is the `SolveRequest` shape from
spec.py expressed as JSON Schema. describe/reachable are the cheap orientation
and yes/no verbs around it.
"""
from __future__ import annotations

from typing import Any, ClassVar

from arc_plugin_angr.spec import INPUT_SOURCES, SolveRequest
from arc_plugin_angr.tools import ToolContext
from arc_plugin_angr.tools._base import ToolError, ToolInputSchema, guard_engine

_INPUT_PROPERTIES = {
    "source": {
        "type": "string",
        "enum": list(INPUT_SOURCES),
        "description": (
            "Where the unknown bytes enter: 'argv' (a command-line arg), 'stdin' "
            "(piped input), 'file' (file contents), 'env' (an env var), or 'buffer' "
            "(bytes placed in memory at an address; pairs with entry='function'). "
            "Choose from the decompilation of what the target reads."
        ),
        "default": "stdin",
    },
    "length": {
        "type": "integer",
        "description": "Number of symbolic input bytes (1-4096).",
        "default": 32,
    },
    "argv_index": {
        "type": "integer",
        "description": "For source=argv: which argv[i] is symbolic (default 1).",
        "default": 1,
    },
    "address": {
        "type": "string",
        "description": "For source=buffer: memory address to place the symbolic bytes.",
    },
    "filename": {
        "type": "string",
        "description": "For source=file: the file the program reads.",
    },
    "env_var": {
        "type": "string",
        "description": "For source=env: the environment variable name.",
    },
    "constrain_printable": {
        "type": "boolean",
        "description": "Restrict symbolic bytes to printable ASCII (default true).",
        "default": True,
    },
}

_BUDGET_PROPERTIES = {
    "max_seconds": {"type": "integer", "description": "Wall-clock cap (1-3600).", "default": 60},
    "max_steps": {"type": "integer", "description": "Max exploration steps.", "default": 1000},
    "max_states": {"type": "integer", "description": "Bail if active states exceed this.",
                   "default": 2000},
}


def _fmt_solution(res: dict) -> str:
    if not res.get("reached"):
        s = res.get("stats", {})
        return (
            f"NOT reached ({res.get('reason')}). "
            f"steps={s.get('steps')} active={s.get('active')} "
            f"deadended={s.get('deadended')} in {s.get('seconds')}s"
        )
    inp = res.get("input", {})
    out = [
        f"REACHED {res.get('found_address')}",
        f"input ({inp.get('source')}, {inp.get('bytes_len')} bytes):",
        f"  ascii: {inp.get('ascii')!r}",
        f"  hex:   {inp.get('hex')}",
    ]
    if res.get("stdout"):
        out.append(f"stdout: {res['stdout']!r}")
    s = res.get("stats", {})
    out.append(f"[steps={s.get('steps')} in {s.get('seconds')}s]")
    return "\n".join(out)


class AngrDescribe:
    name: ClassVar[str] = "angr_describe"
    description: ClassVar[str] = (
        "Load a binary with angr and report how ANGR sees it: arch, entry, the "
        "load base address (align this with Ghidra's image base before passing "
        "addresses to angr_solve), input-related libc imports, and linkage. Cheap "
        "orientation before a solve; complements Ghidra rather than duplicating it."
    )

    def __init__(self, ctx: ToolContext) -> None:
        self._ctx = ctx

    @property
    def input_schema(self) -> ToolInputSchema:
        return ToolInputSchema(
            properties={
                "binary": {"type": "string", "description": "Path to the target binary."},
                "base_addr": {
                    "type": "string",
                    "description": "Load base (e.g. 0x100000000) to match Ghidra. Optional.",
                },
            },
            required=["binary"],
        )

    def execute(self, input: dict[str, Any]) -> str:
        binary = str(input.get("binary", "")).strip()
        if not binary:
            raise ToolError("`binary` is required")
        d = guard_engine(lambda: self._ctx.engine.describe(binary, input.get("base_addr")))
        imports = ", ".join(d["input_imports"]) or "(none detected)"
        return (
            f"arch:       {d['arch']} {d['bits']}-bit {d['endness']}\n"
            f"entry:      {d['entry']}\n"
            f"base_addr:  {d['base_addr']}  (align angr find/avoid to this)\n"
            f"linkage:    {d['linked']}  pic={d['pic']}  has_main={d['has_main']}\n"
            f"input libc: {imports}\n"
            f"imports:    {d['import_count']} total"
        )


class AngrSolve:
    name: ClassVar[str] = "angr_solve"
    description: ClassVar[str] = (
        "Symbolically execute a binary to find the program input that REACHES a "
        "target address while AVOIDING others, then return the concretized input. "
        "The classic 'what input gets here?' solve. Pick the input `source` from "
        "what the target reads (see angr_describe / the decompilation). Bounded by "
        "a time/step budget — always terminates with an answer or a reason."
    )

    def __init__(self, ctx: ToolContext) -> None:
        self._ctx = ctx

    @property
    def input_schema(self) -> ToolInputSchema:
        return ToolInputSchema(
            properties={
                "binary": {"type": "string", "description": "Path to the target binary."},
                "find": {
                    "type": ["string", "array"],
                    "items": {"type": "string"},
                    "description": "Address(es) or symbol name(s) to reach.",
                },
                "avoid": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Address(es)/symbol(s) to prune from exploration.",
                },
                "input": {
                    "type": "object",
                    "description": "The input model — where the symbolic bytes come from.",
                    "properties": _INPUT_PROPERTIES,
                },
                "entry": {
                    "type": "string",
                    "enum": ["auto", "entry", "function"],
                    "description": (
                        "auto (buffer->function else entry), entry (whole program), "
                        "or function (call_state at entry_address)."
                    ),
                    "default": "auto",
                },
                "entry_address": {
                    "type": "string",
                    "description": "For entry=function: address to start execution at.",
                },
                "base_addr": {
                    "type": "string",
                    "description": "Load base to align with Ghidra addresses (e.g. 0x100000000).",
                },
                "budget": {
                    "type": "object",
                    "description": "Exploration limits.",
                    "properties": _BUDGET_PROPERTIES,
                },
            },
            required=["binary", "find"],
        )

    def execute(self, input: dict[str, Any]) -> str:
        req = guard_engine(lambda: SolveRequest.from_dict(input))
        res = guard_engine(lambda: self._ctx.engine.solve(req))
        self._ctx.emit(
            "angr.solved",
            {"binary": req.binary, "reached": res.get("reached"),
             "source": req.input.source},
        )
        return _fmt_solution(res)


class AngrReachable:
    name: ClassVar[str] = "angr_reachable"
    description: ClassVar[str] = (
        "Quick check: is `target` reachable from program start, and if so with what "
        "input? A thin, simplified angr_solve with one target and default stdin input."
    )

    def __init__(self, ctx: ToolContext) -> None:
        self._ctx = ctx

    @property
    def input_schema(self) -> ToolInputSchema:
        return ToolInputSchema(
            properties={
                "binary": {"type": "string", "description": "Path to the target binary."},
                "target": {"type": "string", "description": "Address/symbol to reach."},
                "avoid": {"type": "array", "items": {"type": "string"},
                          "description": "Optional addresses/symbols to avoid."},
                "source": {"type": "string", "enum": list(INPUT_SOURCES),
                           "description": "Input source (default stdin).", "default": "stdin"},
                "length": {"type": "integer", "description": "Symbolic byte count.",
                           "default": 32},
                "base_addr": {"type": "string", "description": "Load base to match Ghidra."},
            },
            required=["binary", "target"],
        )

    def execute(self, input: dict[str, Any]) -> str:
        payload = {
            "binary": input.get("binary"),
            "find": input.get("target"),
            "avoid": input.get("avoid", []),
            "input": {"source": input.get("source", "stdin"),
                      "length": int(input.get("length", 32))},
            "base_addr": input.get("base_addr"),
        }
        req = guard_engine(lambda: SolveRequest.from_dict(payload))
        res = guard_engine(lambda: self._ctx.engine.solve(req))
        verdict = "REACHABLE" if res.get("reached") else "not reachable"
        return f"{verdict}: {input.get('target')}\n" + _fmt_solution(res)
