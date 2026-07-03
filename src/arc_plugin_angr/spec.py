"""Typed request objects shared by the tools, the CLI, and the engine.

`SolveRequest` is the single source of truth for the `angr_solve` schema: the
tool builds one from its JSON input, the CLI builds one from argv, and the
engine consumes it. Keeping the shape here (not duplicated in three places)
means the schema and its validation live in one spot.
"""
from __future__ import annotations

from dataclasses import dataclass, field

# Where the unknown bytes enter the program. Two engine paths underneath:
#   argv / stdin / file / env  -> whole-program from entry (full_init_state)
#   buffer                     -> function-level (call_state at an address)
INPUT_SOURCES = ("argv", "stdin", "file", "env", "buffer")
ENTRY_MODES = ("auto", "entry", "function")


class SpecError(ValueError):
    """Malformed request. Tools convert this to ToolError; CLI prints + exits."""


@dataclass
class InputSpec:
    source: str = "stdin"
    length: int = 32                  # number of symbolic bytes
    argv_index: int = 1               # which argv[i] is symbolic (source=argv)
    address: str | None = None        # where to place bytes (source=buffer)
    filename: str = "/dev/stdin"      # symbolic file name (source=file)
    env_var: str | None = None        # env var name (source=env)
    constrain_printable: bool = True  # restrict symbolic bytes to printable ASCII

    def validate(self) -> None:
        if self.source not in INPUT_SOURCES:
            raise SpecError(f"input.source must be one of {INPUT_SOURCES}, got {self.source!r}")
        if self.length < 1 or self.length > 4096:
            raise SpecError("input.length must be 1..4096")
        if self.source == "buffer" and not self.address:
            raise SpecError("input.source='buffer' requires input.address")
        if self.source == "env" and not self.env_var:
            raise SpecError("input.source='env' requires input.env_var")


@dataclass
class Budget:
    max_seconds: int = 60
    max_steps: int = 1000
    max_states: int = 2000            # bail if the active set explodes past this

    def validate(self) -> None:
        if self.max_seconds < 1 or self.max_seconds > 3600:
            raise SpecError("budget.max_seconds must be 1..3600")


@dataclass
class SolveRequest:
    binary: str
    find: list[str]                           # addresses or symbol names to reach
    avoid: list[str] = field(default_factory=list)
    input: InputSpec = field(default_factory=InputSpec)
    entry: str = "auto"                       # auto | entry | function
    entry_address: str | None = None          # required when entry='function'
    base_addr: str | None = None              # align with Ghidra's image base
    budget: Budget = field(default_factory=Budget)

    def validate(self) -> None:
        if not self.binary:
            raise SpecError("binary path is required")
        if not self.find:
            raise SpecError("at least one `find` target is required")
        if self.entry not in ENTRY_MODES:
            raise SpecError(f"entry must be one of {ENTRY_MODES}, got {self.entry!r}")
        if self.entry == "function" and not self.entry_address:
            raise SpecError("entry='function' requires entry_address")
        self.input.validate()
        self.budget.validate()

    @staticmethod
    def from_dict(d: dict) -> SolveRequest:
        raw_in = d.get("input") or {}
        raw_bud = d.get("budget") or {}
        find = d.get("find")
        find = [find] if isinstance(find, str) else list(find or [])
        avoid = d.get("avoid")
        avoid = [avoid] if isinstance(avoid, str) else list(avoid or [])
        req = SolveRequest(
            binary=str(d.get("binary", "")),
            find=[str(x) for x in find],
            avoid=[str(x) for x in avoid],
            input=InputSpec(
                source=str(raw_in.get("source", "stdin")),
                length=int(raw_in.get("length", 32)),
                argv_index=int(raw_in.get("argv_index", 1)),
                address=raw_in.get("address"),
                filename=str(raw_in.get("filename", "/dev/stdin")),
                env_var=raw_in.get("env_var"),
                constrain_printable=bool(raw_in.get("constrain_printable", True)),
            ),
            entry=str(d.get("entry", "auto")),
            entry_address=d.get("entry_address"),
            base_addr=d.get("base_addr"),
            budget=Budget(
                max_seconds=int(raw_bud.get("max_seconds", 60)),
                max_steps=int(raw_bud.get("max_steps", 1000)),
                max_states=int(raw_bud.get("max_states", 2000)),
            ),
        )
        req.validate()
        return req
