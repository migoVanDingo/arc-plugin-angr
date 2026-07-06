"""AngrEngine — the only module that imports angr.

angr is imported lazily (inside methods) so the plugin package loads and its
tools register even when angr isn't installed in the current environment — the
tools then surface a clear "engine unavailable" error rather than crashing the
session. The eventual owning sub-agent installs angr into its own env.

Two engine paths, selected by the input source:
  - argv / stdin / file / env  -> whole-program from entry (full_init_state)
  - buffer                     -> function-level (call_state at an address)

All exploration is budget-bounded (wall-clock, steps, and active-state count)
so a solve always terminates with either a concretized input or a reason it
gave up. It never runs unbounded.
"""
from __future__ import annotations

import time
from typing import Any

from arc_plugin_angr.spec import SolveRequest

# libc input sources we flag in `describe` (macOS imports carry a leading '_').
_INPUT_FUNCS = {
    "scanf", "__isoc99_scanf", "fscanf", "sscanf", "gets", "fgets", "getline",
    "read", "fread", "fopen", "open", "recv", "recvfrom", "getenv", "getchar",
}


class EngineUnavailable(RuntimeError):
    """angr is not importable in this environment."""


class EngineError(RuntimeError):
    """A load/solve failure with a model-actionable message."""


def _require_angr():
    try:
        import angr  # noqa: F401
        import claripy  # noqa: F401
    except Exception as exc:  # noqa: BLE001
        raise EngineUnavailable(
            "angr is not installed in this environment; `pip install angr` "
            "(needs a prebuilt wheel or a Rust toolchain) into the plugin's venv"
        ) from exc
    return angr, claripy


def _as_int(s: str) -> int | None:
    try:
        return int(s, 16) if s.lower().startswith("0x") else int(s, 0)
    except (ValueError, TypeError):
        return None


class AngrEngine:
    """Owns a per-binary angr Project cache for the session."""

    def __init__(self) -> None:
        self._cache: dict[tuple[str, str | None], Any] = {}

    # ── Project loading ──────────────────────────────────────────────────────

    def _project(self, binary: str, base_addr: str | None):
        key = (binary, base_addr)
        if key in self._cache:
            return self._cache[key]
        angr, _ = _require_angr()
        main_opts = {}
        b = _as_int(base_addr) if base_addr else None
        if b is not None:
            main_opts["base_addr"] = b
        try:
            proj = angr.Project(
                binary,
                main_opts=main_opts,
                auto_load_libs=False,  # use SimProcedures, don't load real libs
            )
        except Exception as exc:  # noqa: BLE001
            # Don't leak raw CLE/loader internals to the model — just the class.
            raise EngineError(
                f"angr could not load {binary!r} ({type(exc).__name__})") from exc
        self._cache[key] = proj
        return proj

    def _resolve(self, proj, token: str) -> int:
        n = _as_int(token)
        if n is not None:
            return n
        sym = proj.loader.find_symbol(token)
        if sym is None:
            sym = proj.loader.find_symbol("_" + token)  # macOS underscore prefix
        if sym is None:
            raise EngineError(f"could not resolve {token!r} to an address or symbol")
        return sym.rebased_addr

    # ── describe ─────────────────────────────────────────────────────────────

    def describe(self, binary: str, base_addr: str | None) -> dict:
        proj = self._project(binary, base_addr)
        mo = proj.loader.main_object
        imports = sorted(mo.imports.keys())
        norm = {i.lstrip("_") for i in imports}
        input_imports = sorted(norm & _INPUT_FUNCS)
        return {
            "arch": proj.arch.name,
            "bits": proj.arch.bits,
            "endness": proj.arch.memory_endness.replace("Iend_", ""),
            "entry": hex(proj.entry),
            "base_addr": hex(mo.mapped_base or mo.min_addr),
            "pic": bool(getattr(mo, "pic", False)),
            "linked": "static" if not imports else "dynamic",
            "has_main": proj.loader.find_symbol("main") is not None
            or proj.loader.find_symbol("_main") is not None,
            "input_imports": input_imports,
            "import_count": len(imports),
        }

    # ── solve ────────────────────────────────────────────────────────────────

    def solve(self, req: SolveRequest) -> dict:
        angr, claripy = _require_angr()
        proj = self._project(req.binary, req.base_addr)
        finds = [self._resolve(proj, t) for t in req.find]
        avoids = [self._resolve(proj, t) for t in req.avoid]

        state, symvar = self._build_state(proj, req, angr, claripy)

        simgr = proj.factory.simulation_manager(state)
        simgr.use_technique(angr.exploration_techniques.Explorer(find=finds, avoid=avoids))

        start = time.time()
        steps = 0
        reason = "exhausted"
        b = req.budget
        while simgr.active and not simgr.found:
            if time.time() - start >= b.max_seconds:
                reason = "timeout"
                break
            if steps >= b.max_steps:
                reason = "max_steps"
                break
            if len(simgr.active) > b.max_states:
                reason = "state_explosion"
                break
            simgr.step()
            steps += 1

        stats = {
            "steps": steps,
            "seconds": round(time.time() - start, 2),
            "active": len(simgr.active),
            "found": len(simgr.found),
            "deadended": len(simgr.deadended),
        }

        if not simgr.found:
            return {"reached": False, "reason": reason, "stats": stats}

        found = simgr.found[0]
        return {
            "reached": True,
            "input": self._concretize(found, req, symvar),
            "stdout": self._safe_dump(found, 1),
            "found_address": hex(finds[0]) if len(finds) == 1 else [hex(f) for f in finds],
            "stats": stats,
        }

    # ── state construction (the two engine paths) ────────────────────────────

    def _build_state(self, proj, req: SolveRequest, angr, claripy):
        src = req.input.source
        n = req.input.length
        sym = claripy.BVS(f"{src}_input", 8 * n)

        entry_mode = req.entry
        if entry_mode == "auto":
            entry_mode = "function" if src == "buffer" else "entry"

        if entry_mode == "function" or src == "buffer":
            addr = self._resolve(proj, req.entry_address or req.find[0])
            state = proj.factory.call_state(addr)
            if src == "buffer":
                where = self._resolve(proj, req.input.address)
                state.memory.store(where, sym)
            self._constrain(state, sym, req)
            return state, sym

        # whole-program from entry
        if src == "argv":
            argv = [req.binary]
            for i in range(1, req.input.argv_index + 1):
                argv.append(sym if i == req.input.argv_index else b"A")
            state = proj.factory.full_init_state(args=argv)
        elif src == "stdin":
            stdin = angr.SimFileStream(name="stdin", content=sym, has_end=False)
            state = proj.factory.full_init_state(stdin=stdin)
        elif src == "file":
            simfile = angr.SimFile(req.input.filename, content=sym, size=n)
            state = proj.factory.full_init_state(fs={req.input.filename: simfile})
        elif src == "env":
            state = proj.factory.full_init_state(env={req.input.env_var: sym})
        else:  # pragma: no cover — validated upstream
            raise EngineError(f"unsupported source: {src}")

        self._constrain(state, sym, req)
        return state, sym

    def _constrain(self, state, sym, req: SolveRequest) -> None:
        if not req.input.constrain_printable:
            return
        for byte in sym.chop(8):
            state.solver.add(byte >= 0x20, byte <= 0x7E)

    # ── result extraction ────────────────────────────────────────────────────

    def _concretize(self, found, req: SolveRequest, symvar) -> dict:
        if req.input.source == "stdin":
            raw = self._raw_dump(found, 0)
        elif req.input.source == "file":
            raw = found.solver.eval(symvar, cast_to=bytes)
        else:  # argv / env / buffer
            raw = found.solver.eval(symvar, cast_to=bytes)
        return {
            "source": req.input.source,
            "bytes_len": len(raw),
            "hex": raw.hex(),
            "ascii": raw.decode("latin-1"),
        }

    def _raw_dump(self, state, fd: int) -> bytes:
        try:
            return state.posix.dumps(fd)
        except Exception:  # noqa: BLE001
            return b""

    def _safe_dump(self, state, fd: int) -> str:
        return self._raw_dump(state, fd).decode("latin-1")
