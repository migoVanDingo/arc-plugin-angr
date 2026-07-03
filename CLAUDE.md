# arc-plugin-angr — developer guide

External arc plugin (Shape A): symbolic execution via angr. Static-analysis
half of the RE stack; a dynamic `arc-plugin-triton` is the planned sibling.
Designed to be owned by a sub-agent later, but works standalone (CLI) and as a
normal arc plugin now.

## Code map

```
src/arc_plugin_angr/
  __init__.py    version + overview
  plugin.py      AngrPlugin (owns an AngrEngine for the session) + build()
  engine.py      AngrEngine — THE ONLY module that imports angr (lazily)
  spec.py        SolveRequest/InputSpec/Budget — the angr_solve schema + validation
  cli.py         `arc-plugin-angr describe|solve|reachable`
  tools/
    _base.py     arc.plugin_api import guards + guard_engine (error -> ToolError)
    analysis.py  AngrDescribe, AngrSolve, AngrReachable
tests/
  conftest.py    StubBus + FakeEngine
  test_spec.py   schema parsing/validation
  test_plugin.py lifecycle
  test_tool.py   tools vs FakeEngine
```

## Non-obvious decisions

- **angr is optional + lazily imported.** It's a heavy native package with
  narrow wheel coverage (arm64-macOS + manylinux-x86_64 only; **no x86_64-macOS
  wheel** → source build needs Rust). A hard dep would make the plugin
  uninstallable on common setups. So `engine.py` imports angr inside methods and
  raises `EngineUnavailable` (→ ToolError) if absent; the plugin still loads and
  registers tools. angr lives under the `engine` extra.
- **`spec.py` is the single schema source.** Tool JSON input, CLI argv, and the
  engine all go through `SolveRequest.from_dict` → one place for shape +
  validation, no drift between the three entry points.
- **Two engine paths, five input sources.** `argv/stdin/file/env` →
  `full_init_state` (whole program). `buffer` → `call_state` at an address
  (function-level, pairs with a Ghidra-supplied address). `entry="auto"` picks:
  buffer→function, else entry.
- **Every solve is bounded.** `engine.solve` runs a manual step loop checking
  wall-clock / step-count / active-state-count, so it always terminates with a
  concretized input or a `reason`. No unbounded `explore()`.
- **Address alignment with Ghidra.** angr must load at Ghidra's image base or
  `find`/`avoid` are wrong. `base_addr` flows into `Project(main_opts=...)`;
  `angr_describe` surfaces angr's base for reconciliation. This is the #1
  footgun when pairing with the Ghidra bridge.
- **`auto_load_libs=False`** — use SimProcedures, don't load real libs (faster,
  and required for symbolic libc modeling to behave).
- **Project cache** keyed by (binary, base_addr) on the engine — building a
  Project is seconds; the session reuses it across tool calls.

## Testing

```bash
pip install -e ".[dev]"       # arc.plugin_api from v2/.venv; angr NOT required
pytest && ruff check src tests
```

Tools/plugin/spec are tested against `FakeEngine` — no angr, no binary. The real
angr path (`engine.py`) needs angr installed + a binary; add an integration test
guarded by `pytest.importorskip("angr")` when running in an env that has it.

## Building it out (follow-ups)

- Live validation on a real binary once angr installs in a supported env
  (arm64 mac / linux container).
- More result detail from `angr_solve` (register/memory state at `find`,
  path constraints) if the agent needs it.
- The owning sub-agent(s): a static-analysis agent that calls only these tools.

## Conventions

- Use Edit/Write, not bash heredocs. WHY-only comments. No emojis in code/commits.
- Tools raise `ToolError`; never return error strings. Engine-neutral naming is
  intentional at the *plugin* boundary (this is `angr`, Triton will be its own).
