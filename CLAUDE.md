# arc-plugin-template — developer guide

Reference scaffold for building **out-of-tree arc plugins**: pip-installable
Python packages that arc auto-discovers via the `arc.plugins` entry-point
group at startup.

This is a template you **fork**. The shipped example (`arc_plugin_example`)
is intentionally minimal — replace it with real code when you specialize.

| | |
|---|---|
| Plugin shape | Shape A (session-scoped) by default; Shape B (stateless tool pack) by stripping lifecycle |
| Target API | `arc.plugin_api` v0.1 |
| Tests | StubBus + StubBuildContext fixtures — run without arc installed |

## Read first

- **`README.md`** — user-facing: forking workflow, why-a-plugin guidance.
- **`docs/PLUGIN_API.md`** — pinned public-API surface. Authoritative
  for what plugins may import.

## Code map (the shipped example)

```
src/arc_plugin_example/
  __init__.py            version stub + fork notes
  plugin.py              ExamplePlugin — the class arc instantiates
                         + the build() entry-point callable
  tools/
    __init__.py
    example_tool.py      ExampleTool — implements the Tool protocol
tests/
  conftest.py            StubBus, StubBuildContext, StubSessionContext
  test_plugin.py         lifecycle: build/start/end/provides_tools
  test_tool.py           tool execute, validation, ToolError, event emission
```

## The two plugin shapes — pick one when forking

**Shape A — session-scoped.** Plugin owns state (DB handle, model, API
client). Implements `on_session_start` / `on_session_end` for resource
lifecycle. Tools are bound to that state via constructor injection.
**Use this when** your plugin needs persistent state across the
session's turns. Examples: `arc-plugin-briefbot` (sqlite handle),
`arc-plugin-gcs` (storage Client + session budget).

**Shape B — stateless tool pack.** No `on_session_start`. Just builds
tools in `build()` and returns them via `provides_tools()`. **Use this
when** every tool is self-contained (each call builds whatever it
needs, releases on return). Example: `arc-plugin-websearch`.

The shipped example demonstrates Shape A — strip the lifecycle hooks
to convert it.

## Forking checklist

1. **Rename the package.** `src/arc_plugin_example/` → `src/arc_plugin_<thing>/`.
   Update `pyproject.toml`: `name`, `[project.entry-points."arc.plugins"]`,
   `[tool.hatch.build.targets.wheel].packages`.
2. **Update imports** in `plugin.py`, `tools/`, and `tests/` to the new
   package name.
3. **Replace the example class.** Gut `ExamplePlugin` + `ExampleTool`,
   write your real code. Keep the structural patterns:
   - `build(config, build_ctx) -> Plugin` is the entry-point contract.
   - `bind_bus(bus)` is optional but expected if you emit events.
   - `on_session_start` / `on_session_end` for session-scoped state.
   - `provides_tools()` returns the tools the plugin contributes.
   - Tools raise `ToolError` for failures; never return error strings.
4. **Update tests + add a CLAUDE.md** specific to your plugin describing
   the code map and any non-obvious decisions.
5. **Bump v0.1 → v0.2** when your plugin matures and you want to
   communicate stability — semver, not arc's API version.

## Common patterns

- **Reading config in `build()`.** The `config` dict is the plugin's
  block from arc's config.yml. Read it once; pass values into the
  plugin's constructor. Don't read os.environ or filesystem from inside
  tool methods — that's a separate concern (auth, etc.) handled at
  build time.
- **Emitting structured events.** Plugins that want observability
  implement `bind_bus(bus)`. Store the bus on `self`, pass to tools.
  Tools that emit events also implement `bind_bus` (arc binds them
  via `_bind_bus_to_tools`). Event types should be namespaced —
  `<plugin>.something_happened`, not `something_happened`.
- **Graceful failure.** If your plugin can degrade (missing config,
  unreachable resource), catch at the boundary in `on_session_start`,
  emit a `<plugin>.disabled` event, return `[]` from `provides_tools()`.
  The session keeps running without your plugin.
- **Tool collisions.** If your plugin contributes a tool whose name
  matches a built-in (or another plugin's tool), arc raises at startup.
  Namespace your tool names: `briefbot_search`, not `search`.

## Testing without arc

The fixtures in `tests/conftest.py` mirror the relevant shapes of
`arc.plugin_api` (`StubBus`, `StubSessionContext`, `StubBuildContext`)
so unit tests run without arc installed. For tests that import from
`arc.plugin_api` directly (like `test_tool.py` importing `ToolError`),
you need arc checked out next to your plugin:

```bash
pip install -e ".[dev]"
pip install -e ../arc/v2
pytest
```

## Conventions

- **Use Edit/Write, not bash heredocs.** Repo-wide.
- **No multi-paragraph docstrings.** WHY-only when non-obvious.
- **No emojis in code, commit messages, or PR bodies.**
- **Tests after non-trivial changes.**

## Pinned to v0.1

This template targets `arc.plugin_api` v0.1. The API will evolve in
backwards-compatible ways (additive symbols, optional hook methods) at
minor bumps. Plugins that depend on a specific feature can assert:

```python
from arc.plugin_api import __api_version__
assert __api_version__ >= (0, 1)
```
