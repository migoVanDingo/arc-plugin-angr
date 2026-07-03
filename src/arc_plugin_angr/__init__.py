"""arc-plugin-angr — symbolic execution (static analysis) via angr.

Solve for the program input that reaches a target address while avoiding
others. The static counterpart to a future arc-plugin-triton (dynamic). Both
are plugins; an owning sub-agent drives them.

angr is an OPTIONAL, lazily-imported dependency (it's a heavy native package):
the plugin loads and its tools register without it, surfacing a clear "engine
unavailable" error until angr is installed in the environment that runs it.

  arc_plugin_angr/
    plugin.py   AngrPlugin (session-scoped, owns a Project cache) + build()
    engine.py   AngrEngine — the only module that imports angr
    spec.py     SolveRequest schema (shared by tools + CLI + engine)
    cli.py      `arc-plugin-angr describe | solve | reachable`
    tools/
      analysis.py  angr_describe, angr_solve, angr_reachable
"""
__version__ = "0.1.0"
