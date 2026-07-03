"""`arc-plugin-angr` standalone CLI — the plugin's tools without the harness.

  arc-plugin-angr describe  <binary> [--base 0x...]
  arc-plugin-angr solve     <binary> --find A [--find B] [--avoid X] \
                            [--source stdin|argv|file|env|buffer] [--length N] \
                            [--argv-index I] [--addr 0x..] [--entry auto|entry|function] \
                            [--entry-address 0x..] [--base 0x..] [--seconds S] [--steps N]
  arc-plugin-angr reachable <binary> <target> [--source ...] [--length N] [--base 0x..]

Same engine as the arc tools; useful for scripting and for driving angr without
a running arc session.
"""
from __future__ import annotations

import argparse
import json
import sys

from arc_plugin_angr.engine import AngrEngine, EngineError, EngineUnavailable
from arc_plugin_angr.spec import INPUT_SOURCES, SolveRequest, SpecError
from arc_plugin_angr.tools.analysis import _fmt_solution


def _engine() -> AngrEngine:
    return AngrEngine()


def _describe(args) -> None:
    try:
        d = _engine().describe(args.binary, args.base)
    except (EngineUnavailable, EngineError) as exc:
        sys.exit(str(exc))
    print(json.dumps(d, indent=2))


def _solve(args) -> None:
    payload = {
        "binary": args.binary,
        "find": args.find,
        "avoid": args.avoid,
        "input": {
            "source": args.source,
            "length": args.length,
            "argv_index": args.argv_index,
            "address": args.addr,
            "filename": args.filename,
            "env_var": args.env_var,
            "constrain_printable": not args.raw_bytes,
        },
        "entry": args.entry,
        "entry_address": args.entry_address,
        "base_addr": args.base,
        "budget": {"max_seconds": args.seconds, "max_steps": args.steps,
                   "max_states": args.max_states},
    }
    try:
        req = SolveRequest.from_dict(payload)
        res = _engine().solve(req)
    except (SpecError, EngineUnavailable, EngineError) as exc:
        sys.exit(str(exc))
    print(_fmt_solution(res))
    sys.exit(0 if res.get("reached") else 2)


def _reachable(args) -> None:
    payload = {
        "binary": args.binary,
        "find": args.target,
        "input": {"source": args.source, "length": args.length},
        "base_addr": args.base,
    }
    try:
        res = _engine().solve(SolveRequest.from_dict(payload))
    except (SpecError, EngineUnavailable, EngineError) as exc:
        sys.exit(str(exc))
    print(("REACHABLE" if res.get("reached") else "not reachable") + ":", args.target)
    print(_fmt_solution(res))
    sys.exit(0 if res.get("reached") else 2)


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="arc-plugin-angr", description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)

    d = sub.add_parser("describe", help="Report how angr loads the binary.")
    d.add_argument("binary")
    d.add_argument("--base", help="load base, e.g. 0x100000000")
    d.set_defaults(fn=_describe)

    s = sub.add_parser("solve", help="Solve for input that reaches --find.")
    s.add_argument("binary")
    s.add_argument("--find", action="append", required=True, help="address/symbol (repeatable)")
    s.add_argument("--avoid", action="append", default=[], help="address/symbol (repeatable)")
    s.add_argument("--source", choices=INPUT_SOURCES, default="stdin")
    s.add_argument("--length", type=int, default=32)
    s.add_argument("--argv-index", dest="argv_index", type=int, default=1)
    s.add_argument("--addr", help="buffer address (source=buffer)")
    s.add_argument("--filename", default="/dev/stdin")
    s.add_argument("--env-var", dest="env_var")
    s.add_argument("--raw-bytes", action="store_true", help="don't constrain to printable ASCII")
    s.add_argument("--entry", choices=["auto", "entry", "function"], default="auto")
    s.add_argument("--entry-address", dest="entry_address")
    s.add_argument("--base")
    s.add_argument("--seconds", type=int, default=60)
    s.add_argument("--steps", type=int, default=1000)
    s.add_argument("--max-states", dest="max_states", type=int, default=2000)
    s.set_defaults(fn=_solve)

    r = sub.add_parser("reachable", help="Is <target> reachable, and with what input?")
    r.add_argument("binary")
    r.add_argument("target")
    r.add_argument("--source", choices=INPUT_SOURCES, default="stdin")
    r.add_argument("--length", type=int, default=32)
    r.add_argument("--base")
    r.set_defaults(fn=_reachable)

    args = p.parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()
