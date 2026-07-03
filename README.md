# arc-plugin-angr

Symbolic execution (static analysis) for arc, via [angr](https://angr.io). Solve
for the program input that **reaches** a target address while **avoiding**
others, and get the concretized input back. The static counterpart to a future
`arc-plugin-triton` (dynamic/trace analysis); both are plugins meant to be
driven by an owning sub-agent.

## Tools

| Tool | Does |
|---|---|
| `angr_describe` | how angr loads the binary: arch, entry, **load base** (align to Ghidra), input-related libc imports, linkage. Cheap orientation. |
| `angr_solve` | the workhorse — find input that reaches `find`, avoiding `avoid`; returns concretized input + stdout. Budget-bounded. |
| `angr_reachable` | thin yes/no wrapper: is `target` reachable, and with what input? |

## The `angr_solve` schema

```jsonc
{
  "binary": "/path/to/bin",         // required
  "find":   "0x100000abc",          // required; address/symbol, or a list
  "avoid":  ["0x100000def"],        // optional prune set
  "input": {                        // where the unknown bytes enter
    "source": "argv|stdin|file|env|buffer",   // default stdin
    "length": 32,                   // symbolic byte count
    "argv_index": 1,                // source=argv: which arg
    "address": "0x...",             // source=buffer: where to place bytes
    "filename": "/dev/stdin",       // source=file
    "env_var": "NAME",              // source=env
    "constrain_printable": true     // restrict to printable ASCII
  },
  "entry": "auto|entry|function",   // buffer->function, else whole-program
  "entry_address": "0x...",         // entry=function: where to start
  "base_addr": "0x100000000",       // align with Ghidra's image base
  "budget": { "max_seconds": 60, "max_steps": 1000, "max_states": 2000 }
}
```

Two engine paths under the hood: `argv/stdin/file/env` run the whole program
from entry (`full_init_state`); `buffer` jumps into a function (`call_state`)
with symbolic bytes in memory. Every solve is bounded — it returns a concretized
input or a reason it stopped (`timeout`/`max_steps`/`state_explosion`/`exhausted`).

**Address alignment matters:** the addresses you get from Ghidra are its image
base (`0x1_0000_0xxx` for Mach-O). Pass `base_addr` so angr loads at the same
base, or `find`/`avoid` will be wrong. `angr_describe` shows you angr's base.

## Install

The plugin itself has **no hard dependencies** and installs anywhere:

```bash
pip install -e /path/to/arc-plugin-angr        # into arc's venv
arc plugins                                     # enable 'angr'
```

**angr is optional and lazily imported** — install it where the plugin runs:

```bash
pip install -e ".[engine]"     # or: pip install angr
```

### angr wheel caveat

angr publishes wheels only for **arm64 macOS** and **manylinux x86_64**. On
**x86_64 macOS** (Intel) there's no wheel, so pip builds from source and needs a
**Rust toolchain** (`brew install rust` or rustup) plus the C build deps. This is
the main reason angr is optional here rather than a hard dep — and a good fit for
the plan where a dedicated sub-agent env (arm64 or a Linux container) owns it.

## CLI

Runs the same engine without arc:

```bash
arc-plugin-angr describe ./bin --base 0x100000000
arc-plugin-angr solve ./bin --find 0x100000abc --source argv --length 16
arc-plugin-angr reachable ./bin 0x100000abc --source stdin
```

Exit code: `0` reached, `2` not reached, non-zero+message on error.

## Security note

Symbolic execution here **does not run the target** (angr simulates) — but this
is a dual-use RE tool for authorized analysis of software you may inspect.
