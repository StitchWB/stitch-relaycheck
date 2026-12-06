# AGENTS.md

Operational guidance for coding agents working in this repository.

<!-- stitch-canonical:begin -->
<!-- Maintained by stitch_plugin_tools. Do not edit inside these
     markers — `python -m stitch_plugin_tools upgrade .` rewrites
     this block. Add repo-specific notes outside the markers. -->


## Stitch plugin development

This repository is a Stitch **service plugin**: an out-of-process
subprocess talking to the host over stdio JSON-RPC. The protocol contract
is [docs/service-plugins.md](https://github.com/StitchWB/Stitch-Manager/blob/main/docs/service-plugins.md)
in the Stitch-Manager repo — consult it before changing the manifest,
the RPC surface or the declarative UI.

### Commands

Run from the repository root. `stitch_plugin_tools` must be importable:
`pip install -e python/` inside a Stitch-Manager checkout, or the
`stitch_plugin_sdk` wheel where distributed.

| Command | Purpose |
| --- | --- |
| `python -m stitch_plugin_tools dev .` | Inner loop: sandbox doctor, then a REPL that reloads the plugin when sources change. |
| `python -m stitch_plugin_tools run .` | Spawn the plugin exactly as the host does; `run . <command> --params '<json>'` for a one-shot call. |
| `python -m stitch_plugin_tools check .` | Every dev gate (lint, manifest, fast-tier tests, contract, drift). Must be green before committing. |
| `python -m stitch_plugin_tools check . --tier full` | Whole suite except `tests/e2e` — the shape publication runs. |
| `python -m stitch_plugin_tools doctor .` | What the plugin sees inside the host sandbox; flags host tools the sandboxed PATH cannot resolve. |
| `python -m stitch_plugin_tools test .` | The plugin's own pytest suite. |
| `python -m stitch_plugin_tools upgrade .` | Preview a canonical-region refresh; `--apply` writes. Run after tooling updates instead of hand-editing generated content. |

### The sandbox contract

- The host spawns the plugin with a **reduced PATH**, a **scoped TEMP**
  and a **scoped HOME**. `run` and `dev` reproduce this faithfully: if it
  works there, it works under the host.
- **stdout is the JSON-RPC wire.** Never `print()` in plugin code — write
  diagnostics to stderr (the host surfaces them in the plugin log).
- Persist all plugin state under **`data_dir`** (or the SQLite database
  at `db_path`) from the `plugin.init` handshake. Never in the home
  directory (scoped per-plugin under the host) and never in TEMP: temp
  is disposable, OS cleaners wipe it, and pid/lock files lost there
  corrupt process tracking.
- Never mutate `os.environ["PATH"]`. A plugin granted the `host_driver`
  capability receives `host_env` in `plugin.init` — `{home, temp, path}`
  of the real user. Resolve host tools (`git`, `npm`, `docker`) by
  searching those path entries. Plugins without the capability never see
  the field; older hosts never send it — always `.get("host_env")`.
- Never edit `_vendor/` or anything inside `stitch-canonical` markers:
  `upgrade` regenerates both.

### Tests

- Unit tests must be hermetic — no network, no real machine state, no
  machine-global paths. `check` runs the fast tier by default:
  `tests/unit/` when the suite is split that way, otherwise tests not
  marked `integration` / `e2e` / `slow`. `--tier full` runs everything
  except `tests/e2e`.
- `tests/test_plugin_protocol.py` (generated) drives the raw JSON-RPC
  protocol over stdin/stdout — copy that pattern for new commands.

### Traps (symptom / cause / fix)

| Symptom | Cause | Fix |
| --- | --- | --- |
| Works in a plain shell, fails under the host with a missing tool | The sandbox PATH is reduced | `doctor .` shows the resolution; locate the binary via `host_env.path` (host_driver) or ship it with the plugin |
| Host never receives the response, protocol garbage in logs | Handler printed to stdout | stdout is the wire — print to stderr |
| Plugin state disappears, double instances after a cleanup | State written to TEMP | Move state under `data_dir` |
| `_vendor/` edits keep reverting | The directory is regenerated | Never edit it; run `upgrade` instead |
| `check` red on `typegen-drift` or `vendor-drift` | Generated artifacts are stale | regenerate and commit the result |

### Before committing

1. `python -m stitch_plugin_tools check .` is green.
2. If `plugin.json` changed, the package must be re-signed before
   publishing.

<!-- stitch-canonical:end -->

## Project-specific notes

Add repo-specific operational facts here. Content outside the
`stitch-canonical` markers is author-owned: `upgrade` never
rewrites it.
