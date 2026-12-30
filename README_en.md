# IDA Assistant (`ida-cli`)

English | [简体中文](README.md)

Ultra-low-memory **Rust CLI + on-demand local daemon + zero-dependency `idalib` worker** for
IDA Pro 9.4, designed to be shared across AI coding agents and Windows / WSL terminals.

It separates long-running full autoanalysis from millisecond warm queries while eliminating
permanent MCP tool-schema token bloat and multi-process Python scheduler memory overhead:

- **Single Rust binary (~680 KB)**: combines the CLI, on-demand local daemon, and detached
  `idat.exe` analysis-job supervisor. Auto-exits after 3 minutes idle (**0 MB RAM at rest**)
  and uses only **~1.5 MB private / ~6 MB WS** while serving queries.
- **Zero-dependency `idalib` worker**: talks directly to IDA 9.4's `idalib` using only the
  Python standard library (no `ida-pro-mcp`, `FastMCP`, or `pydantic`), over an isolated-fd
  NDJSON pipe immune to `libida` console output.
- **Multi-project pool & automatic `.ida` discovery**: walks up from `$PWD` to locate `.ida`,
  sharing one warm worker pool and Windows byte-range locks across concurrent agent and terminal sessions.
- **Detached full analysis & safety guarantees**: `open` launches a detached `idat.exe` job
  inside its own Windows Job Object and atomically publishes the IDB on completion. Read-only
  queries and `python --read-only` never mark the IDB dirty or rewrite `.i64` files on close.
  Includes batch `decompile`/`disasm`/`xrefs`, streaming `/regex/` filtering, large-function
  pagination, and fast C++ `get_bytes_and_mask` unloaded-range detection.

## Requirements

| Item | Requirement |
| --- | --- |
| OS | Windows (also callable from WSL2 via Windows interop) |
| IDA | IDA Professional **9.4** (with `idalib` and `idat.exe`) |
| Python | Any CPython 3.11+ (auto-detected from `uv` Python or `PATH`; **no venv or packages needed**) |
| Build (from source) | Rust toolchain (`cargo build --release`) |

Project roots must live on a Windows filesystem. In WSL, `/mnt/<drive>/...` paths
are translated automatically; WSL Linux paths (`/home/...`) fail cleanly at analysis time with
`WSL_LINUX_FILESYSTEM_UNSUPPORTED`.

## Installation

```powershell
# Build and install ida-cli.exe, slim worker scripts, and global Skill (~/.agents/skills/ida-assistant)
powershell -ExecutionPolicy Bypass -File scripts/install-cli.ps1 -Build
```

## Quick usage

```powershell
# Submit or reuse a detached full-analysis job
ida-cli open bin/app.exe
ida-cli status                  # pure disk read, never starts IDA
ida-cli wait --timeout 300      # async poll; Ctrl-C/timeout never cancels the job
ida-cli sessions                # list all sessions and worker states

# Analysis (compact text / raw C pseudocode by default; add --json anywhere)
ida-cli -s app meta
ida-cli -s app inspect segments
ida-cli -s app funcs "/decrypt|license/" --count 50
ida-cli -s app strings "/http|token/" --count 50
ida-cli -s app imports "Crypt"
ida-cli -s app xrefs 0x140001000 --kind callers
ida-cli -s app decompile 0x140001000 0x140002000 --max-lines 200
ida-cli -s app disasm 0x140001000 --max-lines 120
ida-cli -s app search "4D 5A" --kind bytes --segment .text
ida-cli -s app bytes 0x140001000 64

# Controlled edits and IDAPython
ida-cli -s app edit rename-func 0x140001000 decrypt_payload --confirm
ida-cli -s app python --read-only -c "result = sum(1 for _ in idautils.Functions())"

# Session and daemon control
ida-cli close app               # stops warm worker; clean IDBs are never rewritten
ida-cli abort -s app --job-id <id> --confirm
ida-cli daemon status
ida-cli daemon stop
```

On-disk `.ida/` manifests, locks, fingerprints, and recovery cleanup remain 100% compatible with
v1 databases; see [docs/internals.md](docs/internals.md) for the storage and locking invariants.

## License

MIT, see [LICENSE](LICENSE). This project does not bundle or redistribute any Hex-Rays or IDA code.
