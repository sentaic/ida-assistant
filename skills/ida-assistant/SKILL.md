---
name: ida-assistant
description: Static binary inspection, compatibility debugging, and telemetry/behavior analysis with the low-memory IDA Pro 9.4 CLI (`ida-cli`), featuring an on-demand local daemon, persistent background autoanalysis, batch decompilation, regex search, controlled edits, and read-only/mutating IDAPython.
---

# IDA Assistant (`ida-cli`)

Use `ida-cli` for IDA Pro 9.4 static binary inspection, compatibility debugging, and local
behavior/telemetry analysis on Windows (AGY, Codex) and WSL (`pi`). Project state lives under
`<project>/.ida/`. The local daemon starts automatically on demand, reuses warm `idalib` workers
across calls, evicts idle workers after 60s without rewriting clean IDBs, and exits itself when
idle (0 MB resident memory).

## Targeting projects and sessions

Global flags work anywhere on the command line:

- `-p, --project <DIR>`: project root owning `.ida` (default: walks up from `$PWD` to find an
  existing `.ida`, otherwise `$PWD`). In WSL, `/mnt/c/...` and `/mnt/d/...` are translated
  automatically; WSL Linux filesystem paths (`/home/...`) are rejected at analysis time.
- `-s, --session <NAME>`: target session (overrides `$IDA_SESSION` and `.ida/current-session`).
  **Always pass `-s <session>` when running parallel agents or inspecting multiple binaries.**
- `--path <FILE>`: one-off target by analyzed binary path.
- `--json`: emit structured JSON (default is compact human/pipe-friendly text or raw C pseudocode).

## Open and wait

```text
ida-cli open <FILE> [-s NAME] [--reset] [--wait [--timeout SEC]]
ida-cli status [SESSION]
ida-cli wait [SESSION] [--timeout SEC]
ida-cli sessions
ida-cli use <SESSION>
ida-cli close [SESSION] [--save | --no-save]
```

- `open` registers the binary, submits a detached `idat.exe` full-autoanalysis job under its own
  Windows Job Object, and returns immediately (unless `--wait` is passed). Closing the shell,
  stopping the daemon, or timing out `wait` never cancels the detached analysis job.
- Before the job reaches `ready`, analysis commands return `ANALYSIS_PENDING` — do not tight-loop
  them; check `ida-cli status` (pure disk read, never starts IDA) or run `ida-cli wait`.
- Existing `.i64`/`.idb` files open directly. If a raw source binary changed (`SOURCE_CHANGED`) or a
  managed IDB changed unexpectedly (`DATABASE_CHANGED`), inspect before rebuilding with `open --reset`.
- To cancel an active analysis job, read its `job_id` from `ida-cli status` and run:
  `ida-cli abort -s <SESSION> --job-id <JOB_ID> --confirm`

## Build evidence (fast & batch-friendly)

Prefer compact default output + shell filtering (`rg`, `head`, `jq` with `--json`) and **batch
addresses** in a single command to minimize roundtrips:

```text
ida-cli meta
ida-cli inspect segments | exports | entries
ida-cli imports [FILTER] [--offset N --count N]        # substring or /regex/
ida-cli strings [FILTER] [--offset N --count N]        # substring or /regex/
ida-cli funcs   [FILTER] [--offset N --count N]        # substring or /regex/
ida-cli globals [FILTER] [--offset N --count N]        # substring or /regex/
ida-cli func <ADDR|NAME>
ida-cli xrefs <ADDR...> [--kind to|from|callers|callees] [--max 200]
ida-cli decompile <ADDR...> [--offset N --max-lines 250] [--no-addr]
ida-cli disasm <ADDR...> [--offset N --max-lines 250]
ida-cli blocks <ADDR>
ida-cli search <QUERY> [--kind bytes|text] [--encoding UTF-8|UTF-16LE] [--segment NAME] [--max 100]
ida-cli bytes <ADDR> <SIZE>                            # reports UNLOADED_RANGE cleanly
ida-cli types [FILTER] [--offset N --count N]
ida-cli struct <NAME> [--at ADDR]
ida-cli field-xrefs <STRUCT> <FIELD>
```

- `decompile` and `disasm` cap output at 250 lines by default so huge functions do not flood context;
  pass `--offset <next_offset>` to read more.
- Treat decompiler output as derived evidence: cite concrete addresses and corroborate with
  disassembly, xrefs, imports, strings, or bytes.

## Controlled edits & IDAPython

```text
ida-cli edit <ACTION> [ARGS...] --confirm
ida-cli python (-c CODE | -f SCRIPT | --stdin) [--read-only] [--args JSON]
```

- Supported `edit` actions (all require `--confirm` and mark the worker dirty for atomic save on
  `close`/idle reap): `rename-func`, `rename-global`, `rename-local`, `comment`, `prototype`,
  `set-global-type`, `set-local-type`, `declare-type`, `patch-bytes`, `patch-asm`, `rename-stack-var`.
- For `python`, assign return values to global `result` or print to stdout. **Always pass
  `--read-only` for read-only analysis scripts** so the worker does not mark the IDB dirty or
  rewrite a large `.i64` on idle close.
- Check `ida-cli logs [SESSION] -n 100` when diagnosing failures, and `ida-cli daemon status|stop`
  to inspect or stop the shared background daemon. Do not execute untrusted binaries.
