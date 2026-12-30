//! User-facing CLI parser and command dispatcher.

use std::fs;
use std::io::Read;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::daemon::call_daemon;
use crate::fingerprint::display_path;
use crate::format::print_result;
use crate::state::{normalize_wsl_or_win_path, resolve_project_root};

const HELP: &str = r#"ida-cli — Low-memory Rust CLI + on-demand daemon for IDA Pro 9.4

GLOBAL OPTIONS (anywhere):
  -p, --project <DIR>     Project root owning `.ida` (default: walk up for `.ida`, else CWD)
  -s, --session <NAME>    Target session name (default: $IDA_SESSION or `.ida/current-session`)
  --path <FILE>           One-off target by analyzed binary path
  --json                  Emit structured JSON instead of compact text

LIFECYCLE:
  open <FILE> [-s NAME] [--reset] [--wait [--timeout SEC]]
  status [SESSION]                      Non-blocking persistent job state (never starts IDA)
  wait [SESSION] [--timeout SEC]        Poll until detached analysis finishes (Ctrl-C safe)
  sessions                              List all project sessions and worker state
  use <SESSION> | --path <FILE>         Set active session in `.ida/current-session`
  current                               Show current active session
  rename <OLD> <NEW>                    Rename a non-active session
  close [SESSION] [--save|--no-save]    Stop warm worker (clean IDBs are never rewritten)
  abort [SESSION] [--job-id ID] --confirm
  logs [SESSION] [-n 100]               Tail events, bootstrap.log, worker.stderr.log
  daemon <status|stop>                  Inspect or stop the local background daemon

ANALYSIS (auto-reuses warm idalib worker):
  meta                                  Binary metadata (base, hashes, arch, decompiler)
  funcs [FILTER] [--offset N] [--count N]       Substring or /regex/ function search
  func <ADDR|NAME> [--by auto|address|name]     Resolve single function + prototype
  imports [FILTER] [--offset N] [--count N]     Filter by module or symbol (/regex/ ok)
  strings [FILTER] [--offset N] [--count N]     Filter IDA strings (/regex/ ok)
  globals [FILTER] [--offset N] [--count N]     Filter non-function symbols (/regex/ ok)
  decompile <ADDR...> [--offset N] [--max-lines 250] [--no-addr]
  disasm <ADDR...> [--offset N] [--max-lines 250]
  xrefs <ADDR...> [--kind to|from|callers|callees] [--max 200]
  blocks <ADDR>                         Basic blocks and CFG edges
  inspect <segments|exports|entries>    Segments, DLL exports, or entry points
  search <QUERY> [--kind bytes|text] [--encoding UTF-8|UTF-16LE] [--segment S] [--start EA] [--end EA] [--max 100]
  bytes <ADDR> <SIZE>                   Read loaded bytes (reports UNLOADED_RANGE cleanly)
  types [FILTER] [--offset N] [--count N]
  struct <NAME> [--at ADDR]             Inspect local struct/type (and decode values at ADDR)
  field-xrefs <STRUCT> <FIELD>          Cross-references to a struct member

EDIT & IDAPYTHON:
  edit <ACTION> [ARGS...] --confirm     Actions: rename-func, rename-global, rename-local,
                                        comment, prototype, set-global-type, set-local-type,
                                        declare-type, patch-bytes, patch-asm, rename-stack-var
  python (-c CODE | -f FILE | --stdin) [--read-only] [--args JSON]
                                        `--read-only` avoids marking IDB dirty / rewriting SSD
"#;

struct GlobalOpts {
    project: Option<String>,
    session: Option<String>,
    path: Option<String>,
    as_json: bool,
}

fn split_globals(raw: &[String]) -> Result<(GlobalOpts, Vec<String>), String> {
    let mut g = GlobalOpts {
        project: None,
        session: std::env::var("IDA_SESSION").ok().filter(|s| !s.is_empty()),
        path: None,
        as_json: false,
    };
    let mut rest = Vec::new();
    let mut i = 0;
    while i < raw.len() {
        match raw[i].as_str() {
            "-p" | "--project" | "--project-root" => {
                let v = raw.get(i + 1).ok_or("missing value for --project")?;
                g.project = Some(v.clone());
                i += 2;
            }
            "-s" | "--session" => {
                let v = raw.get(i + 1).ok_or("missing value for --session")?;
                g.session = Some(v.clone());
                i += 2;
            }
            "--path" => {
                let v = raw.get(i + 1).ok_or("missing value for --path")?;
                g.path = Some(v.clone());
                i += 2;
            }
            "--json" => {
                g.as_json = true;
                i += 1;
            }
            _ => {
                rest.push(raw[i].clone());
                i += 1;
            }
        }
    }
    Ok((g, rest))
}

fn parse_flags(args: &[String]) -> (Vec<String>, std::collections::HashMap<String, Option<String>>) {
    let mut pos = Vec::new();
    let mut flags = std::collections::HashMap::new();
    let mut i = 0;
    let bool_flags = [
        "--reset",
        "--wait",
        "--save",
        "--no-save",
        "--confirm",
        "--no-addr",
        "--no-context",
        "--read-only",
        "--readonly",
        "--stdin",
        "--repeatable",
    ];
    while i < args.len() {
        let a = &args[i];
        if a == "--" {
            pos.extend_from_slice(&args[i + 1..]);
            break;
        }
        if bool_flags.contains(&a.as_str()) {
            flags.insert(a.clone(), None);
            i += 1;
        } else if a.starts_with("--") || matches!(a.as_str(), "-c" | "-f" | "-n") {
            if let Some((k, v)) = a.split_once('=') {
                flags.insert(k.to_string(), Some(v.to_string()));
                i += 1;
            } else if let Some(v) = args.get(i + 1) {
                flags.insert(a.clone(), Some(v.clone()));
                i += 2;
            } else {
                flags.insert(a.clone(), None);
                i += 1;
            }
        } else {
            pos.push(a.clone());
            i += 1;
        }
    }
    (pos, flags)
}

fn opt_u64(
    flags: &std::collections::HashMap<String, Option<String>>,
    key: &str,
    default: u64,
) -> Result<u64, String> {
    match flags.get(key) {
        None => Ok(default),
        Some(Some(v)) => v
            .parse::<u64>()
            .map_err(|_| format!("invalid integer for {key}: {v}")),
        Some(None) => Err(format!("missing value for {key}")),
    }
}

fn opt_str<'a>(
    flags: &'a std::collections::HashMap<String, Option<String>>,
    key: &str,
) -> Option<&'a str> {
    flags.get(key).and_then(|v| v.as_deref())
}

pub fn run(raw_args: &[String]) -> i32 {
    if raw_args.is_empty()
        || matches!(raw_args[0].as_str(), "-h" | "--help" | "help")
    {
        print!("{HELP}");
        return 0;
    }
    if matches!(raw_args[0].as_str(), "-V" | "--version") {
        println!("ida-cli {}", env!("CARGO_PKG_VERSION"));
        return 0;
    }
    match run_inner(raw_args) {
        Ok(()) => 0,
        Err(msg) => {
            eprintln!("error: {msg}");
            1
        }
    }
}

fn run_inner(raw_args: &[String]) -> Result<(), String> {
    let (g, rest) = split_globals(raw_args)?;
    let cmd = rest.first().map(|s| s.as_str()).ok_or("missing subcommand")?;
    let sub = &rest[1..];

    if cmd == "daemon" {
        let action = sub.first().map(|s| s.as_str()).unwrap_or("status");
        return match action {
            "status" => {
                let res = call_daemon(json!({"cmd": "daemon_status"}), false)?;
                print_result("daemon", &res, g.as_json);
                Ok(())
            }
            "stop" => {
                let res = call_daemon(json!({"cmd": "daemon_stop"}), false)?;
                print_result("daemon", &res, g.as_json);
                Ok(())
            }
            other => Err(format!("unknown daemon action: {other} (use status|stop)")),
        };
    }

    let project_root = display_path(&resolve_project_root(g.project.as_deref())?);
    let make_req = |dcmd: &str, params: Value| -> Value {
        json!({
            "cmd": dcmd,
            "project_root": project_root,
            "session": g.session,
            "path": g.path,
            "params": params,
        })
    };
    let worker_req = |method: &str, args: Value, retry_read: bool| -> Result<Value, String> {
        call_daemon(
            make_req(
                "worker_call",
                json!({"method": method, "args": args, "retry_read": retry_read}),
            ),
            true,
        )
    };

    let (pos, flags) = parse_flags(sub);

    match cmd {
        "open" => {
            let file = pos.first().ok_or("usage: ida-cli open <FILE> [-s NAME] [--reset] [--wait]")?;
            let reset = flags.contains_key("--reset");
            let res = call_daemon(make_req("open", json!({"path": file, "reset": reset})), true)?;
            if flags.contains_key("--wait") {
                let sess = res
                    .get("session")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let timeout = opt_u64(&flags, "--timeout", 0)?;
                let final_st = wait_loop(&project_root, sess.as_deref(), timeout)?;
                print_result("status", &final_st, g.as_json);
            } else {
                print_result("open", &res, g.as_json);
            }
        }
        "status" | "analysis-status" => {
            let sess = pos.first().map(|s| s.as_str()).or(g.session.as_deref());
            let res = call_daemon(
                json!({"cmd": "status", "project_root": project_root, "session": sess, "params": {}}),
                true,
            )?;
            print_result("status", &res, g.as_json);
        }
        "wait" => {
            let sess = pos.first().map(|s| s.as_str()).or(g.session.as_deref());
            let timeout = opt_u64(&flags, "--timeout", 0)?;
            let res = wait_loop(&project_root, sess, timeout)?;
            print_result("status", &res, g.as_json);
        }
        "sessions" => {
            let res = call_daemon(make_req("sessions", json!({})), true)?;
            print_result("sessions", &res, g.as_json);
        }
        "use" => {
            let sess = pos.first().map(|s| s.as_str()).or(g.session.as_deref());
            let res = call_daemon(
                json!({"cmd": "use", "project_root": project_root, "session": sess, "path": g.path, "params": {}}),
                true,
            )?;
            print_result("use", &res, g.as_json);
        }
        "current" => {
            let res = call_daemon(make_req("current", json!({})), true)?;
            print_result("current", &res, g.as_json);
        }
        "rename" => {
            if pos.len() < 2 {
                return Err("usage: ida-cli rename <OLD> <NEW>".into());
            }
            let res = call_daemon(
                make_req("rename", json!({"old": pos[0], "new": pos[1]})),
                true,
            )?;
            print_result("rename", &res, g.as_json);
        }
        "close" => {
            let sess = pos.first().map(|s| s.as_str()).or(g.session.as_deref());
            let save: Option<bool> = if flags.contains_key("--save") {
                Some(true)
            } else if flags.contains_key("--no-save") {
                Some(false)
            } else {
                None
            };
            let res = call_daemon(
                json!({"cmd": "close", "project_root": project_root, "session": sess, "params": {"save": save}}),
                true,
            )?;
            print_result("close", &res, g.as_json);
        }
        "abort" => {
            if !flags.contains_key("--confirm") {
                return Err("abort requires --confirm".into());
            }
            let sess = pos.first().map(|s| s.as_str()).or(g.session.as_deref());
            let job_id = opt_str(&flags, "--job-id");
            let res = call_daemon(
                json!({"cmd": "abort", "project_root": project_root, "session": sess, "params": {"job_id": job_id}}),
                true,
            )?;
            print_result("abort", &res, g.as_json);
        }
        "logs" => {
            let sess = pos.first().map(|s| s.as_str()).or(g.session.as_deref());
            let lines = opt_u64(&flags, "-n", 0)
                .ok()
                .filter(|&v| v > 0)
                .unwrap_or(opt_u64(&flags, "--lines", 100)?);
            let res = call_daemon(
                json!({"cmd": "logs", "project_root": project_root, "session": sess, "params": {"lines": lines}}),
                true,
            )?;
            print_result("logs", &res, g.as_json);
        }
        "meta" | "metadata" => {
            let res = worker_req("metadata", json!({}), true)?;
            print_result("meta", &res, g.as_json);
        }
        "funcs" | "functions" => {
            let filter = pos.first().cloned().or_else(|| opt_str(&flags, "--filter").map(String::from)).unwrap_or_default();
            let offset = opt_u64(&flags, "--offset", 0)?;
            let count = opt_u64(&flags, "--count", 100)?;
            let res = worker_req("functions", json!({"filter": filter, "offset": offset, "count": count}), true)?;
            print_result("funcs", &res, g.as_json);
        }
        "func" | "function" => {
            let val = pos.first().ok_or("usage: ida-cli func <ADDR|NAME>")?;
            let by = opt_str(&flags, "--by").unwrap_or("auto");
            let res = worker_req("function", json!({"value": val, "by": by}), true)?;
            print_result("meta", &res, g.as_json);
        }
        "imports" => {
            let filter = pos.first().cloned().or_else(|| opt_str(&flags, "--filter").map(String::from)).unwrap_or_default();
            let offset = opt_u64(&flags, "--offset", 0)?;
            let count = opt_u64(&flags, "--count", 100)?;
            let res = worker_req("imports", json!({"filter": filter, "offset": offset, "count": count}), true)?;
            print_result("imports", &res, g.as_json);
        }
        "strings" => {
            let filter = pos.first().cloned().or_else(|| opt_str(&flags, "--filter").map(String::from)).unwrap_or_default();
            let offset = opt_u64(&flags, "--offset", 0)?;
            let count = opt_u64(&flags, "--count", 100)?;
            let res = worker_req("strings", json!({"filter": filter, "offset": offset, "count": count}), true)?;
            print_result("strings", &res, g.as_json);
        }
        "globals" => {
            let filter = pos.first().cloned().or_else(|| opt_str(&flags, "--filter").map(String::from)).unwrap_or_default();
            let offset = opt_u64(&flags, "--offset", 0)?;
            let count = opt_u64(&flags, "--count", 100)?;
            let res = worker_req("globals", json!({"filter": filter, "offset": offset, "count": count}), true)?;
            print_result("globals", &res, g.as_json);
        }
        "decompile" | "dec" => {
            if pos.is_empty() {
                return Err("usage: ida-cli decompile <ADDR|NAME...> [--offset N] [--max-lines 250]".into());
            }
            let offset = opt_u64(&flags, "--offset", 0)?;
            let max_lines = opt_u64(&flags, "--max-lines", 250)?;
            let include_addresses = !flags.contains_key("--no-addr");
            let res = worker_req(
                "decompile",
                json!({
                    "addresses": pos,
                    "offset": offset,
                    "max_lines": max_lines,
                    "include_addresses": include_addresses,
                }),
                true,
            )?;
            print_result("decompile", &res, g.as_json);
        }
        "disasm" | "disassemble" => {
            if pos.is_empty() {
                return Err("usage: ida-cli disasm <ADDR|NAME...> [--offset N] [--max-lines 250]".into());
            }
            let offset = opt_u64(&flags, "--offset", 0)?;
            let max_lines = opt_u64(&flags, "--max-lines", 250)?;
            let res = worker_req(
                "disassemble",
                json!({"addresses": pos, "offset": offset, "max_lines": max_lines}),
                true,
            )?;
            print_result("disasm", &res, g.as_json);
        }
        "xrefs" => {
            if pos.is_empty() {
                return Err("usage: ida-cli xrefs <ADDR|NAME...> [--kind to|from|callers|callees]".into());
            }
            let kind = opt_str(&flags, "--kind").unwrap_or("to");
            let max = opt_u64(&flags, "--max", 200)?;
            let res = worker_req(
                "xrefs",
                json!({"addresses": pos, "kind": kind, "max_results": max}),
                true,
            )?;
            print_result("xrefs", &res, g.as_json);
        }
        "blocks" | "basic-blocks" => {
            let addr = pos.first().ok_or("usage: ida-cli blocks <ADDR|NAME>")?;
            let res = worker_req("basic_blocks", json!({"address": addr}), true)?;
            print_result("blocks", &res, g.as_json);
        }
        "inspect" => {
            let raw_kind = pos.first().map(|s| s.as_str()).ok_or("usage: ida-cli inspect <segments|exports|entries>")?;
            let kind = match raw_kind {
                "entries" | "entry_points" | "entry-points" => "entry_points",
                "exports" => "exports",
                "segments" | "sections" => "segments",
                other => return Err(format!("invalid inspect kind: {other}")),
            };
            let res = worker_req("inspect", json!({"kind": kind}), true)?;
            let fmt = if kind == "segments" { "inspect_segments" } else { "inspect_exports" };
            print_result(fmt, &res, g.as_json);
        }
        "search" => {
            let query = pos.first().ok_or("usage: ida-cli search <QUERY> [--kind bytes|text]")?;
            let kind = opt_str(&flags, "--kind").unwrap_or("bytes");
            let encoding = opt_str(&flags, "--encoding").unwrap_or("UTF-8");
            let segment = opt_str(&flags, "--segment");
            let start = opt_str(&flags, "--start");
            let end = opt_str(&flags, "--end");
            let max = opt_u64(&flags, "--max", 100)?;
            let context = !flags.contains_key("--no-context");
            let res = worker_req(
                "search",
                json!({
                    "query": query,
                    "kind": kind,
                    "encoding": encoding,
                    "segment": segment,
                    "start": start,
                    "end": end,
                    "max_results": max,
                    "context": context,
                }),
                true,
            )?;
            print_result("search", &res, g.as_json);
        }
        "bytes" => {
            if pos.len() < 2 {
                return Err("usage: ida-cli bytes <ADDR> <SIZE>".into());
            }
            let size: u64 = pos[1].parse().map_err(|_| "invalid size")?;
            let res = worker_req("bytes", json!({"address": pos[0], "size": size}), true)?;
            print_result("bytes", &res, g.as_json);
        }
        "types" => {
            let filter = pos.first().cloned().or_else(|| opt_str(&flags, "--filter").map(String::from)).unwrap_or_default();
            let offset = opt_u64(&flags, "--offset", 0)?;
            let count = opt_u64(&flags, "--count", 100)?;
            let res = worker_req("types", json!({"filter": filter, "offset": offset, "count": count}), true)?;
            print_result("types", &res, g.as_json);
        }
        "struct" => {
            let name = pos.first().ok_or("usage: ida-cli struct <NAME> [--at ADDR]")?;
            let at = opt_str(&flags, "--at");
            let res = worker_req("struct", json!({"name": name, "address": at}), true)?;
            print_result("struct", &res, g.as_json);
        }
        "field-xrefs" => {
            if pos.len() < 2 {
                return Err("usage: ida-cli field-xrefs <STRUCT> <FIELD>".into());
            }
            let res = worker_req(
                "xrefs_to_field",
                json!({"struct_name": pos[0], "field_name": pos[1]}),
                true,
            )?;
            print_result("field_xrefs", &res, g.as_json);
        }
        "edit" => {
            if !flags.contains_key("--confirm") {
                return Err("edit commands require --confirm".into());
            }
            let action = pos.first().map(|s| s.as_str()).ok_or("usage: ida-cli edit <ACTION> [ARGS...] --confirm")?;
            let a = &pos[1..];
            let (method, params) = match action {
                "rename-func" if a.len() >= 2 => ("rename_function", json!({"address": a[0], "new_name": a[1]})),
                "rename-global" if a.len() >= 2 => ("rename_global", json!({"target": a[0], "new_name": a[1]})),
                "rename-local" if a.len() >= 3 => ("rename_local", json!({"address": a[0], "old_name": a[1], "new_name": a[2]})),
                "comment" if a.len() >= 2 => ("set_comment", json!({"address": a[0], "comment": a[1], "repeatable": flags.contains_key("--repeatable")})),
                "prototype" if a.len() >= 2 => ("set_prototype", json!({"address": a[0], "prototype": a[1]})),
                "set-global-type" if a.len() >= 2 => ("set_global_type", json!({"target": a[0], "new_type": a[1]})),
                "set-local-type" if a.len() >= 3 => ("set_local_type", json!({"address": a[0], "variable_name": a[1], "new_type": a[2]})),
                "declare-type" if !a.is_empty() => ("declare_type", json!({"c_declaration": a[0]})),
                "patch-bytes" if a.len() >= 2 => ("patch_bytes", json!({"address": a[0], "hex_bytes": a[1]})),
                "patch-asm" if a.len() >= 2 => ("patch_asm", json!({"address": a[0], "instructions": a[1]})),
                "rename-stack-var" if a.len() >= 3 => ("rename_stack_var", json!({"address": a[0], "old_name": a[1], "new_name": a[2]})),
                _ => return Err(format!("invalid edit action or missing args: {action}")),
            };
            let res = worker_req(method, params, false)?;
            print_result("edit", &res, g.as_json);
        }
        "python" | "py" => {
            let read_only = flags.contains_key("--read-only") || flags.contains_key("--readonly");
            let arguments: Value = match opt_str(&flags, "--args") {
                Some(raw) => serde_json::from_str(raw).map_err(|e| format!("invalid --args JSON: {e}"))?,
                None => json!({}),
            };
            let (code, filename) = if let Some(inline) = opt_str(&flags, "-c").or_else(|| opt_str(&flags, "--code")) {
                (inline.to_string(), None)
            } else if let Some(script) = opt_str(&flags, "-f").or_else(|| opt_str(&flags, "--script")) {
                let mut sp = normalize_wsl_or_win_path(script);
                if !sp.is_absolute() {
                    sp = PathBuf::from(&project_root).join(sp);
                }
                let text = fs::read_to_string(&sp).map_err(|e| format!("read script {}: {e}", sp.display()))?;
                (text.trim_start_matches('\u{feff}').to_string(), Some(display_path(&sp)))
            } else if flags.contains_key("--stdin") {
                let mut buf = String::new();
                std::io::stdin()
                    .read_to_string(&mut buf)
                    .map_err(|e| format!("read stdin: {e}"))?;
                (buf, Some("<stdin>".into()))
            } else {
                return Err("python requires one of `-c CODE`, `-f SCRIPT`, or `--stdin`".into());
            };
            let res = worker_req(
                "python",
                json!({
                    "code": code,
                    "filename": filename,
                    "arguments": arguments,
                    "read_only": read_only,
                }),
                false,
            )?;
            print_result("python", &res, g.as_json);
        }
        other => return Err(format!("unknown command: {other} (run `ida-cli --help`)")),
    }
    Ok(())
}

fn wait_loop(project_root: &str, session: Option<&str>, timeout_secs: u64) -> Result<Value, String> {
    let deadline = if timeout_secs > 0 {
        Some(Instant::now() + Duration::from_secs(timeout_secs))
    } else {
        None
    };
    loop {
        let res = call_daemon(
            json!({
                "cmd": "status",
                "project_root": project_root,
                "session": session,
                "params": {},
            }),
            true,
        )?;
        let phase = res
            .get("analysis")
            .and_then(|a| a.get("phase"))
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        if !matches!(phase, "launching" | "queued" | "analyzing" | "publishing") {
            return Ok(res);
        }
        if let Some(dl) = deadline {
            if Instant::now() >= dl {
                return Err(format!(
                    "WAIT_TIMEOUT: still {phase} after {timeout_secs}s (detached job keeps running)"
                ));
            }
        }
        thread::sleep(Duration::from_millis(500));
    }
}
