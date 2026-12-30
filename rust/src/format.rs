//! Compact, token-efficient output formatting for CLI & AI agents.
//! Use `--json` anywhere for lossless structured JSON output.

use serde_json::Value;

pub fn print_result(kind: &str, val: &Value, as_json: bool) {
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(val).unwrap_or_else(|_| val.to_string())
        );
        return;
    }
    match kind {
        "sessions" => fmt_sessions(val),
        "meta" => fmt_kv(val),
        "funcs" | "globals" => fmt_paged_table(val, &["address", "size", "name"]),
        "imports" => fmt_paged_table(val, &["address", "module", "name"]),
        "strings" => fmt_strings(val),
        "decompile" => fmt_decompile(val),
        "disasm" => fmt_disasm(val),
        "xrefs" => fmt_xrefs(val),
        "inspect_segments" => fmt_segments(val),
        "inspect_exports" => fmt_exports(val),
        "search" => fmt_search(val),
        "bytes" => {
            let addr = val.get("address").and_then(|v| v.as_str()).unwrap_or("");
            let size = val.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
            let hex = val.get("hex").and_then(|v| v.as_str()).unwrap_or("");
            println!("{addr} ({size} bytes):\n{hex}");
        }
        "types" => fmt_paged_table(val, &["ordinal", "size", "name"]),
        "python" => fmt_python(val),
        _ => println!(
            "{}",
            serde_json::to_string_pretty(val).unwrap_or_else(|_| val.to_string())
        ),
    }
}

fn fmt_kv(val: &Value) {
    if let Some(obj) = val.as_object() {
        for (k, v) in obj {
            let s = match v {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            println!("{k}: {s}");
        }
    }
}

fn fmt_sessions(val: &Value) {
    let root = val.get("project_root").and_then(|v| v.as_str()).unwrap_or("");
    let cur = val
        .get("current_session")
        .and_then(|v| v.as_str())
        .unwrap_or("-");
    let workers = val.get("workers").and_then(|v| v.as_u64()).unwrap_or(0);
    println!("project: {root}  current: {cur}  active_workers: {workers}");
    if let Some(map) = val.get("sessions").and_then(|v| v.as_object()) {
        if map.is_empty() {
            println!("(no sessions)");
            return;
        }
        for (name, row) in map {
            let mark = if name == cur { "*" } else { " " };
            let phase = row.get("phase").and_then(|v| v.as_str()).unwrap_or("?");
            let wr = if row.get("worker_running").and_then(|v| v.as_bool()) == Some(true) {
                "warm"
            } else {
                "cold"
            };
            let src = row.get("source").and_then(|v| v.as_str()).unwrap_or("");
            println!("{mark} {name:<28} {phase:<12} [{wr}]  {src}");
        }
    }
}

fn fmt_paged_table(val: &Value, cols: &[&str]) {
    if let Some(rows) = val.get("data").and_then(|v| v.as_array()) {
        for row in rows {
            let parts: Vec<String> = cols
                .iter()
                .filter_map(|c| {
                    row.get(*c).map(|v| match v {
                        Value::String(s) => s.clone(),
                        Value::Null => "-".into(),
                        other => other.to_string(),
                    })
                })
                .collect();
            println!("{}", parts.join("\t"));
        }
    }
    if let Some(next) = val.get("next_offset").and_then(|v| v.as_u64()) {
        println!("# next_offset={next}");
    }
}

fn fmt_strings(val: &Value) {
    if let Some(rows) = val.get("data").and_then(|v| v.as_array()) {
        for row in rows {
            let addr = row.get("address").and_then(|v| v.as_str()).unwrap_or("");
            let text = row
                .get("string")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .replace('\r', "\\r")
                .replace('\n', "\\n");
            println!("{addr}\t{text}");
        }
    }
    if let Some(next) = val.get("next_offset").and_then(|v| v.as_u64()) {
        println!("# next_offset={next}");
    }
}

fn fmt_decompile(val: &Value) {
    let Some(items) = val.get("items").and_then(|v| v.as_array()) else {
        return;
    };
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            println!();
        }
        if let Some(err) = item.get("error").and_then(|v| v.as_str()) {
            let target = item.get("target").and_then(|v| v.as_str()).unwrap_or("?");
            println!("// ERROR {target}: {err}");
            continue;
        }
        let name = item.get("name").and_then(|v| v.as_str()).unwrap_or("?");
        let addr = item.get("address").and_then(|v| v.as_str()).unwrap_or("?");
        let total = item.get("total_lines").and_then(|v| v.as_u64()).unwrap_or(0);
        let offset = item.get("offset").and_then(|v| v.as_u64()).unwrap_or(0);
        let code = item.get("code").and_then(|v| v.as_str()).unwrap_or("");
        println!("// === {name} @ {addr} (lines {offset}.. / total {total}) ===");
        println!("{code}");
        if item.get("truncated").and_then(|v| v.as_bool()) == Some(true) {
            let next = item.get("next_offset").and_then(|v| v.as_u64()).unwrap_or(0);
            println!("// ... truncated (total_lines={total}, pass --offset {next} to continue)");
        }
    }
}

fn fmt_disasm(val: &Value) {
    let Some(items) = val.get("items").and_then(|v| v.as_array()) else {
        return;
    };
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            println!();
        }
        if let Some(err) = item.get("error").and_then(|v| v.as_str()) {
            let target = item.get("target").and_then(|v| v.as_str()).unwrap_or("?");
            println!("; ERROR {target}: {err}");
            continue;
        }
        let name = item.get("name").and_then(|v| v.as_str()).unwrap_or("?");
        let start = item.get("start_ea").and_then(|v| v.as_str()).unwrap_or("?");
        let total = item.get("total_lines").and_then(|v| v.as_u64()).unwrap_or(0);
        println!("; === {name} @ {start} (total_insns={total}) ===");
        if let Some(lines) = item.get("lines").and_then(|v| v.as_array()) {
            for l in lines {
                if let Some(lbl) = l.get("label").and_then(|v| v.as_str()) {
                    println!("{lbl}:");
                }
                let ea = l.get("address").and_then(|v| v.as_str()).unwrap_or("");
                let insn = l.get("instruction").and_then(|v| v.as_str()).unwrap_or("");
                let cmt = l
                    .get("comments")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        let s: Vec<&str> = arr.iter().filter_map(|x| x.as_str()).collect();
                        if s.is_empty() {
                            String::new()
                        } else {
                            format!(" ; {}", s.join(" | "))
                        }
                    })
                    .unwrap_or_default();
                println!("  {ea}  {insn}{cmt}");
            }
        }
        if item.get("truncated").and_then(|v| v.as_bool()) == Some(true) {
            let next = item.get("next_offset").and_then(|v| v.as_u64()).unwrap_or(0);
            println!("; ... truncated (total_lines={total}, pass --offset {next})");
        }
    }
}

fn fmt_xrefs(val: &Value) {
    let Some(results) = val.get("results").and_then(|v| v.as_array()) else {
        return;
    };
    for block in results {
        if let Some(err) = block.get("error").and_then(|v| v.as_str()) {
            let target = block.get("target").and_then(|v| v.as_str()).unwrap_or("?");
            println!("# ERROR {target}: {err}");
            continue;
        }
        let target = block.get("target").and_then(|v| v.as_str()).unwrap_or("?");
        let addr = block.get("address").and_then(|v| v.as_str()).unwrap_or("?");
        let kind = block.get("kind").and_then(|v| v.as_str()).unwrap_or("?");
        let items = block.get("items").and_then(|v| v.as_array());
        println!("# xrefs ({kind}) for {target} ({addr}) [{}]", items.map(|a| a.len()).unwrap_or(0));
        if let Some(arr) = items {
            for r in arr {
                match kind {
                    "to" => {
                        let a = r.get("address").and_then(|v| v.as_str()).unwrap_or("");
                        let ty = r.get("type").and_then(|v| v.as_str()).unwrap_or("");
                        let fn_name = r
                            .get("function")
                            .and_then(|f| f.get("name"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("<no-func>");
                        let fn_addr = r
                            .get("function")
                            .and_then(|f| f.get("address"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        println!("  {a}\t{ty}\t{fn_name} ({fn_addr})");
                    }
                    "from" => {
                        let to = r.get("to").and_then(|v| v.as_str()).unwrap_or("");
                        let ty = if r.get("is_code").and_then(|v| v.as_bool()) == Some(true) {
                            "code"
                        } else {
                            "data"
                        };
                        let name = r
                            .get("target_name")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        println!("  -> {to}\t{ty}\t{name}");
                    }
                    "callers" => {
                        let a = r.get("address").and_then(|v| v.as_str()).unwrap_or("");
                        let n = r.get("name").and_then(|v| v.as_str()).unwrap_or("");
                        println!("  {a}\t{n}");
                    }
                    "callees" => {
                        let a = r.get("address").and_then(|v| v.as_str()).unwrap_or("");
                        let ty = r.get("type").and_then(|v| v.as_str()).unwrap_or("");
                        let n = r.get("name").and_then(|v| v.as_str()).unwrap_or("");
                        println!("  {a}\t{ty}\t{n}");
                    }
                    _ => println!("  {r}"),
                }
            }
        }
    }
}

fn fmt_segments(val: &Value) {
    if let Some(arr) = val.as_array() {
        for s in arr {
            let name = s.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let start = s.get("start").and_then(|v| v.as_str()).unwrap_or("");
            let end = s.get("end").and_then(|v| v.as_str()).unwrap_or("");
            let perms = s.get("permissions").and_then(|v| v.as_str()).unwrap_or("");
            let cls = s.get("class").and_then(|v| v.as_str()).unwrap_or("");
            let foff = s
                .get("file_offset")
                .and_then(|v| v.as_u64())
                .map(|o| format!("{o:#x}"))
                .unwrap_or_else(|| "-".into());
            println!("{name:<14} {start}..{end}  {perms:<4} {cls:<8} file_off={foff}");
        }
    }
}

fn fmt_exports(val: &Value) {
    if let Some(arr) = val.as_array() {
        for e in arr {
            let ord = e.get("ordinal").and_then(|v| v.as_u64()).unwrap_or(0);
            let addr = e.get("address").and_then(|v| v.as_str()).unwrap_or("-");
            let name = e.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let fwd = e
                .get("forwarder")
                .and_then(|v| v.as_str())
                .map(|f| format!(" -> {f}"))
                .unwrap_or_default();
            println!("#{ord:<6} {addr:<18} {name}{fwd}");
        }
    }
}

fn fmt_search(val: &Value) {
    if let Some(arr) = val.as_array() {
        for m in arr {
            let addr = m.get("address").and_then(|v| v.as_str()).unwrap_or("");
            let seg = m.get("segment").and_then(|v| v.as_str()).unwrap_or("");
            let func = m.get("function").and_then(|v| v.as_str()).unwrap_or("");
            println!("{addr}\t{seg}\t{func}");
        }
    }
}

fn fmt_python(val: &Value) {
    if let Some(out) = val.get("stdout").and_then(|v| v.as_str()) {
        if !out.is_empty() {
            print!("{out}");
            if !out.ends_with('\n') {
                println!();
            }
        }
    }
    if let Some(err) = val.get("stderr").and_then(|v| v.as_str()) {
        if !err.is_empty() {
            eprint!("{err}");
        }
    }
    if let Some(res) = val.get("result") {
        if !res.is_null() {
            println!(
                "{}",
                serde_json::to_string_pretty(res).unwrap_or_else(|_| res.to_string())
            );
        }
    }
}
