"""Pure-stdlib NDJSON worker for IDA Professional 9.4 idalib.

Zero external dependencies (no mcp, no pydantic, no anyio, no ida-pro-mcp).
Redirects native fd 1 to os.devnull so libida C-level output can never corrupt
the JSON-lines IPC pipe; protocol responses are written to a duplicated fd.
"""

from __future__ import annotations

import argparse
import ctypes
import io
import json
import os
import sys
import traceback
import uuid
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Slim stdlib idalib NDJSON worker")
    parser.add_argument("--session-id", required=True)
    parser.add_argument("--session-dir", required=True)
    parser.add_argument("--database-dir", required=True)
    parser.add_argument("--ida-user-dir", required=True)
    parser.add_argument("--pid-file", required=True)
    parser.add_argument("--ida-dir", required=True)
    parser.add_argument("--idalib-python", required=True)
    return parser.parse_args()


def _init_protocol_pipe():
    """Duplicate fd 1 for clean NDJSON output and redirect fd 1 to devnull."""
    proto_fd = os.dup(1)
    null_fd = os.open(os.devnull, os.O_WRONLY)
    os.dup2(null_fd, 1)
    os.close(null_fd)
    return os.fdopen(proto_fd, "w", encoding="utf-8", buffering=1)


def _flush_c_stdio() -> None:
    try:
        if os.name == "nt":
            ctypes.CDLL("msvcrt").fflush(None)
        else:
            ctypes.CDLL(None).fflush(None)
    except Exception:
        pass


def _json_safe(value: Any, depth: int = 0) -> Any:
    if depth > 10:
        return repr(value)
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, bytes):
        return {"hex": value.hex()}
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, dict):
        return {str(k): _json_safe(v, depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_json_safe(v, depth + 1) for v in value]
    return repr(value)


def _atomic_save(database: Path, save_fn, close_fn) -> None:
    staging = database.with_name(f"{database.stem}.save-{uuid.uuid4().hex}{database.suffix}")
    if not save_fn(str(staging)) or not staging.is_file() or not staging.stat().st_size:
        raise RuntimeError(f"DATABASE_SAVE_FAILED: original retained; candidate: {staging}")
    close_fn()
    with staging.open("r+b") as stream:
        os.fsync(stream.fileno())
    os.replace(staging, database)


def main() -> int:
    args = _parse_args()
    session_dir = Path(args.session_dir).resolve()
    database_dir = Path(args.database_dir).resolve()
    ida_user_dir = Path(args.ida_user_dir).resolve()
    session_dir.mkdir(parents=True, exist_ok=True)
    database_dir.mkdir(parents=True, exist_ok=True)
    ida_user_dir.mkdir(parents=True, exist_ok=True)
    Path(args.pid_file).write_text(str(os.getpid()), encoding="ascii")

    os.environ["IDAUSR"] = str(ida_user_dir)
    os.environ["IDADIR"] = str(Path(args.ida_dir).resolve())

    # Preserve clean protocol channel before loading libida.
    proto_out = _init_protocol_pipe()

    worker_dir = Path(__file__).resolve().parent
    repo_root = worker_dir.parent
    for entry in (str(worker_dir), str(repo_root)):
        if entry not in sys.path:
            sys.path.insert(0, entry)
    idalib_py = str(Path(args.idalib_python).resolve())
    if idalib_py not in sys.path:
        sys.path.insert(0, idalib_py)

    try:
        import idapro  # Must be imported first to initialize idalib.

        libida = idapro.libida
        libida.enable_console_messages(False)

        import ida_auto
        import ida_bytes
        import ida_entry
        import ida_funcs
        import ida_gdl
        import ida_hexrays
        import ida_ida
        import ida_loader
        import ida_name
        import ida_segment
        import idaapi
        import idautils

        if worker_dir.name == "worker":
            from worker import ida_edit_ops as edit_ops
            from worker import ida_read_ops as read_ops
        else:
            import ida_edit_ops as edit_ops
            import ida_read_ops as read_ops
    finally:
        _flush_c_stdio()

    state: dict[str, Any] = {
        "source_path": None,
        "opened_path": None,
        "managed_database": None,
        "dirty": False,
        "decompiler_available": False,
    }

    py_ns: dict[str, Any] = {
        "__name__": "__ida_assistant__",
        "idapro": idapro,
        "idaapi": idaapi,
        "ida_auto": ida_auto,
        "ida_bytes": ida_bytes,
        "ida_entry": ida_entry,
        "ida_funcs": ida_funcs,
        "ida_gdl": ida_gdl,
        "ida_hexrays": ida_hexrays,
        "ida_ida": ida_ida,
        "ida_loader": ida_loader,
        "ida_name": ida_name,
        "ida_segment": ida_segment,
        "idautils": idautils,
        "SESSION_DIR": session_dir,
        "DATABASE_DIR": database_dir,
    }

    def has_database() -> bool:
        try:
            return bool(idaapi.get_input_file_path())
        except Exception:
            return False

    def database_path() -> str | None:
        try:
            return str(Path(idaapi.get_path(idaapi.PATH_TYPE_IDB)).resolve())
        except Exception:
            return None

    def close_file(save: bool | None = None) -> dict[str, Any]:
        if not has_database():
            return {"closed": False, "save": False, "reason": "no database is open"}
        should_save = state["dirty"] if save is None else bool(save)
        if should_save:
            target = state["managed_database"] or state["opened_path"]
            if target is None:
                raise RuntimeError("no database publication path")
            _atomic_save(
                target,
                lambda p: ida_loader.save_database(p, ida_loader.DBFL_COMP),
                lambda: libida.close_database(False),
            )
        else:
            libida.close_database(False)
        state["source_path"] = None
        state["opened_path"] = None
        state["managed_database"] = None
        state["dirty"] = False
        read_ops.invalidate_caches()
        return {"closed": True, "save": should_save}

    def open_file(
        path: str,
        database_path_arg: str | None = None,
        save_previous: bool | None = None,
    ) -> dict[str, Any]:
        source = Path(path).expanduser().resolve(strict=True)
        managed = Path(database_path_arg).resolve() if database_path_arg else None
        if managed is not None:
            if not managed.is_file():
                raise RuntimeError(f"project database does not exist: {managed}")
            opened = managed
        else:
            opened = source
        if has_database():
            close_file(save_previous)
        rc = libida.open_database(str(opened).encode("utf-8"), False, None)
        if rc:
            raise RuntimeError(f"idalib open_database failed for {opened} (rc={rc})")
        decompiler = False
        try:
            decompiler = bool(ida_hexrays.init_hexrays_plugin())
        except Exception:
            decompiler = False
        state["source_path"] = source
        state["opened_path"] = opened
        state["managed_database"] = managed
        state["dirty"] = False
        state["decompiler_available"] = decompiler
        read_ops.invalidate_caches()

        actual = database_path()
        probe = read_ops.integrity_probe(source)
        return {
            "source": str(source),
            "opened": str(opened),
            "database_path": actual,
            "decompiler_available": decompiler,
            "integrity": probe,
        }

    def python_exec(
        code: str,
        arguments: dict[str, Any] | None = None,
        filename: str | None = None,
        read_only: bool = False,
    ) -> dict[str, Any]:
        if not read_only:
            state["dirty"] = True
        out_buf, err_buf = io.StringIO(), io.StringIO()
        py_ns.pop("result", None)
        py_ns["arguments"] = arguments or {}
        try:
            with redirect_stdout(out_buf), redirect_stderr(err_buf):
                exec(
                    compile(code, filename or f"<ida-python:{args.session_id}>", "exec"),
                    py_ns,
                )
        except BaseException as exc:
            detail = traceback.format_exc()
            raise RuntimeError(
                f"IDAPython failed: {exc}\nstdout:\n{out_buf.getvalue()}\n"
                f"stderr:\n{err_buf.getvalue()}\n{detail}"
            ) from exc
        if not read_only:
            read_ops.invalidate_caches()
        return {
            "result": _json_safe(py_ns.get("result")),
            "stdout": out_buf.getvalue(),
            "stderr": err_buf.getvalue(),
            "dirty": state["dirty"],
        }

    def _status() -> dict[str, Any]:
        return {
            "session_id": args.session_id,
            "pid": os.getpid(),
            "has_database": has_database(),
            "dirty": state["dirty"],
            "database_path": database_path() if has_database() else None,
            "decompiler_available": state["decompiler_available"],
        }

    read_dispatch = {
        "ping": lambda p: {"ok": True, "pid": os.getpid()},
        "status": lambda p: _status(),
        "open_file": lambda p: open_file(
            p["path"], p.get("database_path"), p.get("save_previous")
        ),
        "close_file": lambda p: close_file(p.get("save")),
        "metadata": lambda p: read_ops.op_metadata(),
        "functions": lambda p: read_ops.op_functions(
            p.get("filter", ""), p.get("offset", 0), p.get("count", 100)
        ),
        "function": lambda p: read_ops.op_function(p["value"], p.get("by", "auto")),
        "imports": lambda p: read_ops.op_imports(
            p.get("filter", ""), p.get("offset", 0), p.get("count", 100)
        ),
        "strings": lambda p: read_ops.op_strings(
            p.get("filter", ""), p.get("offset", 0), p.get("count", 100)
        ),
        "globals": lambda p: read_ops.op_globals(
            p.get("filter", ""), p.get("offset", 0), p.get("count", 100)
        ),
        "decompile": lambda p: read_ops.op_decompile(
            p["addresses"],
            p.get("offset", 0),
            p.get("max_lines", 250),
            p.get("include_addresses", True),
        ),
        "disassemble": lambda p: read_ops.op_disassemble(
            p["addresses"], p.get("offset", 0), p.get("max_lines", 250)
        ),
        "xrefs": lambda p: read_ops.op_xrefs(
            p["addresses"], p.get("kind", "to"), p.get("max_results", 200)
        ),
        "basic_blocks": lambda p: read_ops.op_basic_blocks(p["address"]),
        "inspect": lambda p: read_ops.op_inspect(p["kind"]),
        "search": lambda p: read_ops.op_search(
            p["query"],
            p.get("kind", "bytes"),
            p.get("encoding", "UTF-8"),
            p.get("segment"),
            p.get("start"),
            p.get("end"),
            p.get("max_results", 100),
            p.get("context", True),
        ),
        "bytes": lambda p: read_ops.op_bytes(p["address"], p["size"]),
        "types": lambda p: read_ops.op_types(
            p.get("filter", ""), p.get("offset", 0), p.get("count", 100)
        ),
        "struct": lambda p: read_ops.op_struct(p["name"], p.get("address")),
        "xrefs_to_field": lambda p: read_ops.op_xrefs_to_field(
            p["struct_name"], p["field_name"]
        ),
        "python": lambda p: python_exec(
            p["code"],
            p.get("arguments"),
            p.get("filename"),
            bool(p.get("read_only", False)),
        ),
    }

    edit_dispatch = {
        "rename_function": lambda p: edit_ops.op_rename_function(p["address"], p["new_name"]),
        "rename_global": lambda p: edit_ops.op_rename_global(p["target"], p["new_name"]),
        "rename_local": lambda p: edit_ops.op_rename_local(
            p["address"], p["old_name"], p["new_name"]
        ),
        "set_comment": lambda p: edit_ops.op_set_comment(
            p["address"], p["comment"], p.get("repeatable", False)
        ),
        "set_prototype": lambda p: edit_ops.op_set_prototype(p["address"], p["prototype"]),
        "set_global_type": lambda p: edit_ops.op_set_global_type(p["target"], p["new_type"]),
        "set_local_type": lambda p: edit_ops.op_set_local_type(
            p["address"], p["variable_name"], p["new_type"]
        ),
        "declare_type": lambda p: edit_ops.op_declare_type(p["c_declaration"]),
        "patch_bytes": lambda p: edit_ops.op_patch_bytes(p["address"], p["hex_bytes"]),
        "patch_asm": lambda p: edit_ops.op_patch_asm(p["address"], p["instructions"]),
        "rename_stack_var": lambda p: edit_ops.op_rename_stack_var(
            p["address"], p["old_name"], p["new_name"]
        ),
    }

    def send(obj: dict[str, Any]) -> None:
        proto_out.write(json.dumps(obj, ensure_ascii=False) + "\n")
        proto_out.flush()

    # Announce readiness once idalib is initialized.
    send({"event": "ready", "pid": os.getpid(), "session_id": args.session_id})

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        req_id: Any = None
        try:
            req = json.loads(line)
            req_id = req.get("id")
            method = req.get("method")
            params = req.get("params") or {}
            if method == "shutdown":
                res = close_file(params.get("save"))
                send({"id": req_id, "ok": True, "result": res})
                break
            if method in read_dispatch:
                res = read_dispatch[method](params)
                send({"id": req_id, "ok": True, "result": res})
            elif method in edit_dispatch:
                state["dirty"] = True
                res = edit_dispatch[method](params)
                send({"id": req_id, "ok": True, "result": res})
            else:
                send(
                    {
                        "id": req_id,
                        "ok": False,
                        "error": {"code": "UNKNOWN_METHOD", "message": f"unknown method: {method}"},
                    }
                )
        except Exception as exc:
            send(
                {
                    "id": req_id,
                    "ok": False,
                    "error": {
                        "code": type(exc).__name__,
                        "message": str(exc),
                    },
                }
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
