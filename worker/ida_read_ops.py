"""Read-only IDA 9.4 operations for the slim stdlib idalib worker.

Zero dependency on mcp, pydantic, or ida-pro-mcp. All functions run inline on
IDA's main thread and return plain JSON-serializable Python values.
"""

from __future__ import annotations

import re
import struct
from pathlib import Path
from typing import Any

import ida_bytes
import ida_entry
import ida_frame
import ida_funcs
import ida_gdl
import ida_hexrays
import ida_ida
import ida_idaapi
import ida_lines
import ida_loader
import ida_nalt
import ida_name
import ida_segment
import ida_typeinf
import ida_xref
import idaapi
import idautils
import idc

_DEMANGLED_CACHE: dict[str, int] | None = None


def invalidate_caches() -> None:
    global _DEMANGLED_CACHE
    _DEMANGLED_CACHE = None


def parse_address(value: str | int) -> int:
    if isinstance(value, int):
        return value
    text = value.strip()
    try:
        return int(text, 0)
    except ValueError:
        pass
    ea = ida_name.get_name_ea(idaapi.BADADDR, text)
    if ea != idaapi.BADADDR:
        return ea
    if _DEMANGLED_CACHE is None:
        _build_demangled_cache()
    if _DEMANGLED_CACHE and text in _DEMANGLED_CACHE:
        return _DEMANGLED_CACHE[text]
    raise ValueError(f"cannot resolve address or symbol: {value!r}")


def _build_demangled_cache() -> None:
    global _DEMANGLED_CACHE
    table: dict[str, int] = {}
    for ea in idautils.Functions():
        name = idc.get_name(ea, 0)
        if not name:
            continue
        demangled = idaapi.demangle_name(name, idaapi.MNG_NODEFINIT)
        if demangled:
            table[demangled] = ea
    _DEMANGLED_CACHE = table


def _compile_matcher(pattern: str):
    if not pattern:
        return None
    if len(pattern) >= 2 and pattern.startswith("/") and pattern.endswith("/"):
        regex = re.compile(pattern[1:-1], re.IGNORECASE)
        return lambda text: regex.search(text) is not None
    needle = pattern.casefold()
    return lambda text: needle in text.casefold()


def _func_summary(ea: int, *, raise_error: bool = True) -> dict[str, Any] | None:
    fn = idaapi.get_func(ea)
    if fn is None:
        if raise_error:
            raise ValueError(f"no function contains {hex(ea)}")
        return None
    name = ida_funcs.get_func_name(fn.start_ea) or "<unnamed>"
    return {
        "address": hex(fn.start_ea),
        "name": name,
        "size": hex(fn.end_ea - fn.start_ea),
    }


def _decompile_checked(ea: int):
    if not ida_hexrays.init_hexrays_plugin():
        raise RuntimeError("Hex-Rays decompiler is not available for this processor")
    error = ida_hexrays.hexrays_failure_t()
    cfunc = ida_hexrays.decompile_func(ea, error, ida_hexrays.DECOMP_WARNINGS)
    if not cfunc:
        if error.code == ida_hexrays.MERR_LICENSE:
            raise RuntimeError("Decompiler license is not available; use disassemble instead")
        msg = f"Decompilation failed at {hex(ea)}"
        if error.str:
            msg += f": {error.str}"
        if error.errea != idaapi.BADADDR:
            msg += f" (address: {hex(error.errea)})"
        raise RuntimeError(msg)
    return cfunc


def _get_image_size() -> int:
    omin_ea = ida_ida.inf_get_omin_ea()
    omax_ea = ida_ida.inf_get_omax_ea()
    image_size = max(0, omax_ea - omin_ea)
    try:
        header = idautils.peutils_t().header()
        if header and len(header) >= 0x54 and header[:4] == b"PE\0\0":
            image_size = struct.unpack("<I", header[0x50:0x54])[0]
    except Exception:
        pass
    return image_size


def _safe_hash(getter) -> str:
    try:
        raw = getter()
        return raw.hex() if raw else ""
    except Exception:
        return ""


def op_metadata() -> dict[str, Any]:
    decompiler = False
    try:
        decompiler = bool(ida_hexrays.init_hexrays_plugin())
    except Exception:
        decompiler = False
    return {
        "path": idaapi.get_input_file_path(),
        "module": idaapi.get_root_filename(),
        "base": hex(idaapi.get_imagebase()),
        "size": hex(_get_image_size()),
        "md5": _safe_hash(ida_nalt.retrieve_input_file_md5),
        "sha256": _safe_hash(ida_nalt.retrieve_input_file_sha256),
        "crc32": hex(ida_nalt.retrieve_input_file_crc32()),
        "filesize": hex(ida_nalt.retrieve_input_file_size()),
        "processor": ida_ida.inf_get_procname(),
        "bits": 64 if ida_ida.inf_is_64bit() else (32 if ida_ida.inf_is_32bit_exactly() else 16),
        "decompiler_available": decompiler,
    }


def op_functions(filter: str = "", offset: int = 0, count: int = 100) -> dict[str, Any]:
    offset = max(0, int(offset))
    count = max(1, min(int(count), 1000))
    matcher = _compile_matcher(filter)
    rows: list[dict[str, Any]] = []
    matched = 0
    has_more = False
    for ea in idautils.Functions():
        name = ida_funcs.get_func_name(ea) or "<unnamed>"
        if matcher is not None and not matcher(name):
            continue
        if matched < offset:
            matched += 1
            continue
        if len(rows) < count:
            fn = idaapi.get_func(ea)
            size = hex(fn.end_ea - fn.start_ea) if fn else "0x0"
            rows.append({"address": hex(ea), "name": name, "size": size})
            matched += 1
        else:
            has_more = True
            break
    return {
        "data": rows,
        "next_offset": offset + len(rows) if has_more else None,
        "count": len(rows),
    }


def op_function(value: str, by: str = "auto") -> dict[str, Any]:
    if by == "address":
        ea = int(value, 0)
    elif by == "name":
        ea = ida_name.get_name_ea(idaapi.BADADDR, value)
        if ea == idaapi.BADADDR:
            if _DEMANGLED_CACHE is None:
                _build_demangled_cache()
            if _DEMANGLED_CACHE and value in _DEMANGLED_CACHE:
                ea = _DEMANGLED_CACHE[value]
            else:
                raise ValueError(f"no function found with name {value!r}")
    else:
        ea = parse_address(value)
    info = _func_summary(ea, raise_error=True)
    assert info is not None
    fn = idaapi.get_func(ea)
    if fn is not None:
        tif = ida_typeinf.tinfo_t()
        if ida_nalt.get_tinfo(tif, fn.start_ea):
            info["prototype"] = str(tif)
    return info


def op_imports(filter: str = "", offset: int = 0, count: int = 100) -> dict[str, Any]:
    offset = max(0, int(offset))
    count = max(1, min(int(count), 1000))
    matcher = _compile_matcher(filter)
    rows: list[dict[str, Any]] = []
    state = {"matched": 0, "has_more": False}
    nimps = ida_nalt.get_import_module_qty()

    for i in range(nimps):
        if state["has_more"]:
            break
        module_name = ida_nalt.get_import_module_name(i) or "<unnamed>"

        def cb(ea, symbol_name, ordinal):
            sym = symbol_name or f"#{ordinal}"
            if matcher is not None and not (matcher(sym) or matcher(module_name)):
                return True
            if state["matched"] < offset:
                state["matched"] += 1
                return True
            if len(rows) < count:
                rows.append({"address": hex(ea), "name": sym, "module": module_name})
                state["matched"] += 1
                return True
            state["has_more"] = True
            return False

        ida_nalt.enum_import_names(i, cb)

    return {
        "data": rows,
        "next_offset": offset + len(rows) if state["has_more"] else None,
        "count": len(rows),
    }


def op_strings(filter: str = "", offset: int = 0, count: int = 100) -> dict[str, Any]:
    offset = max(0, int(offset))
    count = max(1, min(int(count), 1000))
    matcher = _compile_matcher(filter)
    rows: list[dict[str, Any]] = []
    matched = 0
    has_more = False
    for item in idautils.Strings():
        if item is None:
            continue
        try:
            text = str(item)
        except Exception:
            continue
        if not text:
            continue
        if matcher is not None and not matcher(text):
            continue
        if matched < offset:
            matched += 1
            continue
        if len(rows) < count:
            rows.append({"address": hex(item.ea), "length": int(item.length), "string": text})
            matched += 1
        else:
            has_more = True
            break
    return {
        "data": rows,
        "next_offset": offset + len(rows) if has_more else None,
        "count": len(rows),
    }


def op_globals(filter: str = "", offset: int = 0, count: int = 100) -> dict[str, Any]:
    offset = max(0, int(offset))
    count = max(1, min(int(count), 1000))
    matcher = _compile_matcher(filter)
    rows: list[dict[str, Any]] = []
    matched = 0
    has_more = False
    for ea, name in idautils.Names():
        if idaapi.get_func(ea) is not None:
            continue
        if matcher is not None and not matcher(name):
            continue
        if matched < offset:
            matched += 1
            continue
        if len(rows) < count:
            rows.append({"address": hex(ea), "name": name})
            matched += 1
        else:
            has_more = True
            break
    return {
        "data": rows,
        "next_offset": offset + len(rows) if has_more else None,
        "count": len(rows),
    }


def _decompile_one(
    target: str, offset: int, max_lines: int, include_addresses: bool
) -> dict[str, Any]:
    ea = parse_address(target)
    cfunc = _decompile_checked(ea)
    sv = cfunc.get_pseudocode()
    total = len(sv)
    start_idx = min(max(0, offset), total)
    end_idx = total if max_lines <= 0 else min(total, start_idx + max_lines)
    lines: list[str] = []
    for i in range(start_idx, end_idx):
        sl = sv[i]
        text = ida_lines.tag_remove(sl.line)
        if include_addresses:
            addr = cfunc.entry_ea if i == 0 else None
            item = ida_hexrays.ctree_item_t()
            if cfunc.get_line_item(sl.line, 0, False, None, item, None):
                dstr = item.dstr()
                if dstr and ": " in dstr:
                    try:
                        addr = int(dstr.split(": ", 1)[0], 16)
                    except ValueError:
                        pass
            if addr is not None:
                lines.append(f"/* {hex(addr)} */ {text}")
            else:
                lines.append(text)
        else:
            lines.append(text)
    fn_name = ida_funcs.get_func_name(cfunc.entry_ea) or "<unnamed>"
    return {
        "target": target,
        "address": hex(cfunc.entry_ea),
        "name": fn_name,
        "total_lines": total,
        "offset": start_idx,
        "returned_lines": len(lines),
        "truncated": end_idx < total,
        "next_offset": end_idx if end_idx < total else None,
        "code": "\n".join(lines),
    }


def op_decompile(
    addresses: list[str],
    offset: int = 0,
    max_lines: int = 250,
    include_addresses: bool = True,
) -> dict[str, Any]:
    if not addresses:
        raise ValueError("at least one address or symbol is required")
    items = []
    for target in addresses:
        try:
            items.append(_decompile_one(target, offset, max_lines, include_addresses))
        except Exception as exc:
            if len(addresses) == 1:
                raise
            items.append({"target": target, "error": str(exc)})
    return {"items": items}


def _stack_frame_vars(func_ea: int) -> list[dict[str, Any]]:
    fn = idaapi.get_func(func_ea)
    if fn is None:
        return []
    tif = ida_typeinf.tinfo_t()
    if not tif.get_type_by_tid(fn.frame) or not tif.is_udt():
        return []
    udt = ida_typeinf.udt_type_data_t()
    if not tif.get_udt_details(udt):
        return []
    rows = []
    for udm in udt:
        if not udm.is_gap():
            rows.append(
                {
                    "name": udm.name,
                    "offset": hex(udm.offset // 8),
                    "size": hex(udm.size // 8),
                    "type": str(udm.type),
                }
            )
    return rows


def _disassemble_one(target: str, offset: int, max_lines: int) -> dict[str, Any]:
    ea = parse_address(target)
    fn = idaapi.get_func(ea)
    if fn is None:
        raise ValueError(f"no function found at {target!r} ({hex(ea)})")
    func_name = ida_funcs.get_func_name(fn.start_ea) or "<unnamed>"
    items = [item for item in idautils.FuncItems(fn.start_ea) if item != idaapi.BADADDR]
    total = len(items)
    start_idx = min(max(0, offset), total)
    end_idx = total if max_lines <= 0 else min(total, start_idx + max_lines)
    lines: list[dict[str, Any]] = []
    for item_ea in items[start_idx:end_idx]:
        seg = idaapi.getseg(item_ea)
        seg_name = idaapi.get_segm_name(seg) if seg else None
        label = idc.get_name(item_ea, 0)
        if not label or (label == func_name and item_ea == fn.start_ea):
            label = None
        comments = []
        c1 = idaapi.get_cmt(item_ea, False)
        if c1:
            comments.append(c1)
        c2 = idaapi.get_cmt(item_ea, True)
        if c2:
            comments.append(c2)
        mnem = idc.print_insn_mnem(item_ea) or ""
        ops = []
        for n in range(8):
            if idc.get_operand_type(item_ea, n) == idaapi.o_void:
                break
            ops.append(idc.print_operand(item_ea, n) or "")
        entry: dict[str, Any] = {
            "address": hex(item_ea),
            "instruction": f"{mnem} {', '.join(ops)}".rstrip(),
        }
        if seg_name:
            entry["segment"] = seg_name
        if label:
            entry["label"] = label
        if comments:
            entry["comments"] = comments
        lines.append(entry)

    out: dict[str, Any] = {
        "target": target,
        "name": func_name,
        "start_ea": hex(fn.start_ea),
        "total_lines": total,
        "offset": start_idx,
        "truncated": end_idx < total,
        "next_offset": end_idx if end_idx < total else None,
        "stack_frame": _stack_frame_vars(fn.start_ea),
        "lines": lines,
    }
    tif = ida_typeinf.tinfo_t()
    if ida_nalt.get_tinfo(tif, fn.start_ea) and tif.is_func():
        ftd = ida_typeinf.func_type_data_t()
        if tif.get_func_details(ftd):
            out["return_type"] = str(ftd.rettype)
            out["arguments"] = [
                {"name": a.name or f"arg{i}", "type": str(a.type)} for i, a in enumerate(ftd)
            ]
    return out


def op_disassemble(
    addresses: list[str], offset: int = 0, max_lines: int = 250
) -> dict[str, Any]:
    if not addresses:
        raise ValueError("at least one address or symbol is required")
    items = []
    for target in addresses:
        try:
            items.append(_disassemble_one(target, offset, max_lines))
        except Exception as exc:
            if len(addresses) == 1:
                raise
            items.append({"target": target, "error": str(exc)})
    return {"items": items}


def _xrefs_one(target: str, kind: str, max_results: int) -> dict[str, Any]:
    ea = parse_address(target)
    rows: list[dict[str, Any]] = []
    if kind == "to":
        for xref in idautils.XrefsTo(ea):
            rows.append(
                {
                    "address": hex(xref.frm),
                    "type": "code" if xref.iscode else "data",
                    "function": _func_summary(xref.frm, raise_error=False),
                }
            )
            if len(rows) >= max_results:
                break
    elif kind == "from":
        for xref in idautils.XrefsFrom(ea, 0):
            tname = ida_name.get_ea_name(xref.to) or ida_funcs.get_func_name(xref.to)
            rows.append(
                {
                    "from": hex(xref.frm),
                    "to": hex(xref.to),
                    "type": int(xref.type),
                    "is_code": bool(xref.iscode),
                    "target_name": tname or None,
                }
            )
            if len(rows) >= max_results:
                break
    elif kind == "callers":
        seen: set[str] = set()
        for caller_ea in idautils.CodeRefsTo(ea, 0):
            func = _func_summary(caller_ea, raise_error=False)
            if not func or func["address"] in seen:
                continue
            insn = idaapi.insn_t()
            idaapi.decode_insn(insn, caller_ea)
            if insn.itype not in (idaapi.NN_call, idaapi.NN_callfi, idaapi.NN_callni):
                continue
            seen.add(func["address"])
            rows.append(func)
            if len(rows) >= max_results:
                break
    elif kind == "callees":
        fn = idaapi.get_func(ea)
        if fn is None:
            raise ValueError(f"no function contains {target!r}")
        seen_ea: set[int] = set()
        for item_ea in idautils.FuncItems(fn.start_ea):
            insn = idaapi.insn_t()
            if idaapi.decode_insn(insn, item_ea) <= 0:
                continue
            if insn.itype in (idaapi.NN_call, idaapi.NN_callfi, idaapi.NN_callni):
                op_type = idc.get_operand_type(item_ea, 0)
                if op_type in (idaapi.o_mem, idaapi.o_near, idaapi.o_far):
                    callee = idc.get_operand_value(item_ea, 0)
                    if callee in seen_ea:
                        continue
                    seen_ea.add(callee)
                    cname = idc.get_name(callee) or ida_funcs.get_func_name(callee) or ""
                    rows.append(
                        {
                            "address": hex(callee),
                            "name": cname,
                            "type": "internal" if idaapi.get_func(callee) else "external",
                        }
                    )
                    if len(rows) >= max_results:
                        break
    else:
        raise ValueError(f"invalid xrefs kind: {kind!r}")
    return {"target": target, "address": hex(ea), "kind": kind, "items": rows}


def op_xrefs(
    addresses: list[str], kind: str = "to", max_results: int = 200
) -> dict[str, Any]:
    if not addresses:
        raise ValueError("at least one address or symbol is required")
    max_results = max(1, min(int(max_results), 2000))
    results = []
    for target in addresses:
        try:
            results.append(_xrefs_one(target, kind, max_results))
        except Exception as exc:
            if len(addresses) == 1:
                raise
            results.append({"target": target, "error": str(exc)})
    return {"results": results}


def op_basic_blocks(address: str) -> dict[str, Any]:
    ea = parse_address(address)
    fn = ida_funcs.get_func(ea)
    if fn is None:
        raise ValueError(f"no function contains {address!r}")
    blocks = []
    for blk in ida_gdl.FlowChart(fn):
        blocks.append(
            {
                "id": int(blk.id),
                "start": hex(blk.start_ea),
                "end": hex(blk.end_ea),
                "size": blk.end_ea - blk.start_ea,
                "type": int(blk.type),
                "successors": [int(s.id) for s in blk.succs()],
                "predecessors": [int(p.id) for p in blk.preds()],
            }
        )
    return {
        "function": hex(fn.start_ea),
        "name": ida_funcs.get_func_name(fn.start_ea),
        "blocks": blocks,
    }


def op_inspect(kind: str) -> list[dict[str, Any]]:
    if kind in ("exports", "entry_points"):
        rows = []
        for idx in range(ida_entry.get_entry_qty()):
            ordinal = ida_entry.get_entry_ordinal(idx)
            ea = ida_entry.get_entry(ordinal)
            forwarder = ida_entry.get_entry_forwarder(ordinal)
            rows.append(
                {
                    "index": idx,
                    "ordinal": ordinal,
                    "address": None if ea == idaapi.BADADDR else hex(ea),
                    "name": ida_entry.get_entry_name(ordinal) or None,
                    "forwarder": forwarder or None,
                }
            )
        return rows
    if kind == "segments":
        rows = []
        for idx in range(ida_segment.get_segm_qty()):
            seg = ida_segment.getnseg(idx)
            if seg is None:
                continue
            perms = "".join(
                ch
                for flag, ch in (
                    (ida_segment.SEGPERM_READ, "r"),
                    (ida_segment.SEGPERM_WRITE, "w"),
                    (ida_segment.SEGPERM_EXEC, "x"),
                )
                if seg.perm & flag
            )
            foff = ida_loader.get_fileregion_offset(seg.start_ea)
            rows.append(
                {
                    "index": idx,
                    "name": ida_segment.get_segm_name(seg),
                    "class": ida_segment.get_segm_class(seg),
                    "start": hex(seg.start_ea),
                    "end": hex(seg.end_ea),
                    "size": seg.end_ea - seg.start_ea,
                    "permissions": perms,
                    "bitness": 16 << int(seg.bitness),
                    "file_offset": None if foff < 0 else foff,
                }
            )
        return rows
    raise ValueError(f"invalid inspect kind: {kind!r}")


def op_search(
    query: str,
    kind: str = "bytes",
    encoding: str = "UTF-8",
    segment: str | None = None,
    start: str | None = None,
    end: str | None = None,
    max_results: int = 100,
    context: bool = True,
) -> list[dict[str, Any]]:
    if kind not in ("bytes", "text"):
        raise ValueError("kind must be 'bytes' or 'text'")
    max_results = max(1, min(int(max_results), 5000))
    if segment:
        seg = ida_segment.get_segm_by_name(segment)
        if seg is None:
            raise ValueError(f"segment not found: {segment!r}")
        cursor = parse_address(start) if start else seg.start_ea
        range_end = parse_address(end) if end else seg.end_ea
    else:
        cursor = parse_address(start) if start else ida_ida.inf_get_min_ea()
        range_end = parse_address(end) if end else ida_ida.inf_get_max_ea()

    flags = ida_bytes.BIN_SEARCH_FORWARD | ida_bytes.BIN_SEARCH_NOSHOW
    needle: Any = query.encode(encoding) if kind == "text" else query
    rows: list[dict[str, Any]] = []
    while cursor < range_end and len(rows) < max_results:
        found = ida_bytes.find_bytes(needle, cursor, range_end=range_end, flags=flags)
        if found == idaapi.BADADDR:
            break
        row: dict[str, Any] = {"address": hex(found)}
        if context:
            seg_obj = idaapi.getseg(found)
            if seg_obj:
                row["segment"] = idaapi.get_segm_name(seg_obj)
            fn = _func_summary(found, raise_error=False)
            if fn:
                row["function"] = fn["name"]
        rows.append(row)
        cursor = found + 1
    return rows


def op_bytes(address: str, size: int) -> dict[str, Any]:
    size = int(size)
    if not 0 < size <= 1024 * 1024:
        raise ValueError("size must be between 1 and 1048576")
    ea = parse_address(address)
    end_ea = ea + size

    # Fast C++-level unloaded-range verification (no O(size) Python SWIG loop):
    # Use get_bytes_and_mask when available (returns (bytes, mask) in 1 C++ call).
    data: bytes | None = None
    if hasattr(ida_bytes, "get_bytes_and_mask"):
        res = ida_bytes.get_bytes_and_mask(ea, size)
        if res is None:
            raise ValueError(f"UNLOADED_RANGE: cannot read [{hex(ea)}, {hex(end_ea)})")
        data, mask = res
        if data is None or len(data) != size or mask is None:
            raise ValueError(f"UNLOADED_RANGE: cannot read [{hex(ea)}, {hex(end_ea)})")
        # mask is 1 bit per byte (ceil(size/8) bytes) or 1 byte per byte depending on SDK;
        # detect format by length cleanly.
        if len(mask) == size:
            bad = mask.find(0)
            if bad != -1:
                raise ValueError(
                    f"UNLOADED_RANGE: {hex(ea + bad)} within [{hex(ea)}, {hex(end_ea)})"
                )
        else:
            full_bytes, rem_bits = divmod(size, 8)
            for idx in range(full_bytes):
                if mask[idx] != 0xFF:
                    for bit in range(8):
                        if not (mask[idx] & (1 << bit)):
                            bad_ea = ea + idx * 8 + bit
                            raise ValueError(
                                f"UNLOADED_RANGE: {hex(bad_ea)} within [{hex(ea)}, {hex(end_ea)})"
                            )
            if rem_bits:
                expected = (1 << rem_bits) - 1
                if (mask[full_bytes] & expected) != expected:
                    for bit in range(rem_bits):
                        if not (mask[full_bytes] & (1 << bit)):
                            bad_ea = ea + full_bytes * 8 + bit
                            raise ValueError(
                                f"UNLOADED_RANGE: {hex(bad_ea)} within [{hex(ea)}, {hex(end_ea)})"
                            )
    else:
        # Fallback: verify segments & next_inited continuity without 1M calls
        cur = ea
        while cur < end_ea:
            if not ida_bytes.is_loaded(cur):
                raise ValueError(f"UNLOADED_RANGE: {hex(cur)} within [{hex(ea)}, {hex(end_ea)})")
            cur += 1
        data = ida_bytes.get_bytes(ea, size)
        if data is None or len(data) != size:
            raise ValueError(f"UNLOADED_RANGE: cannot read [{hex(ea)}, {hex(end_ea)})")

    return {
        "address": hex(ea),
        "size": size,
        "hex": " ".join(f"{b:02x}" for b in data),
    }


def op_types(filter: str = "", offset: int = 0, count: int = 100) -> dict[str, Any]:
    offset = max(0, int(offset))
    count = max(1, min(int(count), 1000))
    matcher = _compile_matcher(filter)
    idati = ida_typeinf.get_idati()
    limit = ida_typeinf.get_ordinal_limit(idati)
    rows = []
    matched = 0
    has_more = False
    for ordinal in range(1, limit):
        tif = ida_typeinf.tinfo_t()
        if not tif.get_numbered_type(idati, ordinal):
            continue
        name = tif.get_type_name() or f"<anon#{ordinal}>"
        if matcher is not None and not matcher(name):
            continue
        if matched < offset:
            matched += 1
            continue
        if len(rows) < count:
            rows.append(
                {
                    "ordinal": ordinal,
                    "name": name,
                    "size": tif.get_size(),
                    "is_udt": bool(tif.is_udt()),
                }
            )
            matched += 1
        else:
            has_more = True
            break
    return {
        "data": rows,
        "next_offset": offset + len(rows) if has_more else None,
        "count": len(rows),
    }


def op_struct(name: str, address: str | None = None) -> dict[str, Any]:
    tif = ida_typeinf.tinfo_t()
    if not tif.get_named_type(None, name):
        raise ValueError(f"type/structure not found: {name!r}")
    out: dict[str, Any] = {
        "name": name,
        "size": tif.get_size(),
        "is_udt": bool(tif.is_udt()),
        "declaration": str(tif._print(None, ida_typeinf.PRTYPE_MULTI | ida_typeinf.PRTYPE_DEF)),
    }
    if tif.is_udt():
        udt = ida_typeinf.udt_type_data_t()
        if tif.get_udt_details(udt):
            base = parse_address(address) if address else None
            is64 = ida_ida.inf_is_64bit()
            members = []
            for m in udt:
                off = m.begin() // 8
                msize = m.size // 8 if m.size > 0 else m.type.get_size()
                item: dict[str, Any] = {
                    "offset": hex(off),
                    "size": msize,
                    "type": str(m.type),
                    "name": m.name,
                }
                if base is not None:
                    mea = base + off
                    try:
                        if m.type.is_ptr():
                            val = ida_bytes.get_qword(mea) if is64 else ida_bytes.get_dword(mea)
                            item["value"] = hex(val)
                        elif msize == 1:
                            item["value"] = hex(ida_bytes.get_byte(mea))
                        elif msize == 2:
                            item["value"] = hex(ida_bytes.get_word(mea))
                        elif msize == 4:
                            item["value"] = hex(ida_bytes.get_dword(mea))
                        elif msize == 8:
                            item["value"] = hex(ida_bytes.get_qword(mea))
                        else:
                            raw = ida_bytes.get_bytes(mea, min(msize, 16))
                            item["value"] = raw.hex(" ") if raw else "<unloaded>"
                    except Exception:
                        item["value"] = "<unreadable>"
                members.append(item)
            out["members"] = members
    return out


def op_xrefs_to_field(struct_name: str, field_name: str) -> list[dict[str, Any]]:
    til = ida_typeinf.get_idati()
    tif = ida_typeinf.tinfo_t()
    if not tif.get_named_type(til, struct_name, ida_typeinf.BTF_STRUCT, True, False):
        raise ValueError(f"structure not found: {struct_name!r}")
    idx = ida_typeinf.get_udm_by_fullname(None, f"{struct_name}.{field_name}")
    if idx == -1:
        raise ValueError(f"field {field_name!r} not found in {struct_name!r}")
    tid = tif.get_udm_tid(idx)
    if tid == ida_idaapi.BADADDR:
        raise ValueError(f"cannot get tid for {struct_name}.{field_name}")
    rows = []
    for xref in idautils.XrefsTo(tid):
        rows.append(
            {
                "address": hex(xref.frm),
                "type": "code" if xref.iscode else "data",
                "function": _func_summary(xref.frm, raise_error=False),
            }
        )
    return rows


def _pe_ranges(source: Path, base: int) -> list[tuple[int, int]]:
    with source.open("rb") as stream:
        header = stream.read(64)
        if len(header) < 64 or header[:2] != b"MZ":
            return []
        stream.seek(struct.unpack_from("<I", header, 60)[0])
        coff = stream.read(24)
        if len(coff) != 24 or coff[:4] != b"PE\0\0":
            return []
        count = struct.unpack_from("<H", coff, 6)[0]
        optional_size = struct.unpack_from("<H", coff, 20)[0]
        if count > 96:
            return []
        stream.seek(optional_size, 1)
        fsize = source.stat().st_size
        ranges = []
        for _ in range(count):
            sec = stream.read(40)
            if len(sec) != 40:
                break
            vsize, rva, rsize, roff = struct.unpack_from("<IIII", sec, 8)
            chars = struct.unpack_from("<I", sec, 36)[0]
            if not (chars & 0x20000000):
                continue
            size = min(rsize, vsize or rsize)
            if size and roff and roff + size <= fsize:
                ranges.append((base + rva, base + rva + size))
        return ranges


def integrity_probe(source: Path | None) -> dict[str, Any]:
    minimum, maximum = ida_ida.inf_get_min_ea(), ida_ida.inf_get_max_ea()
    count = ida_segment.get_segm_qty()
    issues: list[str] = []
    if not count or minimum >= maximum or minimum == idaapi.BADADDR:
        issues.append("empty or invalid address space")
    ranges = []
    if source and source.suffix.lower() not in (".i64", ".idb") and source.is_file():
        ranges = _pe_ranges(source, idaapi.get_imagebase())
    samples = 0
    for start, end in ranges:
        step = max(1, (end - start + 254) // 255)
        for ea in sorted({start, end - 1, *range(start, end, step)}):
            samples += 1
            if (
                ida_segment.getseg(ea) is None
                or not ida_bytes.is_loaded(ea)
                or ida_loader.get_fileregion_offset(ea) < 0
            ):
                issues.append(f"file-backed address is missing: {ea:#x}")
                if len(issues) >= 16:
                    break
        if len(issues) >= 16:
            break
    return {
        "ok": not issues,
        "min_ea": hex(minimum),
        "max_ea": hex(maximum),
        "segments": count,
        "samples": samples,
        "issues": issues,
    }
