"""Mutating IDA 9.4 operations for the slim stdlib idalib worker.

Every operation here requires explicit confirmation on the CLI/daemon side and
marks the worker dirty before modifying the database.
"""

from __future__ import annotations

from typing import Any

import ida_bytes
import ida_frame
import ida_hexrays
import ida_typeinf
import idaapi
import idautils
import idc

try:
    from .ida_read_ops import invalidate_caches, parse_address
except ImportError:
    from ida_read_ops import invalidate_caches, parse_address


def _refresh_decompiler(ea: int) -> None:
    try:
        if not ida_hexrays.init_hexrays_plugin():
            return
        err = ida_hexrays.hexrays_failure_t()
        cfunc = ida_hexrays.decompile_func(ea, err, ida_hexrays.DECOMP_WARNINGS)
        if cfunc:
            cfunc.refresh_func_ctext()
    except Exception:
        pass


def _parse_type(type_name: str) -> ida_typeinf.tinfo_t:
    builtins = {
        "int8": ida_typeinf.BTF_INT8,
        "int8_t": ida_typeinf.BTF_INT8,
        "char": ida_typeinf.BTF_INT8,
        "uint8": ida_typeinf.BTF_UINT8,
        "uint8_t": ida_typeinf.BTF_UINT8,
        "byte": ida_typeinf.BTF_UINT8,
        "BYTE": ida_typeinf.BTF_UINT8,
        "int16": ida_typeinf.BTF_INT16,
        "int16_t": ida_typeinf.BTF_INT16,
        "short": ida_typeinf.BTF_INT16,
        "uint16": ida_typeinf.BTF_UINT16,
        "uint16_t": ida_typeinf.BTF_UINT16,
        "word": ida_typeinf.BTF_UINT16,
        "WORD": ida_typeinf.BTF_UINT16,
        "int32": ida_typeinf.BTF_INT32,
        "int32_t": ida_typeinf.BTF_INT32,
        "int": ida_typeinf.BTF_INT32,
        "uint32": ida_typeinf.BTF_UINT32,
        "uint32_t": ida_typeinf.BTF_UINT32,
        "dword": ida_typeinf.BTF_UINT32,
        "DWORD": ida_typeinf.BTF_UINT32,
        "int64": ida_typeinf.BTF_INT64,
        "int64_t": ida_typeinf.BTF_INT64,
        "uint64": ida_typeinf.BTF_UINT64,
        "uint64_t": ida_typeinf.BTF_UINT64,
        "qword": ida_typeinf.BTF_UINT64,
        "QWORD": ida_typeinf.BTF_UINT64,
        "float": ida_typeinf.BTF_FLOAT,
        "double": ida_typeinf.BTF_DOUBLE,
        "bool": ida_typeinf.BTF_BOOL,
        "void": ida_typeinf.BTF_VOID,
    }
    key = type_name.strip()
    if key in builtins:
        return ida_typeinf.tinfo_t(builtins[key])
    tif = ida_typeinf.tinfo_t()
    for kind in (
        ida_typeinf.BTF_STRUCT,
        ida_typeinf.BTF_TYPEDEF,
        ida_typeinf.BTF_ENUM,
        ida_typeinf.BTF_UNION,
    ):
        if tif.get_named_type(None, key, kind):
            return tif
    if ida_typeinf.parse_decl(tif, None, f"{key};", ida_typeinf.PT_SIL):
        return tif
    raise ValueError(f"failed to parse type: {type_name!r}")


def op_rename_function(address: str, new_name: str) -> dict[str, Any]:
    ea = parse_address(address)
    fn = idaapi.get_func(ea)
    if fn is None:
        raise ValueError(f"no function at {address!r}")
    if not idaapi.set_name(fn.start_ea, new_name):
        raise RuntimeError(f"failed to rename {hex(fn.start_ea)} to {new_name!r}")
    invalidate_caches()
    _refresh_decompiler(fn.start_ea)
    return {"address": hex(fn.start_ea), "name": new_name}


def op_rename_global(target: str, new_name: str) -> dict[str, Any]:
    ea = parse_address(target)
    if not idaapi.set_name(ea, new_name):
        raise RuntimeError(f"failed to rename {hex(ea)} to {new_name!r}")
    invalidate_caches()
    return {"address": hex(ea), "name": new_name}


def op_rename_local(address: str, old_name: str, new_name: str) -> dict[str, Any]:
    ea = parse_address(address)
    fn = idaapi.get_func(ea)
    if fn is None:
        raise ValueError(f"no function at {address!r}")
    if not ida_hexrays.init_hexrays_plugin():
        raise RuntimeError("Hex-Rays decompiler is not available")
    if not ida_hexrays.rename_lvar(fn.start_ea, old_name, new_name):
        raise RuntimeError(f"failed to rename local {old_name!r} in {hex(fn.start_ea)}")
    _refresh_decompiler(fn.start_ea)
    return {"address": hex(fn.start_ea), "old_name": old_name, "new_name": new_name}


def op_set_comment(address: str, comment: str, repeatable: bool = False) -> dict[str, Any]:
    ea = parse_address(address)
    if not idaapi.set_cmt(ea, comment, bool(repeatable)):
        raise RuntimeError(f"failed to set comment at {hex(ea)}")
    if ida_hexrays.init_hexrays_plugin():
        err = ida_hexrays.hexrays_failure_t()
        cfunc = ida_hexrays.decompile_func(ea, err, ida_hexrays.DECOMP_WARNINGS)
        if cfunc:
            if ea == cfunc.entry_ea:
                idc.set_func_cmt(ea, comment, True)
                cfunc.refresh_func_ctext()
            else:
                eamap = cfunc.get_eamap()
                if ea in eamap:
                    tl = idaapi.treeloc_t()
                    tl.ea = eamap[ea][0].ea
                    for itp in range(idaapi.ITP_SEMI, idaapi.ITP_COLON):
                        tl.itp = itp
                        cfunc.set_user_cmt(tl, comment)
                        cfunc.save_user_cmts()
                        cfunc.refresh_func_ctext()
                        if not cfunc.has_orphan_cmts():
                            break
                        cfunc.del_orphan_cmts()
                        cfunc.save_user_cmts()
    return {"address": hex(ea), "comment": comment}


def op_set_prototype(address: str, prototype: str) -> dict[str, Any]:
    ea = parse_address(address)
    fn = idaapi.get_func(ea)
    if fn is None:
        raise ValueError(f"no function at {address!r}")
    tif = ida_typeinf.tinfo_t()
    decl = prototype.strip()
    if not decl.endswith(";"):
        decl += ";"
    if not ida_typeinf.parse_decl(tif, None, decl, ida_typeinf.PT_SIL) or not tif.is_func():
        raise ValueError(f"failed to parse function prototype: {prototype!r}")
    if not ida_typeinf.apply_tinfo(fn.start_ea, tif, ida_typeinf.PT_SIL):
        raise RuntimeError(f"failed to apply prototype at {hex(fn.start_ea)}")
    _refresh_decompiler(fn.start_ea)
    return {"address": hex(fn.start_ea), "prototype": str(tif)}


def op_set_global_type(target: str, new_type: str) -> dict[str, Any]:
    ea = parse_address(target)
    tif = _parse_type(new_type)
    if not ida_typeinf.apply_tinfo(ea, tif, ida_typeinf.PT_SIL):
        raise RuntimeError(f"failed to apply type {new_type!r} at {hex(ea)}")
    return {"address": hex(ea), "type": str(tif)}


class _LvarTypeModifier(ida_hexrays.user_lvar_modifier_t):
    def __init__(self, var_name: str, new_type: ida_typeinf.tinfo_t):
        super().__init__()
        self.var_name = var_name
        self.new_type = new_type

    def modify_lvars(self, lvinf) -> bool:
        for lv in lvinf.lvvec:
            if lv.name == self.var_name:
                lv.type = self.new_type
                return True
        return False


def op_set_local_type(address: str, variable_name: str, new_type: str) -> dict[str, Any]:
    ea = parse_address(address)
    fn = idaapi.get_func(ea)
    if fn is None:
        raise ValueError(f"no function at {address!r}")
    if not ida_hexrays.init_hexrays_plugin():
        raise RuntimeError("Hex-Rays decompiler is not available")
    tif = _parse_type(new_type)
    if not ida_hexrays.rename_lvar(fn.start_ea, variable_name, variable_name):
        raise ValueError(f"local variable not found: {variable_name!r}")
    mod = _LvarTypeModifier(variable_name, tif)
    if not ida_hexrays.modify_user_lvars(fn.start_ea, mod):
        raise RuntimeError(f"failed to update local variable {variable_name!r}")
    _refresh_decompiler(fn.start_ea)
    return {"address": hex(fn.start_ea), "variable": variable_name, "type": str(tif)}


def op_declare_type(c_declaration: str) -> dict[str, Any]:
    flags = ida_typeinf.PT_SIL | ida_typeinf.PT_EMPTY | ida_typeinf.PT_TYP
    errors = ida_typeinf.parse_decls(None, c_declaration, False, flags)
    if errors > 0:
        raise ValueError(f"failed to parse C declaration ({errors} error(s))")
    return {"declared": True}


def op_patch_bytes(address: str, hex_bytes: str) -> dict[str, Any]:
    ea = parse_address(address)
    raw = bytes.fromhex(hex_bytes.replace(" ", "").replace("0x", ""))
    if not raw:
        raise ValueError("hex_bytes cannot be empty")
    ida_bytes.patch_bytes(ea, raw)
    return {"address": hex(ea), "patched_bytes": len(raw)}


def op_patch_asm(address: str, instructions: str) -> dict[str, Any]:
    ea = parse_address(address)
    total = 0
    count = 0
    for part in instructions.split(";"):
        stmt = part.strip()
        if not stmt:
            continue
        ok, raw = idautils.Assemble(ea, stmt)
        if not ok:
            raise ValueError(f"failed to assemble {stmt!r} at {hex(ea)}")
        ida_bytes.patch_bytes(ea, raw)
        ea += len(raw)
        total += len(raw)
        count += 1
    return {"instructions": count, "patched_bytes": total}


def op_rename_stack_var(address: str, old_name: str, new_name: str) -> dict[str, Any]:
    ea = parse_address(address)
    fn = idaapi.get_func(ea)
    if fn is None:
        raise ValueError(f"no function at {address!r}")
    frame_tif = ida_typeinf.tinfo_t()
    if not ida_frame.get_func_frame(frame_tif, fn):
        raise RuntimeError("no function frame")
    idx, udm = frame_tif.get_udm(old_name)
    if not udm:
        raise ValueError(f"stack variable not found: {old_name!r}")
    tid = frame_tif.get_udm_tid(idx)
    if ida_frame.is_special_frame_member(tid):
        raise ValueError(f"{old_name!r} is a special frame member")
    info = ida_typeinf.udm_t()
    frame_tif.get_udm_by_tid(info, tid)
    off = info.offset // 8
    if ida_frame.is_funcarg_off(fn, off):
        raise ValueError(f"{old_name!r} is an argument member")
    sval = ida_frame.soff_to_fpoff(fn, off)
    if not ida_frame.define_stkvar(fn, new_name, sval, info.type):
        raise RuntimeError(f"failed to rename stack variable {old_name!r}")
    return {"address": hex(fn.start_ea), "old_name": old_name, "new_name": new_name}
