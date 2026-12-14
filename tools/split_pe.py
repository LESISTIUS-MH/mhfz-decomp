#!/usr/bin/env python3
"""Inspect or split a 32-bit x86 Frontier ZZ PE (.dll/.exe) into COFF .obj targets and objdiff.json.

Pure-Python x86 COFF (IMAGE_FILE_MACHINE_I386 = 0x014C) emitter — zero external toolchain required.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
from typing import Any

IMAGE_FILE_MACHINE_I386 = 0x014C
IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_ALIGN_16BYTES = 0x00500000
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SYM_CLASS_EXTERNAL = 2
IMAGE_SYM_DTYPE_FUNCTION = 0x20


def inspect_pe(pe_bytes: bytes) -> dict[str, Any]:
    if pe_bytes[:2] != b"MZ":
        raise SystemExit("ERROR: Not a valid MZ/PE executable.")
    pe_off = struct.unpack_from("<I", pe_bytes, 0x3C)[0]
    if pe_bytes[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise SystemExit("ERROR: Missing PE signature.")
    mach, nsec, _, _, _, opt_sz, _ = struct.unpack_from("<HHIIIHH", pe_bytes, pe_off + 4)
    opt_off = pe_off + 24
    opt_magic = struct.unpack_from("<H", pe_bytes, opt_off)[0]
    lmaj, lmin = pe_bytes[opt_off + 2], pe_bytes[opt_off + 3]
    img_base = (
        struct.unpack_from("<I", pe_bytes, opt_off + 28)[0]
        if opt_magic == 0x10B
        else struct.unpack_from("<Q", pe_bytes, opt_off + 24)[0]
    )
    sec_off = opt_off + opt_sz
    sections: dict[str, dict[str, str]] = {}
    for i in range(nsec):
        s = pe_bytes[sec_off + i * 40 : sec_off + (i + 1) * 40]
        sname = s[:8].rstrip(b"\x00").decode("ascii", "ignore")
        _, va, rsz, roff = struct.unpack_from("<IIII", s, 8)
        sections[sname] = {
            "vaddr": f"0x{img_base + va:08X}",
            "file_offset": f"0x{roff:08X}",
            "size": f"0x{rsz:08X}",
        }
    return {
        "sha256": hashlib.sha256(pe_bytes).hexdigest(),
        "size": len(pe_bytes),
        "machine": f"0x{mach:04X}",
        "linker": f"{lmaj}.{lmin}",
        "image_base": f"0x{img_base:08X}",
        "sections": sections,
    }


def build_x86_coff_obj(text_bytes: bytes, sym_name: str) -> bytes:
    strtab = bytearray(4)
    raw = (sym_name if sym_name.startswith("_") else f"_{sym_name}").encode("ascii")
    if len(raw) <= 8:
        name_field = raw.ljust(8, b"\x00")
    else:
        off = len(strtab)
        strtab.extend(raw + b"\x00")
        name_field = struct.pack("<II", 0, off)
    struct.pack_into("<I", strtab, 0, len(strtab))
    sym_rec = name_field + struct.pack("<IhHBB", 0, 1, IMAGE_SYM_DTYPE_FUNCTION, IMAGE_SYM_CLASS_EXTERNAL, 0)
    off_text = 60
    off_sym = off_text + len(text_bytes)
    coff_hdr = struct.pack("<HHIIIHH", IMAGE_FILE_MACHINE_I386, 1, 0, off_sym, 1, 0, 0)
    sec_flags = IMAGE_SCN_CNT_CODE | IMAGE_SCN_ALIGN_16BYTES | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ
    sec_hdr = struct.pack("<8sIIIIIIHHI", b".text\x00\x00\x00", 0, 0, len(text_bytes), off_text, 0, 0, 0, 0, sec_flags)
    return coff_hdr + sec_hdr + text_bytes + sym_rec + bytes(strtab)


def main() -> int:
    ap = argparse.ArgumentParser(description="Inspect/split Frontier ZZ mhfo.dll")
    ap.add_argument("--pe", type=Path, default=Path("orig/mhfz/mhfo.dll"))
    ap.add_argument("--discover", action="store_true")
    args = ap.parse_args()
    if not args.pe.is_file():
        raise SystemExit(f"ERROR: Missing {args.pe}. Extract mhfo.dll from your local Frontier ZZ install first.")
    print(json.dumps(inspect_pe(args.pe.read_bytes()), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
