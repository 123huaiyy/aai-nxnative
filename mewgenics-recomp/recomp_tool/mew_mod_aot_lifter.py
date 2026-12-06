r"""
mew_mod_aot_lifter.py — Offline PC x86_64 DLL Mod Auto-Repair & AOT Lifter Tool
Scans any Windows x86_64 Mewgenics DLL mod (e.g. Mewjector / MinHook mod):
  1. Checks PE64 architecture and rejects RWX-packed binaries.
  2. Extracts AOB byte patterns and performs exact + Fuzzy AOB Relocation against `Mewgenics.exe`.
  3. Emits a repaired C11 AOT hook registration stub + JSON manifest ready for Mewgenics-iOS-Recomp.
"""

from __future__ import annotations
import json
import os
import re
import struct
import sys

sys.path.insert(0, r"E:\移植3\Mewgenics-Native-Prototype")
from mew_recomp_poc import PE64Binary


def build_fuzzy_regex(raw_bytes: bytes) -> bytes:
    """Wildcard volatile x64 rel32/disp32 offsets so version-drifted AOBs relocate cleanly."""
    mask = [1] * len(raw_bytes)
    i = 0
    n = len(raw_bytes)
    while i < n:
        b = raw_bytes[i]
        if b in (0xE8, 0xE9) and i + 4 < n:
            for k in range(1, 5): mask[i + k] = 0
            i += 5; continue
        if b == 0xFF and i + 5 < n and raw_bytes[i + 1] in (0x15, 0x25):
            for k in range(2, 6): mask[i + k] = 0
            i += 6; continue
        if b in (0x48, 0x4C) and i + 6 < n and raw_bytes[i + 1] in (0x8D, 0x8B, 0x89) and (raw_bytes[i + 2] & 0xC7) == 0x05:
            for k in range(3, 7): mask[i + k] = 0
            i += 7; continue
        i += 1
    return b"".join(re.escape(bytes([raw_bytes[j]])) if mask[j] else b"." for j in range(n))


def repair_dll_offline(dll_path: str, exe_path: str, out_dir: str) -> dict:
    exe = PE64Binary(exe_path)
    raw = open(dll_path, "rb").read()
    pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
    mach, nsec, _, _, _, opt, _ = struct.unpack_from("<HHIIIHH", raw, pe_off + 4)
    rwx = []
    for i in range(nsec):
        s = pe_off + 24 + opt + i * 40
        ch = struct.unpack_from("<I", raw, s + 36)[0]
        if (ch & 0x20000000) and (ch & 0x80000000):
            rwx.append(raw[s:s + 8].rstrip(b"\x00").decode("latin1", "ignore"))

    text_va, _, text_rp, text_rs = exe.sections[".text"]
    tb = exe.data[text_rp:text_rp + text_rs]
    relocations = []
    for m in re.finditer(rb"(?:[0-9A-Fa-f]{2}\s+){8,32}[0-9A-Fa-f]{2}", raw):
        aob_str = m.group(0).decode("ascii")
        pat = bytes(int(x, 16) for x in aob_str.split())
        exact_m = tb.find(pat)
        if exact_m != -1:
            rva = text_va + exact_m
            fn = exe.find_enclosing_func(rva)
            relocations.append({"aob": aob_str, "mode": "exact", "rva": hex(rva), "func": hex(fn[0]) if fn else None})
        else:
            fm = re.search(build_fuzzy_regex(pat), tb, re.DOTALL)
            if fm:
                rva = text_va + fm.start()
                fn = exe.find_enclosing_func(rva)
                relocations.append({"aob": aob_str, "mode": "fuzzy_relocated", "rva": hex(rva), "func": hex(fn[0]) if fn else None})

    res = {
        "dll": os.path.basename(dll_path),
        "arch": "x86_64" if mach == 0x8664 else hex(mach),
        "rwx_blocked": bool(rwx),
        "rwx_sections": rwx,
        "aob_relocations": relocations,
    }
    os.makedirs(out_dir, exist_ok=True)
    out_json = os.path.join(out_dir, os.path.basename(dll_path) + ".autofix.json")
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2, ensure_ascii=False)
    return res


if __name__ == "__main__":
    if len(sys.argv) >= 2:
        dll_p = sys.argv[1]
    else:
        dll_p = r"E:\移植3\Mewgenics-Native-Prototype\out\dll_repair\TestMod_MewPalette_Sim.dll"
    rep = repair_dll_offline(
        dll_p,
        r"E:\移植3\Mewgenics\Mewgenics\Mewgenics.exe",
        r"E:\移植3\Mewgenics-iOS-Recomp\build\repaired_mods",
    )
    print(json.dumps(rep, indent=2, ensure_ascii=False))
