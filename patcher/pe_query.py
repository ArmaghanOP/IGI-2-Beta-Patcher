#!/usr/bin/env python3
# Copyright (c) 2026 Armaghan OP Org.
# Author: Armaghan OP Org. | License: MIT
"""Reusable PE binary indexer & cross-reference query tool for THE OPERATIVE."""

import argparse
import json
import os
import struct
import sys
import time
from collections import defaultdict, deque

import capstone
import pefile

DEFAULT_CACHE = "xref_cache.json"
DEFAULT_TARGETS = ["igi2.exe", "gconvapi.dll", "vqdll.dll"]

COMMON_PROLOGUES = (
    b"\x55\x8b\xec",          # push ebp; mov ebp, esp
    b"\x55\x89\xe5",          # push ebp; mov ebp, esp
    b"\x83\xec",              # sub esp, imm8
    b"\x81\xec",              # sub esp, imm32
    b"\x6a\xff\x68",          # push -1; push SEH
    b"\xb8",                  # mov eax, imm32 (often SEH __ehhandler setup)
    b"\x53\x56\x57",          # push ebx; push esi; push edi
    b"\x53\x55\x56",          # push ebx; push ebp; push esi
    b"\x56\x8b\xf1",          # push esi; mov esi, ecx
    b"\x51\x56\x8b\xf1",      # push ecx; push esi; mov esi, ecx
    b"\x8b\x44\x24\x04",      # mov eax, [esp+4]
    b"\x8b\x4c\x24\x04",      # mov ecx, [esp+4]
    b"\xa1",                  # mov eax, [mem]
)


def parse_va(s):
    s = s.strip()
    if s.lower().startswith("0x"):
        return int(s, 16)
    return int(s, 16) if any(c in "abcdefABCDEF" for c in s) else int(s, 0)


def hex_va(v):
    return f"0x{v:08x}"


def extract_strings(raw_bytes, base_va, min_len=4):
    """Extract ASCII and UTF-16LE strings with VA mapping."""
    strings = {}
    n = len(raw_bytes)

    # ASCII scan
    i = 0
    while i < n:
        b = raw_bytes[i]
        if 0x20 <= b <= 0x7E or b in (0x09, 0x0A, 0x0D):
            j = i
            printable = 0
            while j < n and (0x20 <= raw_bytes[j] <= 0x7E or raw_bytes[j] in (0x09, 0x0A, 0x0D)):
                if 0x20 <= raw_bytes[j] <= 0x7E:
                    printable += 1
                j += 1
            if printable >= min_len and j < n and raw_bytes[j] == 0:
                s = raw_bytes[i:j].decode("latin1", errors="replace")
                strings[base_va + i] = {"enc": "ascii", "text": s}
                i = j + 1
                continue
            i = j + 1
        else:
            i += 1

    # UTF-16LE scan
    i = 0
    while i + min_len * 2 + 2 <= n:
        if 0x20 <= raw_bytes[i] <= 0x7E and raw_bytes[i + 1] == 0:
            j = i
            chars = []
            while j + 1 < n and raw_bytes[j + 1] == 0 and (0x20 <= raw_bytes[j] <= 0x7E or raw_bytes[j] in (0x09, 0x0A, 0x0D)):
                chars.append(chr(raw_bytes[j]))
                j += 2
            if len(chars) >= min_len and j + 1 < n and raw_bytes[j] == 0 and raw_bytes[j + 1] == 0:
                va = base_va + i
                if va not in strings:
                    strings[va] = {"enc": "utf16", "text": "".join(chars)}
                i = j + 2
                continue
            i = j + 2
        else:
            i += 2

    return strings


def build_va_reader(pe, file_data):
    """Return section list with (va_start, va_end, raw_off, raw_size, name, chars)."""
    ib = pe.OPTIONAL_HEADER.ImageBase
    secs = []
    for s in pe.sections:
        name = s.Name.decode("latin1", errors="replace").rstrip("\x00")
        va_start = ib + s.VirtualAddress
        va_end = va_start + max(s.Misc_VirtualSize, s.SizeOfRawData)
        secs.append({
            "name": name,
            "va_start": va_start,
            "va_end": va_end,
            "raw_off": s.PointerToRawData,
            "raw_size": s.SizeOfRawData,
            "vsize": s.Misc_VirtualSize,
            "chars": s.Characteristics,
        })
    return secs


def va_to_offset(secs, va):
    for s in secs:
        if s["va_start"] <= va < s["va_end"]:
            rel = va - s["va_start"]
            if rel < s["raw_size"]:
                return s["raw_off"] + rel
            return None
    return None


def disassemble_section(md, sec_bytes, base_va):
    """Linear disassembly with recovery across embedded data/padding."""
    n = len(sec_bytes)
    pos = 0
    mv = memoryview(sec_bytes)
    CHUNK = 0x10000
    while pos < n:
        end = min(n, pos + CHUNK)
        chunk = bytes(mv[pos:end])
        last_pos = pos
        count = 0
        for addr, size, mnem, op_str in md.disasm_lite(chunk, base_va + pos):
            yield addr, size, mnem, op_str
            last_pos = (addr - base_va) + size
            count += 1
        if count == 0:
            pos += 1
        elif last_pos < end and (end - last_pos) >= 15:
            # Hit embedded data/invalid opcode before chunk edge; advance 1 byte past stop
            pos = last_pos + 1
        else:
            pos = last_pos


def index_module(path):
    t0 = time.time()
    pe = pefile.PE(path, fast_load=False)
    ib = pe.OPTIONAL_HEADER.ImageBase
    ep = ib + pe.OPTIONAL_HEADER.AddressOfEntryPoint
    with open(path, "rb") as f:
        file_data = f.read()

    secs = build_va_reader(pe, file_data)

    # Imports
    iat = {}          # va_int -> "DLL!Func"
    import_descs = []
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode("latin1", errors="replace")
            st = entry.struct
            import_descs.append({
                "dll": dll,
                "oft_va": hex_va(ib + st.OriginalFirstThunk) if st.OriginalFirstThunk else None,
                "iat_va": hex_va(ib + st.FirstThunk),
                "count": len(entry.imports),
            })
            for imp in entry.imports:
                name = imp.name.decode("latin1", errors="replace") if imp.name else f"ord_{imp.ordinal}"
                iat[imp.address] = f"{dll}!{name}"

    # Exports
    exports = {}
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            if exp.address:
                name = exp.name.decode("latin1", errors="replace") if exp.name else f"ord_{exp.ordinal}"
                exports[hex_va(ib + exp.address)] = name

    # Strings across non-reloc/non-rsrc sections (rdata, data, data1, .text)
    strings = {}
    for s in secs:
        if s["name"] in (".reloc", ".rsrc", ".SCY", "stxt371"):
            continue
        raw = file_data[s["raw_off"]:s["raw_off"] + s["raw_size"]]
        # Skip scanning full .text for strings to reduce false positives unless needed;
        # MSVC places strings in .rdata / .data (and check .text only for UTF16? No, scan .rdata/.data/.data1)
        if s["name"] != ".text":
            strings.update(extract_strings(raw, s["va_start"], min_len=4))

    # Disassemble executable sections
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    exec_ranges = [(s["va_start"], s["va_start"] + min(s["vsize"], s["raw_size"]))
                   for s in secs if (s["chars"] & 0x20000000) and s["name"] not in ("stxt371", ".SCY")]

    def in_exec(va):
        for a, b in exec_ranges:
            if a <= va < b:
                return True
        return False

    call_targets = set([ep])
    for ev in exports:
        call_targets.add(parse_va(ev))

    raw_edges = []       # (site_va, target_va, kind)
    iat_thunks = {}      # thunk_va -> iat_va
    iat_refs = []        # {site, iat, name, kind}
    string_refs = defaultdict(list)  # str_va -> [site_va]
    jmp_thunks = set()   # track jmp rel32 thunk tables vs real tail calls

    # Also detect function starts from alignment/ret/int3 + prologue
    detected_funcs = set([ep])
    for ev in exports:
        detected_funcs.add(parse_va(ev))

    for s in secs:
        if not (s["chars"] & 0x20000000) or s["name"] in ("stxt371", ".SCY"):
            continue
        sec_len = min(s["vsize"], s["raw_size"])
        sec_bytes = file_data[s["raw_off"]:s["raw_off"] + sec_len]
        base_va = s["va_start"]

        prev_mnem = None
        for addr, size, mnem, op_str in disassemble_section(md, sec_bytes, base_va):
            off = addr - base_va

            # Identify function boundary after ret / int3 / jmp
            if prev_mnem in ("ret", "retn", "retf", "int3", "jmp"):
                if mnem not in ("int3", "nop"):
                    detected_funcs.add(addr)
            elif off == 0:
                detected_funcs.add(addr)

            # Direct relative call/jmp (e8 / e9)
            if size == 5 and sec_bytes[off] in (0xE8, 0xE9):
                rel = struct.unpack_from("<i", sec_bytes, off + 1)[0]
                target = (addr + 5 + rel) & 0xFFFFFFFF
                if in_exec(target):
                    kind = "call" if sec_bytes[off] == 0xE8 else "jmp"
                    raw_edges.append((addr, target, kind))
                    if kind == "call":
                        call_targets.add(target)

            # FF 15 / FF 25 [disp32]
            elif size == 6 and sec_bytes[off] == 0xFF and sec_bytes[off + 1] in (0x15, 0x25):
                disp = struct.unpack_from("<I", sec_bytes, off + 2)[0]
                if disp in iat:
                    kind = "call_iat" if sec_bytes[off + 1] == 0x15 else "jmp_iat"
                    iat_refs.append({
                        "site": hex_va(addr),
                        "iat": hex_va(disp),
                        "name": iat[disp],
                        "kind": kind,
                    })
                    if kind == "jmp_iat" and prev_mnem in ("jmp", "int3", "ret", None):
                        iat_thunks[addr] = disp

            # 8B / A1 / A3 [disp32] loading IAT slot
            elif size >= 5:
                b0 = sec_bytes[off]
                b1 = sec_bytes[off + 1]
                disp = None
                if b0 == 0x8B and (b1 & 0xC7) == 0x05 and size == 6:
                    disp = struct.unpack_from("<I", sec_bytes, off + 2)[0]
                elif b0 in (0xA1, 0xA3) and size == 5:
                    disp = struct.unpack_from("<I", sec_bytes, off + 1)[0]
                if disp is not None and disp in iat:
                    iat_refs.append({
                        "site": hex_va(addr),
                        "iat": hex_va(disp),
                        "name": iat[disp],
                        "kind": "mov_iat",
                    })

            # Quick string immediate refs: push imm32 (68), mov reg, imm32 (B8..BF)
            if size == 5 and (sec_bytes[off] == 0x68 or 0xB8 <= sec_bytes[off] <= 0xBF):
                imm = struct.unpack_from("<I", sec_bytes, off + 1)[0]
                if imm in strings:
                    string_refs[imm].append(addr)
            elif size >= 6 and sec_bytes[off] == 0xC7:
                # mov [mem], imm32 -> last 4 bytes
                imm = struct.unpack_from("<I", sec_bytes, off + size - 4)[0]
                if imm in strings:
                    string_refs[imm].append(addr)

            prev_mnem = mnem

    # Build sorted function starts list
    func_starts = sorted(detected_funcs | call_targets)

    import bisect

    def containing_func(va):
        idx = bisect.bisect_right(func_starts, va) - 1
        return func_starts[idx] if idx >= 0 else va

    # Build adjacency maps by function VA (hex)
    callees_by_func = defaultdict(list)  # func_va_hex -> [{site, target, kind}]
    callers_by_target = defaultdict(list)  # target_va_hex -> [{site, caller_func, kind}]

    for site, target, kind in raw_edges:
        cfunc = containing_func(site)
        cfunc_h = hex_va(cfunc)
        tgt_h = hex_va(target)
        site_h = hex_va(site)
        callees_by_func[cfunc_h].append({"site": site_h, "target": tgt_h, "kind": kind})
        callers_by_target[tgt_h].append({"site": site_h, "func": cfunc_h, "kind": kind})

    # Convert dict keys to hex for JSON
    strings_out = {hex_va(k): v for k, v in sorted(strings.items())}
    string_refs_out = {
        hex_va(k): [{"site": hex_va(s), "func": hex_va(containing_func(s))} for s in sites]
        for k, sites in sorted(string_refs.items())
    }
    iat_out = {hex_va(k): v for k, v in sorted(iat.items())}
    iat_thunks_out = {
        hex_va(k): {"iat": hex_va(v), "name": iat[v]} for k, v in sorted(iat_thunks.items())
    }
    for r in iat_refs:
        r["func"] = hex_va(containing_func(parse_va(r["site"])))

    elapsed = time.time() - t0
    return {
        "file": os.path.basename(path),
        "size": len(file_data),
        "image_base": hex_va(ib),
        "entry_point": hex_va(ep),
        "size_of_image": hex_va(pe.OPTIONAL_HEADER.SizeOfImage),
        "sections": [
            {
                "name": s["name"],
                "va_start": hex_va(s["va_start"]),
                "va_end": hex_va(s["va_end"]),
                "vsize": hex_va(s["vsize"]),
                "raw_off": hex_va(s["raw_off"]),
                "raw_size": hex_va(s["raw_size"]),
                "chars": hex_va(s["chars"]),
            }
            for s in secs
        ],
        "import_descriptors": import_descs,
        "iat": iat_out,
        "exports": exports,
        "iat_thunks": iat_thunks_out,
        "iat_refs": iat_refs,
        "func_starts": [hex_va(f) for f in func_starts],
        "callees": dict(callees_by_func),
        "callers": dict(callers_by_target),
        "strings": strings_out,
        "string_refs": string_refs_out,
        "stats": {
            "functions": len(func_starts),
            "call_jmp_edges": len(raw_edges),
            "iat_entries": len(iat_out),
            "iat_thunks": len(iat_thunks_out),
            "iat_refs": len(iat_refs),
            "strings": len(strings_out),
            "string_refs": sum(len(v) for v in string_refs_out.values()),
            "index_seconds": round(elapsed, 2),
        },
    }


def load_cache(cache_path):
    if not os.path.exists(cache_path):
        print(f"Cache {cache_path} not found. Run with --index first.", file=sys.stderr)
        sys.exit(1)
    with open(cache_path, "r", encoding="utf-8") as f:
        return json.load(f)


def resolve_func(mod, va_int):
    import bisect
    starts = [int(x, 16) for x in mod["func_starts"]]
    idx = bisect.bisect_right(starts, va_int) - 1
    return hex_va(starts[idx]) if idx >= 0 else hex_va(va_int)


def cmd_index(args):
    targets = args.targets if args.targets else [f for f in DEFAULT_TARGETS if os.path.exists(f)]
    if not targets:
        print("No target binaries found.", file=sys.stderr)
        sys.exit(1)
    cache = {"modules": {}, "default_module": os.path.basename(targets[0])}
    for t in targets:
        if not os.path.exists(t):
            print(f"Skipping missing target: {t}", file=sys.stderr)
            continue
        mod = index_module(t)
        cache["modules"][os.path.basename(t)] = mod
        st = mod["stats"]
        print(
            f"Indexed {t}: funcs={st['functions']}, edges={st['call_jmp_edges']}, "
            f"iat={st['iat_entries']}, iat_refs={st['iat_refs']}, "
            f"strings={st['strings']} ({st['string_refs']} refs) in {st['index_seconds']}s"
        )
    with open(args.cache, "w", encoding="utf-8") as f:
        json.dump(cache, f)
    sz = os.path.getsize(args.cache)
    print(f"Saved {args.cache} ({sz / (1024 * 1024):.2f} MB)")


def get_mod(cache, name):
    mname = name or cache.get("default_module") or next(iter(cache["modules"]))
    if mname not in cache["modules"]:
        print(f"Module {mname} not in cache. Available: {list(cache['modules'])}", file=sys.stderr)
        sys.exit(1)
    return cache["modules"][mname]


def cmd_info(args):
    cache = load_cache(args.cache)
    for mname, mod in cache["modules"].items():
        st = mod["stats"]
        print(
            f"[{mname}] Base={mod['image_base']} EP={mod['entry_point']} Size={mod['size_of_image']} | "
            f"funcs={st['functions']} edges={st['call_jmp_edges']} iat={st['iat_entries']} "
            f"iat_refs={st['iat_refs']} strings={st['strings']} str_refs={st['string_refs']}"
        )


def cmd_iat(args):
    cache = load_cache(args.cache)
    mod = get_mod(cache, args.module)
    q = (args.iat or "").lower()
    refs_by_iat = defaultdict(list)
    for r in mod["iat_refs"]:
        refs_by_iat[r["iat"]].append(r)
    for va, name in sorted(mod["iat"].items()):
        if q in ("", "*") or q in name.lower() or q in va.lower():
            refs = refs_by_iat.get(va, [])
            print(f"{va}  {name:42s}  refs={len(refs)}")
            if args.refs:
                for r in refs:
                    print(f"    {r['site']} ({r['kind']}) in func {r['func']}")


def cmd_xrefs(args):
    cache = load_cache(args.cache)
    mod = get_mod(cache, args.module)
    target_va = parse_va(args.xrefs)
    target_h = hex_va(target_va)

    # Check if target is an IAT slot or string VA or code VA
    if target_h in mod["iat"]:
        print(f"IAT {target_h}: {mod['iat'][target_h]}")
        for r in mod["iat_refs"]:
            if r["iat"] == target_h:
                print(f"  {r['site']} ({r['kind']}) in func {r['func']}")
        return

    if target_h in mod["strings"]:
        s = mod["strings"][target_h]
        print(f"String {target_h} [{s['enc']}]: {s['text']!r}")
        for r in mod["string_refs"].get(target_h, []):
            print(f"  {r['site']} in func {r['func']}")
        return

    # Treat as code VA: resolve containing function if not exact start
    start_h = target_h
    if start_h not in mod["callers"] and start_h not in mod["callees"]:
        cfunc = resolve_func(mod, target_va)
        if cfunc != start_h:
            print(f"Note: {start_h} resolved to containing func {cfunc}")
            start_h = cfunc

    def label(h):
        if h in mod["exports"]:
            return f"{h} ({mod['exports'][h]})"
        if h in mod["iat_thunks"]:
            return f"{h} (-> {mod['iat_thunks'][h]['name']})"
        return h

    direction = args.dir
    depth = args.depth

    if direction in ("in", "both"):
        print(f"=== Callers of {label(start_h)} (depth={depth}) ===")
        visited = set([start_h])
        queue = deque([(start_h, 0)])
        while queue:
            cur, d = queue.popleft()
            if d >= depth:
                continue
            callers = mod["callers"].get(cur, [])
            for edge in callers[:args.limit]:
                indent = "  " * (d + 1)
                print(f"{indent}<- {label(edge['func'])} at {edge['site']} ({edge['kind']})")
                if edge["func"] not in visited:
                    visited.add(edge["func"])
                    queue.append((edge["func"], d + 1))

    if direction in ("out", "both"):
        print(f"=== Callees of {label(start_h)} (depth={depth}) ===")
        visited = set([start_h])
        queue = deque([(start_h, 0)])
        while queue:
            cur, d = queue.popleft()
            if d >= depth:
                continue
            callees = mod["callees"].get(cur, [])
            for edge in callees[:args.limit]:
                indent = "  " * (d + 1)
                print(f"{indent}-> {label(edge['target'])} from {edge['site']} ({edge['kind']})")
                if edge["target"] not in visited:
                    visited.add(edge["target"])
                    queue.append((edge["target"], d + 1))


def cmd_strings(args):
    cache = load_cache(args.cache)
    mod = get_mod(cache, args.module)
    q = args.strings.lower()
    count = 0
    for va, info in mod["strings"].items():
        if q in info["text"].lower() or q in va.lower():
            refs = mod["string_refs"].get(va, [])
            ref_str = ", ".join(f"{r['site']}@{r['func']}" for r in refs[:8])
            if len(refs) > 8:
                ref_str += f", ... (+{len(refs)-8})"
            print(f"{va} [{info['enc']}]: {info['text']!r}  refs=[{ref_str}]")
            count += 1
            if count >= args.limit:
                break


def cmd_disasm(args):
    cache = load_cache(args.cache)
    mod = get_mod(cache, args.module)
    bin_path = mod["file"]
    if not os.path.exists(bin_path):
        print(f"Binary {bin_path} not found on disk.", file=sys.stderr)
        sys.exit(1)

    with open(bin_path, "rb") as f:
        data = f.read()

    pe = pefile.PE(bin_path, fast_load=True)
    secs = build_va_reader(pe, data)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)

    iat_map = {int(k, 16): v for k, v in mod["iat"].items()}
    str_map = {int(k, 16): v["text"] for k, v in mod["strings"].items()}
    thunk_map = {int(k, 16): v["name"] for k, v in mod["iat_thunks"].items()}
    exp_map = {int(k, 16): v for k, v in mod["exports"].items()}

    raw_addrs = []
    for item in args.disasm:
        for part in item.split(","):
            if part.strip():
                raw_addrs.append(parse_va(part))

    for target_va in raw_addrs:
        func_va = int(resolve_func(mod, target_va), 16)
        win_start = max(func_va, target_va - args.before) if (target_va - func_va) <= 0x1000 else (target_va - args.before)
        dis_start = func_va if (target_va - func_va) <= 0x1000 else win_start
        off = va_to_offset(secs, dis_start)
        if off is None:
            print(f"=== {hex_va(target_va)}: unmapped VA ===")
            continue
        win_end = target_va + args.after
        byte_len = win_end - dis_start
        chunk = data[off:off + byte_len]
        print(f"=== {hex_va(target_va)} (func {hex_va(func_va)}) ===")
        shown = 0
        for insn in md.disasm(chunk, dis_start):
            if insn.address < win_start:
                continue
            notes = []
            # Check annotations
            ioff = insn.address - dis_start
            if insn.size == 5 and chunk[ioff] in (0xE8, 0xE9):
                rel = struct.unpack_from("<i", chunk, ioff + 1)[0]
                dst = (insn.address + 5 + rel) & 0xFFFFFFFF
                if dst in thunk_map:
                    notes.append(f"; -> {thunk_map[dst]}")
                elif dst in exp_map:
                    notes.append(f"; -> {exp_map[dst]}")
            elif insn.size == 6 and chunk[ioff] == 0xFF and chunk[ioff + 1] in (0x15, 0x25):
                dst = struct.unpack_from("<I", chunk, ioff + 2)[0]
                if dst in iat_map:
                    notes.append(f"; {iat_map[dst]}")
            elif insn.size >= 5:
                b0, b1 = chunk[ioff], chunk[ioff + 1]
                imm = None
                if b0 == 0x8B and (b1 & 0xC7) == 0x05 and insn.size == 6:
                    imm = struct.unpack_from("<I", chunk, ioff + 2)[0]
                elif b0 in (0xA1, 0xA3, 0x68) or (0xB8 <= b0 <= 0xBF):
                    imm = struct.unpack_from("<I", chunk, ioff + 1)[0]
                if imm is not None:
                    if imm in iat_map:
                        notes.append(f"; {iat_map[imm]}")
                    elif imm in str_map:
                        notes.append(f"; {str_map[imm]!r}")

            mark = " <--" if insn.address == target_va else ""
            note_s = " ".join(notes)
            print(f"  0x{insn.address:08x}: {insn.mnemonic:8s} {insn.op_str:32s} {note_s}{mark}")
            shown += 1
            if args.count and shown >= args.count:
                break


def main():
    p = argparse.ArgumentParser(description="PE Xref Indexer & Query CLI")
    p.add_argument("--cache", default=DEFAULT_CACHE, help="Path to xref_cache.json")
    p.add_argument("--module", "-m", help="Target module name (default: igi2.exe)")
    p.add_argument("--index", action="store_true", help="Build xref_cache.json from binaries")
    p.add_argument("--targets", nargs="*", help="Binaries to index with --index")
    p.add_argument("--info", action="store_true", help="Show cache summary")
    p.add_argument("--iat", nargs="?", const="*", help="Query IAT entries (optional substring filter)")
    p.add_argument("--refs", action="store_true", help="Include call/mov sites in --iat output")
    p.add_argument("--xrefs", help="Query callers/callees or IAT/string xrefs for a VA")
    p.add_argument("--dir", choices=("in", "out", "both"), default="both", help="Xref traversal direction")
    p.add_argument("--depth", type=int, default=2, help="Multi-hop depth for --xrefs")
    p.add_argument("--strings", help="Search indexed strings")
    p.add_argument("--disasm", nargs="+", help="Batch-disassemble VAs (comma or space separated)")
    p.add_argument("--before", type=int, default=24, help="Bytes before target VA in --disasm")
    p.add_argument("--after", type=int, default=48, help="Bytes after target VA in --disasm")
    p.add_argument("--count", type=int, default=0, help="Max instructions per address in --disasm")
    p.add_argument("--limit", type=int, default=50, help="Max results per query")
    args = p.parse_args()

    if args.index:
        cmd_index(args)
    elif args.info:
        cmd_info(args)
    elif args.iat is not None:
        cmd_iat(args)
    elif args.xrefs:
        cmd_xrefs(args)
    elif args.strings:
        cmd_strings(args)
    elif args.disasm:
        cmd_disasm(args)
    else:
        p.print_help()


if __name__ == "__main__":
    main()
