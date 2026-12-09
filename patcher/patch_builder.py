# Copyright (c) 2026 Armaghan OP Org.
# Author: Armaghan OP Org. | License: MIT
"""Windows 10 DirectX/QPC/Stability Binary Patcher for Project IGI 2 (2002 Beta)."""

import argparse
import hashlib
import os
import struct
import sys
import capstone

EXPECTED_INPUT_SIZE = 3188224
EXPECTED_INPUT_SHA256 = "6FF862C9490E913C081A47F97F1D7C54BF49BEFB7DA4BE4C06A5FCF008980A8F"
SAFEDISC_BETA_SIZE = 4733732
SAFEDISC_BETA_SHA256 = "976D77846642E2FC89C48F23577834F5A98AD49BA212FC65089D39725C5ACED8"


def va_to_file_offset(va):
    # .text: VA 0x401000 -> raw 0x400
    if 0x401000 <= va < 0x6a7000:
        return va - 0x401000 + 0x400
    # .rdata: VA 0x6a7000 -> raw 0x2a5c00
    elif 0x6a7000 <= va < 0x6b3000:
        return va - 0x6a7000 + 0x2a5c00
    # stxt371: VA 0x01dd0000 -> raw 0x306200
    elif 0x01dd0000 <= va < 0x01dd4000:
        return va - 0x01dd0000 + 0x306200
    else:
        raise ValueError(f"Unknown VA: 0x{va:x}")


def rel32(from_va, to_va, ins_len=5):
    return struct.pack('<i', to_va - (from_va + ins_len))


def _pad4(buf):
    rem = len(buf) & 3
    if rem:
        buf.extend(b"\x00" * (4 - rem))


def _ver_node(key, value_bytes=b"", val_len_override=None, wtype=1, children=()):
    """Build a Win32 VS_VERSIONINFO / StringTable / String / Var binary node."""
    buf = bytearray(6)  # placeholder for wLength, wValueLength, wType
    buf.extend((key + "\x00").encode("utf-16-le"))
    _pad4(buf)
    if value_bytes:
        buf.extend(value_bytes)
        if children:
            _pad4(buf)
    for i, child in enumerate(children):
        buf.extend(child)
        if i + 1 < len(children):
            _pad4(buf)
    w_len = len(buf)
    w_val_len = val_len_override if val_len_override is not None else len(value_bytes)
    struct.pack_into("<HHH", buf, 0, w_len, w_val_len, wtype)
    return bytes(buf)


def build_vs_version_info(file_ver=(1, 1, 10, 0), prod_ver=(1, 1, 10, 0), strings=None):
    """Build a complete Win32 VS_VERSION_INFO resource blob."""
    if strings is None:
        strings = {
            "CompanyName": "Armaghan OP Org.",
            "FileDescription": "Project IGI 2: Covert Strike (Win10 DirectX Patch)",
            "FileVersion": ".".join(map(str, file_ver)),
            "InternalName": "igi2.exe",
            "LegalCopyright": "© 2026 Armaghan OP Org.",
            "OriginalFilename": "igi2.exe",
            "ProductName": "Project IGI 2 Beta — Win10 DirectX Edition",
            "ProductVersion": ".".join(map(str, prod_ver)),
        }

    str_nodes = []
    for k, v in strings.items():
        v_bytes = (v + "\x00").encode("utf-16-le")
        str_nodes.append(_ver_node(k, value_bytes=v_bytes, val_len_override=len(v_bytes) // 2, wtype=1))

    str_table = _ver_node("040904B0", wtype=1, children=str_nodes)
    str_file_info = _ver_node("StringFileInfo", wtype=1, children=[str_table])

    var_node = _ver_node("Translation", value_bytes=struct.pack("<HH", 0x0409, 0x04B0), val_len_override=4, wtype=0)
    var_file_info = _ver_node("VarFileInfo", wtype=1, children=[var_node])

    fixed_info = struct.pack(
        "<13I",
        0xFEEF04BD,
        0x00010000,
        (file_ver[0] << 16) | file_ver[1],
        (file_ver[2] << 16) | file_ver[3],
        (prod_ver[0] << 16) | prod_ver[1],
        (prod_ver[2] << 16) | prod_ver[3],
        0x0000003F,
        0x00000000,
        0x00040004,
        0x00000001,
        0x00000000,
        0x00000000,
        0x00000000,
    )
    return _ver_node(
        "VS_VERSION_INFO",
        value_bytes=fixed_info,
        val_len_override=len(fixed_info),
        wtype=0,
        children=[str_file_info, var_file_info],
    )


def embed_rsrc_version_info(exe, version_blob):
    """Preserve existing .rsrc icons and embed RT_VERSION (16) resource in-place."""
    pe_off = struct.unpack_from("<I", exe, 0x3C)[0]
    rsrc_rva, _ = struct.unpack_from("<II", exe, pe_off + 0x78 + 2 * 8)
    rsrc_raw = 0x2E5A00
    rsrc_raw_size = 0x2800
    assert rsrc_rva == 0x199B000, f"Unexpected .rsrc RVA: 0x{rsrc_rva:x}"

    # Read existing numeric resource entries (icons & group icons)
    entries = {}  # (type_id, name_id, lang_id) -> (codepage, bytes)
    def _walk_dir(dir_off, depth, path):
        num_named, num_id = struct.unpack_from("<HH", exe, rsrc_raw + dir_off + 12)
        total = num_named + num_id
        for idx in range(total):
            name_or_id, off_data = struct.unpack_from("<II", exe, rsrc_raw + dir_off + 16 + idx * 8)
            if name_or_id & 0x80000000:
                continue
            if off_data & 0x80000000:
                _walk_dir(off_data & 0x7FFFFFFF, depth + 1, path + (name_or_id,))
            elif depth == 2:
                data_rva, data_sz, cp, _ = struct.unpack_from("<IIII", exe, rsrc_raw + off_data)
                raw_pos = rsrc_raw + (data_rva - rsrc_rva)
                entries[path + (name_or_id,)] = (cp, bytes(exe[raw_pos:raw_pos + data_sz]))

    _walk_dir(0, 0, ())
    entries[(16, 1, 1033)] = (0, version_blob)

    # Group by type_id -> name_id -> lang_id (sorted numerically per PE spec)
    tree = {}
    for (tid, nid, lid), val in entries.items():
        tree.setdefault(tid, {}).setdefault(nid, {})[lid] = val

    sorted_types = sorted(tree.keys())
    type_dir_size = 16 + len(sorted_types) * 8

    # Pass 1: compute directory sizes & offsets
    cursor = type_dir_size
    name_dirs = {}
    for tid in sorted_types:
        nids = sorted(tree[tid].keys())
        name_dirs[tid] = cursor
        cursor += 16 + len(nids) * 8

    lang_dirs = {}
    for tid in sorted_types:
        for nid in sorted(tree[tid].keys()):
            lids = sorted(tree[tid][nid].keys())
            lang_dirs[(tid, nid)] = cursor
            cursor += 16 + len(lids) * 8

    data_entries_off = {}
    for tid in sorted_types:
        for nid in sorted(tree[tid].keys()):
            for lid in sorted(tree[tid][nid].keys()):
                data_entries_off[(tid, nid, lid)] = cursor
                cursor += 16

    while cursor & 3:
        cursor += 1

    # Write rebuilt .rsrc into buffer
    out = bytearray(rsrc_raw_size)
    struct.pack_into("<IIHHHH", out, 0, 0, 0, 0, 0, 0, len(sorted_types))
    for i, tid in enumerate(sorted_types):
        struct.pack_into("<II", out, 16 + i * 8, tid, 0x80000000 | name_dirs[tid])

    for tid in sorted_types:
        nids = sorted(tree[tid].keys())
        base = name_dirs[tid]
        struct.pack_into("<IIHHHH", out, base, 0, 0, 0, 0, 0, len(nids))
        for i, nid in enumerate(nids):
            struct.pack_into("<II", out, base + 16 + i * 8, nid, 0x80000000 | lang_dirs[(tid, nid)])

    for tid in sorted_types:
        for nid in sorted(tree[tid].keys()):
            lids = sorted(tree[tid][nid].keys())
            base = lang_dirs[(tid, nid)]
            struct.pack_into("<IIHHHH", out, base, 0, 0, 0, 0, 0, len(lids))
            for i, lid in enumerate(lids):
                struct.pack_into("<II", out, base + 16 + i * 8, lid, data_entries_off[(tid, nid, lid)])

    for tid in sorted_types:
        for nid in sorted(tree[tid].keys()):
            for lid in sorted(tree[tid][nid].keys()):
                cp, blob = tree[tid][nid][lid]
                while cursor & 3:
                    cursor += 1
                assert cursor + len(blob) <= rsrc_raw_size, ".rsrc overflowed 0x2800 raw bytes"
                out[cursor:cursor + len(blob)] = blob
                de_off = data_entries_off[(tid, nid, lid)]
                struct.pack_into("<IIII", out, de_off, rsrc_rva + cursor, len(blob), cp, 0)
                cursor += len(blob)

    exe[rsrc_raw:rsrc_raw + rsrc_raw_size] = out
    struct.pack_into("<I", exe, pe_off + 0x78 + 2 * 8 + 4, cursor)


def _write_patch_manifest(manifest_path, raw_bytes, patched_bytes):
    """Export compact IG2P binary patch manifest (offset + expected + patched spans)."""
    chunks = []
    n = len(raw_bytes)
    i = 0
    while i < n:
        if raw_bytes[i] == patched_bytes[i]:
            i += 1
            continue
        start = i
        while i < n and raw_bytes[i] != patched_bytes[i]:
            i += 1
        # Coalesce tiny unchanged gaps (<= 16 bytes) to minimize chunk count
        while i < n:
            gap = 0
            while i + gap < n and gap <= 16 and raw_bytes[i + gap] == patched_bytes[i + gap]:
                gap += 1
            if i + gap < n and gap <= 16 and raw_bytes[i + gap] != patched_bytes[i + gap]:
                i += gap
                while i < n and raw_bytes[i] != patched_bytes[i]:
                    i += 1
            else:
                break
        chunks.append((start, raw_bytes[start:i], patched_bytes[start:i]))

    out_dir = os.path.dirname(os.path.abspath(manifest_path))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(manifest_path, "wb") as f:
        f.write(b"IG2P")
        f.write(struct.pack("<I", len(raw_bytes)))
        f.write(hashlib.sha256(raw_bytes).digest())
        f.write(hashlib.sha256(patched_bytes).digest())
        f.write(struct.pack("<I", len(chunks)))
        for off, exp_b, pat_b in chunks:
            f.write(struct.pack("<II", off, len(exp_b)))
            f.write(exp_b)
            f.write(pat_b)
    total_bytes = sum(len(c[1]) for c in chunks)
    print(f"[SUCCESS] Exported patch manifest to {manifest_path} ({len(chunks)} chunks, {total_bytes:,} patched bytes)")


def build_patch(input_path='igi2.exe.bak', output_path='igi2.exe', skip_hash_check=False, quiet=False, manifest_path=None):
    print("=== IGI2 Beta Win10 Patcher | Armaghan OP Org. ===")
    if not os.path.isfile(input_path):
        raise FileNotFoundError(f"Input binary not found: {input_path}")

    with open(input_path, 'rb') as f:
        raw = f.read()

    actual_sha256 = hashlib.sha256(raw).hexdigest().upper()
    if len(raw) != EXPECTED_INPUT_SIZE:
        if len(raw) == SAFEDISC_BETA_SIZE or actual_sha256 == SAFEDISC_BETA_SHA256:
            raise ValueError(
                f"Input '{input_path}' is the SafeDisc-wrapped Beta EXE ({len(raw):,} bytes). "
                f"Expected the unpacked {EXPECTED_INPUT_SIZE:,}-byte binary (SHA-256: {EXPECTED_INPUT_SHA256})."
            )
        raise ValueError(
            f"Unexpected input size for '{input_path}': {len(raw):,} bytes "
            f"(expected {EXPECTED_INPUT_SIZE:,} bytes)."
        )

    if not skip_hash_check and actual_sha256 != EXPECTED_INPUT_SHA256:
        raise ValueError(
            f"Input SHA-256 mismatch for '{input_path}':\n"
            f"  got:      {actual_sha256}\n"
            f"  expected: {EXPECTED_INPUT_SHA256}\n"
            f"Pass --skip-hash-check to attempt patching anyway."
        )

    exe = bytearray(raw)

    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)

    # -------------------------------------------------------------
    # 1. Direct byte patches in .text
    # -------------------------------------------------------------
    # 0x4036b5 ([eax+0x40]) and 0x4034b6 ([ecx+0x40]) already reference
    # logic_frames (0x40301c increments [eax+0x40]), so leave them original.

    # -------------------------------------------------------------
    # 2. Data block at 0x01dd0000
    # -------------------------------------------------------------
    data_off = va_to_file_offset(0x01dd0000)
    # Clear cave area (15,360 bytes)
    for i in range(data_off, data_off + 0x3c00):
        exe[i] = 0x00

    def write_data(va, b):
        off = va_to_file_offset(va)
        exe[off:off+len(b)] = b

    # g_dwInitialized = 0 at 0x01dd0000 (already 0)
    # g_dwNextLogicTime = 0 at 0x01dd0004 (legacy ms slot)
    # g_dwNextRenderTime = 0 at 0x01dd0008 (legacy ms slot)
    # g_dwMaxRenderFPS = -1 at 0x01dd000c
    write_data(0x01dd000c, struct.pack('<i', -1))
    # g_dwRenderIntervalMs = 0 at 0x01dd0010
    # g_dwSubMsAccum = 0 at 0x01dd0014
    # g_pfnGetPrivateProfileIntA = 0 at 0x01dd0018
    # g_dwTimerInited = 0 at 0x01dd001c
    # g_dwLastPickupTickFrame = -1 at 0x01dd0080
    write_data(0x01dd0080, struct.pack('<I', 0xffffffff))

    # 64-bit QueryPerformanceCounter timing state at 0x01dd0088..0x01dd00cc
    qpc_freq_va        = 0x01dd0088  # QWORD: QPC ticks/sec
    logic_step_qpc_va  = 0x01dd0090  # QWORD: QPC_Freq // 30 (exact 30.0 Hz logic step)
    logic_lag_qpc_va   = 0x01dd0098  # QWORD: QPC_Freq // 3 (~333ms catchup reset)
    render_step_qpc_va = 0x01dd00a0  # QWORD: QPC_Freq // g_dwMaxRenderFPS (0 = uncapped)
    render_lag_qpc_va  = 0x01dd00a8  # QWORD: QPC_Freq // 10 (100ms render clamp)
    sleep_thresh_va    = 0x01dd00b0  # QWORD: QPC_Freq // 333 (~3.0ms cooperative Sleep margin)
    next_logic_qpc_va  = 0x01dd00b8  # QWORD: next scheduled logic QPC timestamp
    next_render_qpc_va = 0x01dd00c0  # QWORD: next scheduled render QPC timestamp
    vrefresh_va        = 0x01dd00c8  # DWORD: detected monitor VREFRESH (Hz, clamped [30..500])

    # Strings:
    write_data(0x01dd0050, b"kernel32.dll\0")

    # Fixed mouse sensitivity scale factors at 0x01dd0a00 (no INI needed)
    base_mouse_scale = 1.0 / 255.0
    write_data(0x01dd0a00, struct.pack('<d', base_mouse_scale))        # g_dMouseScaleFactor (100%)
    write_data(0x01dd0a08, struct.pack('<d', base_mouse_scale * 0.20)) # g_dWinInputMouseScaleFactor (20% for WinInput)
    write_data(0x01dd0a10, struct.pack('<d', 100.0))                   # g_dDiv100
    write_data(0x01dd0a70, b"user32.dll\0")
    write_data(0x01dd0a80, b"SetProcessDPIAware\0")

    # Timing helper cave (0x01dd2400..0x01dd2800 is unused between qphys_cursor and k_cursor)
    str_qpf_va   = 0x01dd2400
    str_winmm_va = 0x01dd2420
    str_tbp_va   = 0x01dd2430
    get_qpc_va   = 0x01dd2450
    div64_va     = 0x01dd2470
    init_qpc_va  = 0x01dd24a0
    write_data(str_qpf_va,   b"QueryPerformanceFrequency\0")
    write_data(str_winmm_va, b"winmm.dll\0")
    write_data(str_tbp_va,   b"timeBeginPeriod\0")

    # GetQpc64: returns 64-bit QueryPerformanceCounter in EDX:EAX (clobbers EAX,ECX,EDX)
    get_qpc_code = bytes([
        0x83, 0xec, 0x08,                         # sub esp, 8
        0x54,                                     # push esp
        0xff, 0x15, 0xf4, 0x89, 0xd9, 0x01,       # call [0x01d989f4] (QueryPerformanceCounter)
        0x58,                                     # pop eax (low)
        0x5a,                                     # pop edx (high)
        0xc3,                                     # ret
    ])
    write_data(get_qpc_va, get_qpc_code)
    assert get_qpc_va + len(get_qpc_code) <= div64_va

    # Div64By32: ECX = divisor -> returns EDX:EAX = [qpc_freq_va] // ECX (zero-overflow safe)
    div64_code = bytes([
        0x51,                                     # push ecx (temp high quotient slot)
        0xa1, *(struct.pack('<I', qpc_freq_va + 4)), # mov eax, [qpc_freq_va+4]
        0x31, 0xd2,                               # xor edx, edx
        0xf7, 0xf1,                               # div ecx
        0x89, 0x04, 0x24,                         # mov [esp], eax
        0xa1, *(struct.pack('<I', qpc_freq_va)),  # mov eax, [qpc_freq_va]
        0xf7, 0xf1,                               # div ecx
        0x5a,                                     # pop edx
        0xc3,                                     # ret
    ])
    write_data(div64_va, div64_code)
    assert div64_va + len(div64_code) <= init_qpc_va

    # InitQpcTiming: input EBX = hKernel32; calls timeBeginPeriod(1), queries QPC freq, fills steps
    iq = bytearray()
    # Load winmm!timeBeginPeriod(1) best-effort so Sleep(1) has ~1ms resolution
    iq.append(0x68); iq.extend(struct.pack('<I', str_winmm_va))
    iq.extend(bytes([0xff, 0x15, 0xcc, 0x8a, 0xd9, 0x01])) # call [LoadLibraryA]
    iq.extend(bytes([0x85, 0xc0]))
    loc_iq_jz_tbp1 = len(iq); iq.extend(bytes([0x74, 0x00]))
    iq.append(0x68); iq.extend(struct.pack('<I', str_tbp_va))
    iq.append(0x50)
    iq.extend(bytes([0xff, 0x15, 0xd4, 0x8a, 0xd9, 0x01])) # call [GetProcAddress]
    iq.extend(bytes([0x85, 0xc0]))
    loc_iq_jz_tbp2 = len(iq); iq.extend(bytes([0x74, 0x00]))
    iq.extend(bytes([0x6a, 0x01, 0xff, 0xd0]))             # push 1; call eax
    loc_iq_after_tbp = len(iq)
    iq[loc_iq_jz_tbp1 + 1] = (loc_iq_after_tbp - (loc_iq_jz_tbp1 + 2)) & 0xff
    iq[loc_iq_jz_tbp2 + 1] = (loc_iq_after_tbp - (loc_iq_jz_tbp2 + 2)) & 0xff

    # QueryPerformanceFrequency(&g_qwQpcFreq)
    iq.append(0x68); iq.extend(struct.pack('<I', str_qpf_va))
    iq.append(0x53)                                        # push ebx (hKernel32)
    iq.extend(bytes([0xff, 0x15, 0xd4, 0x8a, 0xd9, 0x01])) # call [GetProcAddress]
    iq.extend(bytes([0x85, 0xc0]))
    loc_iq_jz_fb = len(iq); iq.extend(bytes([0x74, 0x00]))
    iq.append(0x68); iq.extend(struct.pack('<I', qpc_freq_va))
    iq.extend(bytes([0xff, 0xd0]))                         # call eax
    iq.append(0xa1); iq.extend(struct.pack('<I', qpc_freq_va))
    iq.extend(bytes([0x0b, 0x05])); iq.extend(struct.pack('<I', qpc_freq_va + 4))
    loc_iq_jnz_qpf = len(iq); iq.extend(bytes([0x75, 0x00]))
    loc_iq_fb = len(iq)
    iq[loc_iq_jz_fb + 1] = (loc_iq_fb - (loc_iq_jz_fb + 2)) & 0xff
    iq.extend(bytes([0xc7, 0x05])); iq.extend(struct.pack('<II', qpc_freq_va, 10000000))
    iq.extend(bytes([0xc7, 0x05])); iq.extend(struct.pack('<II', qpc_freq_va + 4, 0))
    loc_iq_qpf_ok = len(iq)
    iq[loc_iq_jnz_qpf + 1] = (loc_iq_qpf_ok - (loc_iq_jnz_qpf + 2)) & 0xff

    for div_imm, dst_va in (
        (30,  logic_step_qpc_va),
        (3,   logic_lag_qpc_va),
        (10,  render_lag_qpc_va),
        (333, sleep_thresh_va),
    ):
        iq.append(0xb9); iq.extend(struct.pack('<I', div_imm)) # mov ecx, div_imm
        iq.append(0xe8); iq.extend(rel32(init_qpc_va + len(iq) - 1, div64_va))
        iq.append(0xa3); iq.extend(struct.pack('<I', dst_va))
        iq.extend(bytes([0x89, 0x15])); iq.extend(struct.pack('<I', dst_va + 4))

    iq.extend(bytes([0x8b, 0x0d])); iq.extend(struct.pack('<I', 0x01dd000c)) # mov ecx, [g_dwMaxRenderFPS]
    iq.extend(bytes([0x85, 0xc9]))                         # test ecx, ecx
    loc_iq_jle_uncap = len(iq); iq.extend(bytes([0x7e, 0x00]))
    iq.append(0xe8); iq.extend(rel32(init_qpc_va + len(iq) - 1, div64_va))
    iq.append(0xa3); iq.extend(struct.pack('<I', render_step_qpc_va))
    iq.extend(bytes([0x89, 0x15])); iq.extend(struct.pack('<I', render_step_qpc_va + 4))
    loc_iq_jmp_ret = len(iq); iq.extend(bytes([0xeb, 0x00]))
    loc_iq_uncap = len(iq)
    iq[loc_iq_jle_uncap + 1] = (loc_iq_uncap - (loc_iq_jle_uncap + 2)) & 0xff
    iq.extend(bytes([0x31, 0xc0]))                         # xor eax, eax
    iq.append(0xa3); iq.extend(struct.pack('<I', render_step_qpc_va))
    iq.append(0xa3); iq.extend(struct.pack('<I', render_step_qpc_va + 4))
    loc_iq_ret = len(iq)
    iq[loc_iq_jmp_ret + 1] = (loc_iq_ret - (loc_iq_jmp_ret + 2)) & 0xff
    iq.append(0xc3)
    write_data(init_qpc_va, bytes(iq))
    assert init_qpc_va + len(iq) <= 0x01dd2800, f"InitQpcTiming overflow: 0x{init_qpc_va + len(iq):x}"

    # Defined cave addresses
    init_va = 0x01dd0100
    fc_va   = 0x01dd0300
    auh_va  = 0x01dd0400
    cr_va   = 0x01dd0450
    rft_va  = 0x01dd0550
    pi_va   = 0x01dd0600

    # -------------------------------------------------------------
    # 3. InitConfig procedure at init_va (0x01dd0100)
    #    Always auto-detects monitor VREFRESH (30..500 Hz, fallback 120)
    #    and uses fixed mouse scaling (no igi2.ini required).
    # -------------------------------------------------------------
    init_code = bytearray()

    init_code.append(0x53) # push ebx
    init_code.append(0x56) # push esi
    init_code.append(0x57) # push edi
    init_code.append(0x55) # push ebp

    # push 0x01dd0050 ("kernel32.dll") -> ebx = hKernel32 (needed by InitQpcTiming)
    init_code.extend(bytes([0x68, 0x50, 0x00, 0xdd, 0x01]))
    init_code.extend(bytes([0xff, 0x15, 0xcc, 0x8a, 0xd9, 0x01])) # call [0x1d98acc] (LoadLibraryA)
    init_code.extend(bytes([0x89, 0xc3]))                         # mov ebx, eax

    # Always detect desktop refresh rate into [vrefresh_va] & [g_dwMaxRenderFPS]
    init_code.extend(bytes([0x6a, 0x00]))                         # push 0
    init_code.extend(bytes([0xff, 0x15, 0xc8, 0x8b, 0xd9, 0x01])) # call [0x1d98bc8] (GetDC)
    init_code.extend(bytes([0x89, 0xc6]))                         # mov esi, eax (hdc)
    init_code.extend(bytes([0x6a, 0x74]))                         # push 116 (VREFRESH)
    init_code.append(0x56)                                        # push esi
    init_code.extend(bytes([0xff, 0x15, 0xa8, 0x88, 0xd9, 0x01])) # call [0x1d988a8] (GetDeviceCaps)
    init_code.extend(bytes([0x89, 0xc7]))                         # mov edi, eax (vrefresh)
    init_code.append(0x56)                                        # push esi
    init_code.extend(bytes([0x6a, 0x00]))                         # push 0
    init_code.extend(bytes([0xff, 0x15, 0xd8, 0x8b, 0xd9, 0x01])) # call [0x1d98bd8] (ReleaseDC)

    init_code.extend(bytes([0x83, 0xff, 0x1e]))                   # cmp edi, 30
    loc_jl_default = len(init_code); init_code.extend(bytes([0x7c, 0x00]))
    init_code.extend(bytes([0x81, 0xff, 0xf4, 0x01, 0x00, 0x00])) # cmp edi, 500
    loc_jg_default = len(init_code); init_code.extend(bytes([0x7f, 0x00]))
    loc_jmp_save_vr = len(init_code); init_code.extend(bytes([0xeb, 0x00]))
    loc_default_120 = len(init_code)
    init_code.extend(bytes([0xbf, 0x78, 0x00, 0x00, 0x00]))       # mov edi, 120
    loc_save_vr = len(init_code)
    init_code.extend(bytes([0x89, 0x3d]))
    init_code.extend(struct.pack('<I', vrefresh_va))              # mov [vrefresh_va], edi
    init_code.extend(bytes([0x89, 0x3d, 0x0c, 0x00, 0xdd, 0x01])) # mov [0x01dd000c], edi (g_dwMaxRenderFPS)

    # Compute legacy interval = 1000 / edi into [0x01dd0010]
    init_code.extend(bytes([0xb8, 0xe8, 0x03, 0x00, 0x00]))       # mov eax, 1000
    init_code.append(0x99)                                        # cdq
    init_code.extend(bytes([0xf7, 0xff]))                         # idiv edi
    init_code.extend(bytes([0xa3, 0x10, 0x00, 0xdd, 0x01]))       # mov [0x01dd0010], eax

    # call InitQpcTiming (ebx = hKernel32)
    init_code.append(0xe8)
    init_code.extend(rel32(init_va + len(init_code) - 1, init_qpc_va))

    init_code.extend(bytes([0xc7, 0x05, 0x00, 0x00, 0xdd, 0x01, 0x01, 0x00, 0x00, 0x00])) # mov [0x01dd0000], 1
    init_code.append(0x5d) # pop ebp
    init_code.append(0x5f) # pop edi
    init_code.append(0x5e) # pop esi
    init_code.append(0x5b) # pop ebx
    init_code.append(0xc3) # ret
    assert init_va + len(init_code) <= fc_va, f"InitConfig overflow: 0x{init_va + len(init_code):x}"

    # Fix relative branch offsets in InitConfig
    init_code[loc_jl_default + 1] = (loc_default_120 - (loc_jl_default + 2)) & 0xff
    init_code[loc_jg_default + 1] = (loc_default_120 - (loc_jg_default + 2)) & 0xff
    init_code[loc_jmp_save_vr + 1] = (loc_save_vr - (loc_jmp_save_vr + 2)) & 0xff

    write_data(init_va, bytes(init_code))

    # -------------------------------------------------------------
    # 4. FlowController procedure at fc_va (0x01dd0300) -- 64-bit QPC 30.0 Hz logic pacing
    # -------------------------------------------------------------
    fc_code = bytearray()

    # 1. cmp [0x01dd0000], 0 (g_dwInitialized)
    fc_code.extend(bytes([0x83, 0x3d, 0x00, 0x00, 0xdd, 0x01, 0x00]))
    loc_fc_jne_init = len(fc_code); fc_code.extend(bytes([0x75, 0x00]))
    fc_code.append(0xe8); fc_code.extend(rel32(fc_va + len(fc_code) - 1, init_va))
    loc_fc_init = len(fc_code)
    fc_code[loc_fc_jne_init + 1] = (loc_fc_init - (loc_fc_jne_init + 2)) & 0xff

    # 1b. Latch 64-bit QPC timestamp into EDI:ESI
    fc_code.append(0xe8); fc_code.extend(rel32(fc_va + len(fc_code) - 1, get_qpc_va))
    fc_code.extend(bytes([0x89, 0xc6, 0x89, 0xd7])) # mov esi, eax; mov edi, edx

    # Initialize QPC targets once if g_dwTimerInited == 0
    fc_code.extend(bytes([0x83, 0x3d, 0x1c, 0x00, 0xdd, 0x01, 0x00]))
    loc_fc_jne_timer = len(fc_code); fc_code.extend(bytes([0x75, 0x00]))
    fc_code.extend(bytes([0xc7, 0x05, 0x1c, 0x00, 0xdd, 0x01, 0x01, 0x00, 0x00, 0x00]))
    for t_va in (next_logic_qpc_va, next_render_qpc_va):
        fc_code.extend(bytes([0x89, 0x35])); fc_code.extend(struct.pack('<I', t_va))
        fc_code.extend(bytes([0x89, 0x3d])); fc_code.extend(struct.pack('<I', t_va + 4))
    loc_fc_timer_ok = len(fc_code)
    fc_code[loc_fc_jne_timer + 1] = (loc_fc_timer_ok - (loc_fc_jne_timer + 2)) & 0xff

    # 2. Logic check: signed64(qpc - next_logic_qpc) >= 0
    fc_code.extend(bytes([0x89, 0xf0, 0x89, 0xfa])) # mov eax, esi; mov edx, edi
    fc_code.extend(bytes([0x2b, 0x05])); fc_code.extend(struct.pack('<I', next_logic_qpc_va))
    fc_code.extend(bytes([0x1b, 0x15])); fc_code.extend(struct.pack('<I', next_logic_qpc_va + 4))
    loc_fc_jl_skip_logic = len(fc_code); fc_code.extend(bytes([0x0f, 0x8c, 0x00, 0x00, 0x00, 0x00]))

    # Consecutive catchup limit [eng+0x4c] <= 10
    fc_code.extend(bytes([0xa1, 0xb0, 0x63, 0x76, 0x00]))       # mov eax, [0x7663b0]
    fc_code.extend(bytes([0x83, 0x78, 0x4c, 0x0a]))             # cmp dword ptr [eax + 0x4c], 10
    loc_fc_jg_skip_logic = len(fc_code); fc_code.extend(bytes([0x0f, 0x8f, 0x00, 0x00, 0x00, 0x00]))

    # Lag spike reset check: (qpc - next_logic) > logic_lag_qpc
    fc_code.extend(bytes([0x89, 0xf0, 0x89, 0xfa]))
    fc_code.extend(bytes([0x2b, 0x05])); fc_code.extend(struct.pack('<I', next_logic_qpc_va))
    fc_code.extend(bytes([0x1b, 0x15])); fc_code.extend(struct.pack('<I', next_logic_qpc_va + 4))
    fc_code.extend(bytes([0x2b, 0x05])); fc_code.extend(struct.pack('<I', logic_lag_qpc_va))
    fc_code.extend(bytes([0x1b, 0x15])); fc_code.extend(struct.pack('<I', logic_lag_qpc_va + 4))
    loc_fc_jle_time_ok = len(fc_code); fc_code.extend(bytes([0x7e, 0x00]))
    fc_code.extend(bytes([0x89, 0x35])); fc_code.extend(struct.pack('<I', next_logic_qpc_va))
    fc_code.extend(bytes([0x89, 0x3d])); fc_code.extend(struct.pack('<I', next_logic_qpc_va + 4))

    loc_fc_time_ok = len(fc_code)
    fc_code[loc_fc_jle_time_ok + 1] = (loc_fc_time_ok - (loc_fc_jle_time_ok + 2)) & 0xff

    # Advance g_qwNextLogicQpc += g_qwLogicQpcStep
    fc_code.append(0xa1); fc_code.extend(struct.pack('<I', logic_step_qpc_va))
    fc_code.extend(bytes([0x8b, 0x15])); fc_code.extend(struct.pack('<I', logic_step_qpc_va + 4))
    fc_code.extend(bytes([0x01, 0x05])); fc_code.extend(struct.pack('<I', next_logic_qpc_va))
    fc_code.extend(bytes([0x11, 0x15])); fc_code.extend(struct.pack('<I', next_logic_qpc_va + 4))

    fc_code.extend(bytes([0x31, 0xdb]))                         # xor ebx, ebx
    fc_code.extend(bytes([0xa1, 0xb0, 0x63, 0x76, 0x00]))       # mov eax, [0x7663b0]
    fc_code.extend(bytes([0x8b, 0x78, 0x40]))                   # mov edi, [eax + 0x40]
    fc_code.append(0xe9); fc_code.extend(rel32(fc_va + len(fc_code) - 1, 0x0040301c))

    loc_fc_skip_logic = len(fc_code)
    struct.pack_into('<i', fc_code, loc_fc_jl_skip_logic + 2, loc_fc_skip_logic - (loc_fc_jl_skip_logic + 6))
    struct.pack_into('<i', fc_code, loc_fc_jg_skip_logic + 2, loc_fc_skip_logic - (loc_fc_jg_skip_logic + 6))
    fc_code.append(0xe9); fc_code.extend(rel32(fc_va + len(fc_code) - 1, cr_va))
    assert fc_va + len(fc_code) <= auh_va, f"FlowController overflow: 0x{fc_va + len(fc_code):x}"

    write_data(fc_va, bytes(fc_code))

    # -------------------------------------------------------------
    # 5. AfterUpdateHook at auh_va (0x01dd0400)
    #    Catch up overdue logic ticks on QPC before rendering
    # -------------------------------------------------------------
    auh_code = bytearray()
    auh_code.append(0xe8); auh_code.extend(rel32(auh_va + len(auh_code) - 1, get_qpc_va))
    auh_code.extend(bytes([0x2b, 0x05])); auh_code.extend(struct.pack('<I', next_logic_qpc_va))
    auh_code.extend(bytes([0x1b, 0x15])); auh_code.extend(struct.pack('<I', next_logic_qpc_va + 4))
    loc_auh_jl_cr = len(auh_code); auh_code.extend(bytes([0x7c, 0x00]))
    auh_code.extend(bytes([0xa1, 0xb0, 0x63, 0x76, 0x00]))      # mov eax, [0x007663b0]
    auh_code.extend(bytes([0x83, 0x78, 0x4c, 0x0a]))            # cmp dword ptr [eax + 0x4c], 10
    loc_auh_jg_cr = len(auh_code); auh_code.extend(bytes([0x7f, 0x00]))
    auh_code.extend(bytes([0x31, 0xdb]))                        # xor ebx, ebx
    auh_code.append(0xe9); auh_code.extend(rel32(auh_va + len(auh_code) - 1, 0x00403359))
    loc_auh_cr = len(auh_code)
    auh_code[loc_auh_jl_cr + 1] = (loc_auh_cr - (loc_auh_jl_cr + 2)) & 0xff
    auh_code[loc_auh_jg_cr + 1] = (loc_auh_cr - (loc_auh_jg_cr + 2)) & 0xff
    auh_code.append(0xe9); auh_code.extend(rel32(auh_va + len(auh_code) - 1, cr_va))
    assert auh_va + len(auh_code) <= cr_va, f"AfterUpdateHook overflow: 0x{auh_va + len(auh_code):x}"
    write_data(auh_va, bytes(auh_code))

    # -------------------------------------------------------------
    # 6. CheckRender procedure at cr_va (0x01dd0450)
    #    Sub-microsecond QPC render gate + cooperative Sleep(1) yield when >3ms away
    # -------------------------------------------------------------
    cr_code = bytearray()

    # Check if g_qwRenderQpcStep == 0 (uncapped)
    cr_code.append(0xa1); cr_code.extend(struct.pack('<I', render_step_qpc_va))
    cr_code.extend(bytes([0x0b, 0x05])); cr_code.extend(struct.pack('<I', render_step_qpc_va + 4))
    loc_cr_jz_do_draw = len(cr_code); cr_code.extend(bytes([0x0f, 0x84, 0x00, 0x00, 0x00, 0x00]))

    # Call GetQpc64 -> EDI:ESI
    cr_code.append(0xe8); cr_code.extend(rel32(cr_va + len(cr_code) - 1, get_qpc_va))
    cr_code.extend(bytes([0x89, 0xc6, 0x89, 0xd7])) # mov esi, eax; mov edi, edx

    # Capped check: signed64(qpc - next_render_qpc) >= 0
    cr_code.extend(bytes([0x2b, 0x05])); cr_code.extend(struct.pack('<I', next_render_qpc_va))
    cr_code.extend(bytes([0x1b, 0x15])); cr_code.extend(struct.pack('<I', next_render_qpc_va + 4))
    loc_cr_jl_skip_draw = len(cr_code); cr_code.extend(bytes([0x0f, 0x8c, 0x00, 0x00, 0x00, 0x00]))

    # Advance next_render_qpc += render_step_qpc
    cr_code.append(0xa1); cr_code.extend(struct.pack('<I', render_step_qpc_va))
    cr_code.extend(bytes([0x8b, 0x15])); cr_code.extend(struct.pack('<I', render_step_qpc_va + 4))
    cr_code.extend(bytes([0x01, 0x05])); cr_code.extend(struct.pack('<I', next_render_qpc_va))
    cr_code.extend(bytes([0x11, 0x15])); cr_code.extend(struct.pack('<I', next_render_qpc_va + 4))

    # Clamp behind (>100ms): next_render_qpc = qpc + render_step_qpc (avoids catchup double-frame)
    cr_code.extend(bytes([0x89, 0xf0, 0x89, 0xfa]))
    cr_code.extend(bytes([0x2b, 0x05])); cr_code.extend(struct.pack('<I', next_render_qpc_va))
    cr_code.extend(bytes([0x1b, 0x15])); cr_code.extend(struct.pack('<I', next_render_qpc_va + 4))
    cr_code.extend(bytes([0x2b, 0x05])); cr_code.extend(struct.pack('<I', render_lag_qpc_va))
    cr_code.extend(bytes([0x1b, 0x15])); cr_code.extend(struct.pack('<I', render_lag_qpc_va + 4))
    loc_cr_jle_do_draw2 = len(cr_code); cr_code.extend(bytes([0x7e, 0x00]))
    cr_code.extend(bytes([0x89, 0xf0, 0x89, 0xfa]))
    cr_code.extend(bytes([0x03, 0x05])); cr_code.extend(struct.pack('<I', render_step_qpc_va))
    cr_code.extend(bytes([0x13, 0x15])); cr_code.extend(struct.pack('<I', render_step_qpc_va + 4))
    cr_code.extend(bytes([0x89, 0x05])); cr_code.extend(struct.pack('<I', next_render_qpc_va))
    cr_code.extend(bytes([0x89, 0x15])); cr_code.extend(struct.pack('<I', next_render_qpc_va + 4))

    # .do_draw:
    loc_cr_do_draw = len(cr_code)
    struct.pack_into('<i', cr_code, loc_cr_jz_do_draw + 2, loc_cr_do_draw - (loc_cr_jz_do_draw + 6))
    cr_code[loc_cr_jle_do_draw2 + 1] = (loc_cr_do_draw - (loc_cr_jle_do_draw2 + 2)) & 0xff

    cr_code.extend(bytes([0x31, 0xdb]))                         # xor ebx, ebx
    cr_code.extend(bytes([0xa1, 0xb0, 0x63, 0x76, 0x00]))       # mov eax, [0x7663b0]
    cr_code.append(0xe9); cr_code.extend(rel32(cr_va + len(cr_code) - 1, 0x0040314b))

    # .skip_draw: yield Sleep(1) when both render and logic deadlines are >3ms in the future
    loc_cr_skip_draw = len(cr_code)
    struct.pack_into('<i', cr_code, loc_cr_jl_skip_draw + 2, loc_cr_skip_draw - (loc_cr_jl_skip_draw + 6))

    cr_code.append(0xa1); cr_code.extend(struct.pack('<I', next_render_qpc_va))
    cr_code.extend(bytes([0x8b, 0x15])); cr_code.extend(struct.pack('<I', next_render_qpc_va + 4))
    cr_code.extend(bytes([0x29, 0xf0, 0x19, 0xfa]))             # sub eax, esi; sbb edx, edi
    cr_code.extend(bytes([0x2b, 0x05])); cr_code.extend(struct.pack('<I', sleep_thresh_va))
    cr_code.extend(bytes([0x1b, 0x15])); cr_code.extend(struct.pack('<I', sleep_thresh_va + 4))
    loc_cr_jle_nosleep1 = len(cr_code); cr_code.extend(bytes([0x7e, 0x00]))

    cr_code.append(0xa1); cr_code.extend(struct.pack('<I', next_logic_qpc_va))
    cr_code.extend(bytes([0x8b, 0x15])); cr_code.extend(struct.pack('<I', next_logic_qpc_va + 4))
    cr_code.extend(bytes([0x29, 0xf0, 0x19, 0xfa]))             # sub eax, esi; sbb edx, edi
    cr_code.extend(bytes([0x2b, 0x05])); cr_code.extend(struct.pack('<I', sleep_thresh_va))
    cr_code.extend(bytes([0x1b, 0x15])); cr_code.extend(struct.pack('<I', sleep_thresh_va + 4))
    loc_cr_jle_nosleep2 = len(cr_code); cr_code.extend(bytes([0x7e, 0x00]))

    cr_code.extend(bytes([0x6a, 0x01, 0xff, 0x15, 0xe8, 0x89, 0xd9, 0x01])) # push 1; call [Sleep]

    loc_cr_nosleep = len(cr_code)
    cr_code[loc_cr_jle_nosleep1 + 1] = (loc_cr_nosleep - (loc_cr_jle_nosleep1 + 2)) & 0xff
    cr_code[loc_cr_jle_nosleep2 + 1] = (loc_cr_nosleep - (loc_cr_jle_nosleep2 + 2)) & 0xff

    cr_code.extend(bytes([0xa1, 0xb0, 0x63, 0x76, 0x00]))       # mov eax, [0x7663b0]
    cr_code.extend(bytes([0x31, 0xdb]))                         # xor ebx, ebx
    cr_code.append(0xe9); cr_code.extend(rel32(cr_va + len(cr_code) - 1, 0x0040335e))
    assert cr_va + len(cr_code) <= rft_va, f"CheckRender overflow: 0x{cr_va + len(cr_code):x}"

    write_data(cr_va, bytes(cr_code))

    # -------------------------------------------------------------
    # 7. Hook_ResetFrameTimer at rft_va (0x01dd0550)
    # -------------------------------------------------------------
    rft_code = bytearray()
    rft_code.append(0xe8); rft_code.extend(rel32(rft_va + len(rft_code) - 1, get_qpc_va))
    for t_va in (next_logic_qpc_va, next_render_qpc_va):
        rft_code.append(0xa3); rft_code.extend(struct.pack('<I', t_va))
        rft_code.extend(bytes([0x89, 0x15])); rft_code.extend(struct.pack('<I', t_va + 4))
    # call 0x4b5ed0 (put ms into eax for [ecx + 0x3c] = eax)
    rft_code.append(0xe8); rft_code.extend(rel32(rft_va + len(rft_code) - 1, 0x004b5ed0))
    # mov dword ptr [0x01dd0080], 0xffffffff (reset g_dwLastPickupTickFrame)
    rft_code.extend(bytes([0xc7, 0x05, 0x80, 0x00, 0xdd, 0x01, 0xff, 0xff, 0xff, 0xff]))
    # mov ecx, [0x7663b0]
    rft_code.extend(bytes([0x8b, 0x0d, 0xb0, 0x63, 0x76, 0x00]))
    # jmp 0x004035fb (resume at mov [ecx + 0x3c], eax)
    rft_code.append(0xe9); rft_code.extend(rel32(rft_va + len(rft_code) - 1, 0x004035fb))
    assert rft_va + len(rft_code) <= pi_va, f"ResetFrameTimer overflow: 0x{rft_va + len(rft_code):x}"
    write_data(rft_va, bytes(rft_code))

    # -------------------------------------------------------------
    # 8. Hook_PresentationInterval at pi_va (0x01dd0600)
    # -------------------------------------------------------------
    pi_code = bytearray()
    # Ensure InitConfig has run so g_dwMaxRenderFPS and g_dwVRefresh are populated before CreateDevice
    pi_code.extend(bytes([0x83, 0x3d, 0x00, 0x00, 0xdd, 0x01, 0x00])) # cmp dword ptr [0x01dd0000], 0
    loc_pi_jne_inited = len(pi_code); pi_code.extend(bytes([0x75, 0x00]))
    pi_code.append(0x50)                                              # push eax
    pi_code.append(0xe8); pi_code.extend(rel32(pi_va + len(pi_code) - 1, init_va))
    pi_code.append(0x58)                                              # pop eax

    loc_pi_inited = len(pi_code)
    pi_code[loc_pi_jne_inited + 1] = (loc_pi_inited - (loc_pi_jne_inited + 2)) & 0xff

    # cmp dword ptr [0x01dd000c], 0 (g_dwMaxRenderFPS <= 0 or > vrefresh -> IMMEDIATE fullscreen)
    pi_code.extend(bytes([0x8b, 0x0d, 0x0c, 0x00, 0xdd, 0x01]))       # mov ecx, [g_dwMaxRenderFPS]
    pi_code.extend(bytes([0x85, 0xc9]))
    loc_pi_jle_imm = len(pi_code); pi_code.extend(bytes([0x7e, 0x00]))
    pi_code.extend(bytes([0x3b, 0x0d])); pi_code.extend(struct.pack('<I', vrefresh_va))
    loc_pi_jle_store = len(pi_code); pi_code.extend(bytes([0x7e, 0x00])) # jle .store (keep eax)

    # .set_immediate: use IMMEDIATE only when fullscreen ([0x1cc58dc] == 0), else 0
    loc_pi_imm = len(pi_code)
    pi_code[loc_pi_jle_imm + 1] = (loc_pi_imm - (loc_pi_jle_imm + 2)) & 0xff
    pi_code.extend(bytes([0x83, 0x3d, 0xdc, 0x58, 0xcc, 0x01, 0x00])) # cmp dword ptr [0x01cc58dc], 0
    loc_pi_jnz_win = len(pi_code); pi_code.extend(bytes([0x75, 0x00]))
    pi_code.append(0xb8); pi_code.extend(struct.pack('<I', 0x80000000)) # mov eax, D3DPRESENT_INTERVAL_IMMEDIATE
    loc_pi_jmp_store = len(pi_code); pi_code.extend(bytes([0xeb, 0x00]))
    loc_pi_win = len(pi_code)
    pi_code[loc_pi_jnz_win + 1] = (loc_pi_win - (loc_pi_jnz_win + 2)) & 0xff
    pi_code.extend(bytes([0x31, 0xc0]))                               # xor eax, eax

    # .store: mov [0x01cc58f0], eax; jmp 0x004bc056
    loc_pi_store = len(pi_code)
    pi_code[loc_pi_jle_store + 1] = (loc_pi_store - (loc_pi_jle_store + 2)) & 0xff
    pi_code[loc_pi_jmp_store + 1] = (loc_pi_store - (loc_pi_jmp_store + 2)) & 0xff
    pi_code.extend(bytes([0xa3, 0xf0, 0x58, 0xcc, 0x01]))             # mov [0x01cc58f0], eax
    pi_code.append(0xe9); pi_code.extend(rel32(pi_va + len(pi_code) - 1, 0x004bc056))
    assert pi_va + len(pi_code) <= 0x01dd0650, f"PresentationInterval overflow: 0x{pi_va + len(pi_code):x}"
    write_data(pi_va, bytes(pi_code))

    # -------------------------------------------------------------
    # 8b. Hook_DisplayShutdown at ds_va (0x01dd0650)
    # -------------------------------------------------------------
    ds_va = 0x01dd0650
    ds_code = bytearray()
    ds_code.extend(bytes([0xa0, 0xc1, 0x0f, 0x84, 0x00])) # mov al, [0x00840fc1]
    ds_code.extend(bytes([0x83, 0xec, 0x08]))             # sub esp, 8
    ds_code.extend(bytes([0x84, 0xc0]))                   # test al, al
    ds_code.extend(bytes([0x74, 0x0c]))                   # je .skip_close (+12)
    ds_code.extend(bytes([0x6a, 0x00]))                   # push 0
    ds_code.append(0xe8)
    ds_code.extend(rel32(ds_va + len(ds_code) - 1, 0x004ba870))
    ds_code.extend(bytes([0x83, 0xc4, 0x04]))             # add esp, 4
    ds_code.extend(bytes([0xeb, 0x05]))                   # jmp .done_close (+5)
    # .skip_close: only free D3D MemPool (0x1271e74) & buffers if dispOpen == 0
    ds_code.append(0xe8)
    ds_code.extend(rel32(ds_va + len(ds_code) - 1, 0x005c4ae0))
    # .done_close:
    ds_code.append(0xe9)
    ds_code.extend(rel32(ds_va + len(ds_code) - 1, 0x004ba766))
    write_data(ds_va, bytes(ds_code))

    # -------------------------------------------------------------
    # 8d. Hook_AnimSlots at anim_va (0x01dd0700)
    #     Expand HumanAnim AnimatedInfo table from 3 slots (0x1cb7680)
    #     to 32 slots (32 * 0x808 = 0x10100 bytes via VirtualAlloc)
    #     and scan for exact key match before empty slot.
    # -------------------------------------------------------------
    anim_va = 0x01dd0700
    anim_code = bytearray()
    anim_code.append(0x56)                                      # push esi
    anim_code.append(0x57)                                      # push edi
    anim_code.extend(bytes([0x8b, 0x74, 0x24, 0x0c]))           # mov esi, [esp + 0x0c] (key)
    anim_code.extend(bytes([0xa1, 0x78, 0x00, 0xdd, 0x01]))     # mov eax, [0x01dd0078] (g_pAnimSlots)
    anim_code.extend(bytes([0x85, 0xc0]))                       # test eax, eax
    loc_anim_jne_ready = len(anim_code)
    anim_code.extend(bytes([0x75, 0x00]))                       # jne .ready

    # VirtualAlloc(NULL, 0x10100, MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE)
    anim_code.extend(bytes([0x6a, 0x04]))                       # push 4
    anim_code.extend(bytes([0x68, 0x00, 0x30, 0x00, 0x00]))     # push 0x3000
    anim_code.extend(bytes([0x68, 0x00, 0x01, 0x01, 0x00]))     # push 0x10100
    anim_code.extend(bytes([0x6a, 0x00]))                       # push 0
    anim_code.extend(bytes([0xff, 0x15, 0x9c, 0x89, 0xd9, 0x01])) # call [0x01d9899c] (VirtualAlloc)
    anim_code.extend(bytes([0xa3, 0x78, 0x00, 0xdd, 0x01]))     # mov [0x01dd0078], eax

    # .ready:
    loc_anim_ready = len(anim_code)
    anim_code[loc_anim_jne_ready + 1] = (loc_anim_ready - (loc_anim_jne_ready + 2)) & 0xff

    # Pass 1: find existing slot matching key (esi)
    anim_code.extend(bytes([0x89, 0xc7]))                       # mov edi, eax
    anim_code.extend(bytes([0xb9, 0x20, 0x00, 0x00, 0x00]))     # mov ecx, 32
    loc_anim_loop1 = len(anim_code)
    anim_code.extend(bytes([0x39, 0x37]))                       # cmp [edi], esi
    loc_anim_je_found1 = len(anim_code)
    anim_code.extend(bytes([0x74, 0x00]))                       # je .found
    anim_code.extend(bytes([0x81, 0xc7, 0x08, 0x08, 0x00, 0x00])) # add edi, 0x808
    anim_code.append(0x49)                                      # dec ecx
    loc_anim_jnz_loop1 = len(anim_code)
    anim_code.extend(bytes([0x75, (loc_anim_loop1 - (loc_anim_jnz_loop1 + 2)) & 0xff]))

    # Pass 2: find first free slot ([edi] == 0)
    anim_code.extend(bytes([0x89, 0xc7]))                       # mov edi, eax
    anim_code.extend(bytes([0xb9, 0x20, 0x00, 0x00, 0x00]))     # mov ecx, 32
    loc_anim_loop2 = len(anim_code)
    anim_code.extend(bytes([0x83, 0x3f, 0x00]))                 # cmp dword ptr [edi], 0
    loc_anim_je_found2 = len(anim_code)
    anim_code.extend(bytes([0x74, 0x00]))                       # je .found
    anim_code.extend(bytes([0x81, 0xc7, 0x08, 0x08, 0x00, 0x00])) # add edi, 0x808
    anim_code.append(0x49)                                      # dec ecx
    loc_anim_jnz_loop2 = len(anim_code)
    anim_code.extend(bytes([0x75, (loc_anim_loop2 - (loc_anim_jnz_loop2 + 2)) & 0xff]))

    # Out of slots: pop edi, pop esi? No, original 0x4b4053 expects 1 pushed reg (esi) on stack; restore stack & jmp 0x4b4053
    anim_code.append(0x5f)                                      # pop edi
    anim_code.append(0xe9)
    anim_code.extend(rel32(anim_va + len(anim_code) - 1, 0x004b4053))

    # .found:
    loc_anim_found = len(anim_code)
    anim_code[loc_anim_je_found1 + 1] = (loc_anim_found - (loc_anim_je_found1 + 2)) & 0xff
    anim_code[loc_anim_je_found2 + 1] = (loc_anim_found - (loc_anim_je_found2 + 2)) & 0xff
    anim_code.extend(bytes([0x89, 0xf8]))                       # mov eax, edi
    anim_code.append(0x5f)                                      # pop edi
    anim_code.append(0x5e)                                      # pop esi
    anim_code.append(0xc3)                                      # ret
    write_data(anim_va, bytes(anim_code))

    # -------------------------------------------------------------
    # 8e. Hook_CreateDeviceRetry at cdr_va (0x01dd0780)
    #     Hooked at 0x004bc0a5: if CreateDevice failed (e.g. D3DERR_NOTAVAILABLE
    #     after SetFullscreenState(FALSE)), sleep 100ms, reset PresentationInterval=0,
    #     and retry CreateDevice once.
    # -------------------------------------------------------------
    cdr_va = 0x01dd0780
    cdr_code = bytearray()
    cdr_code.extend(bytes([0x85, 0xc0]))                        # test eax, eax
    loc_cdr_jz_done = len(cdr_code)
    cdr_code.extend(bytes([0x74, 0x00]))                        # jz .done
    cdr_code.extend(bytes([0x83, 0x3d, 0x7c, 0x00, 0xdd, 0x01, 0x00])) # cmp dword ptr [0x01dd007c], 0
    loc_cdr_jnz_done = len(cdr_code)
    cdr_code.extend(bytes([0x75, 0x00]))                        # jne .done
    cdr_code.extend(bytes([0xc7, 0x05, 0x7c, 0x00, 0xdd, 0x01, 0x01, 0x00, 0x00, 0x00])) # mov [0x01dd007c], 1
    cdr_code.extend(bytes([0xc7, 0x05, 0xf0, 0x58, 0xcc, 0x01, 0x00, 0x00, 0x00, 0x00])) # mov [0x01cc58f0], 0
    cdr_code.extend(bytes([0x6a, 0x64]))                        # push 100
    cdr_code.extend(bytes([0xff, 0x15, 0xe8, 0x89, 0xd9, 0x01])) # call [0x01d989e8] (Sleep)
    cdr_code.extend(bytes([0x68, 0xd8, 0x0f, 0x84, 0x00]))     # push 0x00840fd8
    cdr_code.extend(bytes([0x68, 0xc0, 0x58, 0xcc, 0x01]))     # push 0x01cc58c0
    cdr_code.extend(bytes([0x8b, 0x15, 0xc8, 0x58, 0xcc, 0x01])) # mov edx, [0x01cc58c8]
    cdr_code.extend(bytes([0x31, 0xdb]))                        # xor ebx, ebx
    cdr_code.append(0xe9)
    cdr_code.extend(rel32(cdr_va + len(cdr_code) - 1, 0x004bc056))
    # .done:
    loc_cdr_done = len(cdr_code)
    cdr_code[loc_cdr_jz_done + 1] = (loc_cdr_done - (loc_cdr_jz_done + 2)) & 0xff
    cdr_code[loc_cdr_jnz_done + 1] = (loc_cdr_done - (loc_cdr_jnz_done + 2)) & 0xff
    cdr_code.extend(bytes([0xc7, 0x05, 0x7c, 0x00, 0xdd, 0x01, 0x00, 0x00, 0x00, 0x00])) # mov [0x01dd007c], 0
    cdr_code.extend(bytes([0x5e, 0x5d, 0x5b, 0xc3]))            # pop esi; pop ebp; pop ebx; ret
    write_data(cdr_va, bytes(cdr_code))

    # -------------------------------------------------------------
    # 8c. Hook_MenuIdle at mi_va (0x01dd0680)
    #     Gate MenuManager idle frame counter [0x00771d5c] on logic update ([eax+0x50] != 0)
    # -------------------------------------------------------------
    mi_va = 0x01dd0680
    mi_code = bytearray()
    mi_code.extend(bytes([0xa1, 0xb0, 0x63, 0x76, 0x00]))       # mov eax, [0x007663b0]
    mi_code.extend(bytes([0x80, 0x78, 0x50, 0x00]))             # cmp byte ptr [eax + 0x50], 0
    loc_mi_je_skip = len(mi_code)
    mi_code.extend(bytes([0x74, 0x00]))                         # je .skip_idle
    mi_code.extend(bytes([0xff, 0x05, 0x5c, 0x1d, 0x77, 0x00])) # inc dword ptr [0x00771d5c]
    loc_mi_skip = len(mi_code)
    mi_code[loc_mi_je_skip + 1] = (loc_mi_skip - (loc_mi_je_skip + 2)) & 0xff
    mi_code.append(0xe9)
    mi_code.extend(rel32(mi_va + len(mi_code) - 1, 0x004148bd))
    write_data(mi_va, bytes(mi_code))

    # -------------------------------------------------------------
    # 9. Install hooks into .text
    # -------------------------------------------------------------
    # Hook at 0x402fcb: jmp FlowController (fc_va) + NOPs up to 0x40301c
    hook_402fcb = bytes([0xe9]) + rel32(0x00402fcb, fc_va)
    off_402fcb = va_to_file_offset(0x00402fcb)
    exe[off_402fcb:off_402fcb+5] = hook_402fcb
    # NOP fill until 0x40301c
    for i in range(off_402fcb + 5, va_to_file_offset(0x0040301c)):
        exe[i] = 0x90

    # Hook at 0x40313d: jmp AfterLogicHook (auh_va -> CheckRender)
    hook_40313d = bytes([0xe9]) + rel32(0x0040313d, auh_va)
    off_40313d = va_to_file_offset(0x0040313d)
    exe[off_40313d:off_40313d+5] = hook_40313d

    # Hook at 0x4035f0: jmp Hook_ResetFrameTimer (rft_va)
    hook_4035f0 = bytes([0xe9]) + rel32(0x004035f0, rft_va)
    off_4035f0 = va_to_file_offset(0x004035f0)
    exe[off_4035f0:off_4035f0+5] = hook_4035f0
    # NOP until 0x4035fb (original call 0x4b5ed0 [5 bytes] + mov ecx, [0x7663b0] [6 bytes] = 11 bytes)
    for i in range(off_4035f0 + 5, off_4035f0 + 11):
        exe[i] = 0x90

    # Hook at 0x4bc051: jmp Hook_PresentationInterval (pi_va)
    hook_4bc051 = bytes([0xe9]) + rel32(0x004bc051, pi_va)
    off_4bc051 = va_to_file_offset(0x004bc051)
    exe[off_4bc051:off_4bc051+5] = hook_4bc051

    # Hook at 0x4ba750: jmp Hook_DisplayShutdown (ds_va) + NOPs up to 0x4ba766
    hook_4ba750 = bytes([0xe9]) + rel32(0x004ba750, ds_va)
    off_4ba750 = va_to_file_offset(0x004ba750)
    exe[off_4ba750:off_4ba750+5] = hook_4ba750
    for i in range(off_4ba750 + 5, va_to_file_offset(0x004ba766)):
        exe[i] = 0x90

    # Note: Hook_MenuIdle at 0x4148ab is no longer needed because 0x414790 runs in Logic (0x40301c) at 30 Hz.

    # Hook at 0x4b4030: jmp Hook_AnimSlots (anim_va)
    hook_4b4030 = bytes([0xe9]) + rel32(0x004b4030, anim_va)
    off_4b4030 = va_to_file_offset(0x004b4030)
    exe[off_4b4030:off_4b4030+5] = hook_4b4030

    # Hook at 0x4bc0a5: jmp Hook_CreateDeviceRetry (cdr_va)
    hook_4bc0a5 = bytes([0xe9]) + rel32(0x004bc0a5, cdr_va)
    off_4bc0a5 = va_to_file_offset(0x004bc0a5)
    exe[off_4bc0a5:off_4bc0a5+5] = hook_4bc0a5

    # -------------------------------------------------------------
    # 8f. Hook_PickupHUDTick at pickup_va (0x01dd0800)
    #     Hooked at 0x004a6880: gate PickupHUD_Tick to once per logic tick
    #     ([0x007663b0]+0x40 != g_dwLastPickupTickFrame at 0x01dd0080).
    # -------------------------------------------------------------
    pickup_va = 0x01dd0800
    pickup_code = bytearray()
    pickup_code.extend(bytes([0xa1, 0xb0, 0x63, 0x76, 0x00]))         # mov eax, [0x007663b0]
    pickup_code.extend(bytes([0x85, 0xc0]))                           # test eax, eax
    loc_pk_jz_run = len(pickup_code)
    pickup_code.extend(bytes([0x74, 0x00]))                           # jz .run
    pickup_code.extend(bytes([0x8b, 0x48, 0x40]))                     # mov ecx, [eax + 0x40]
    pickup_code.extend(bytes([0x3b, 0x0d, 0x80, 0x00, 0xdd, 0x01]))   # cmp ecx, [0x01dd0080]
    loc_pk_jne_upd = len(pickup_code)
    pickup_code.extend(bytes([0x75, 0x00]))                           # jne .update
    pickup_code.append(0xc3)                                          # ret
    loc_pk_upd = len(pickup_code)
    pickup_code[loc_pk_jne_upd + 1] = (loc_pk_upd - (loc_pk_jne_upd + 2)) & 0xff
    pickup_code.extend(bytes([0x89, 0x0d, 0x80, 0x00, 0xdd, 0x01]))   # mov [0x01dd0080], ecx
    loc_pk_run = len(pickup_code)
    pickup_code[loc_pk_jz_run + 1] = (loc_pk_run - (loc_pk_jz_run + 2)) & 0xff
    pickup_code.extend(bytes([0x53, 0x56, 0x8b, 0x74, 0x24, 0x0c, 0x33, 0xdb])) # push ebx; push esi; mov esi,[esp+0xc]; xor ebx,ebx
    pickup_code.append(0xe9)
    pickup_code.extend(rel32(pickup_va + len(pickup_code) - 1, 0x004a6888))
    write_data(pickup_va, bytes(pickup_code))

    # Hook at 0x004a6880: jmp pickup_va + 3 NOPs up to 0x004a6888
    off_4a6880 = va_to_file_offset(0x004a6880)
    exe[off_4a6880:off_4a6880+5] = bytes([0xe9]) + rel32(0x004a6880, pickup_va)
    exe[off_4a6880+5:off_4a6880+8] = bytes([0x90, 0x90, 0x90])

    # -------------------------------------------------------------
    # 8g. D3D8_Close D3DPOOL_DEFAULT resource release + null/zero guards
    #     - 0x004bba4e: call Hook_D3D8CloseList (d3dclose_va = 0x01dd0850)
    #     - 0x004bff30 / 0x004bfe9f: [0x9c7b94]+0x56d4 VB null-safe + zero
    #     - 0x004c2b32 / 0x004c35f2: 0xa586d8 VB array null-safe + zero
    #     - 0x005c1000 / 0x005c08ff: [0x1270654]+0x50/+0x54 VB/IB null-safe + zero
    # -------------------------------------------------------------
    d3dclose_va = 0x01dd0850
    d3dclose_code = bytearray()
    d3dclose_code.extend(bytes([0xff, 0x74, 0x24, 0x04]))             # push dword ptr [esp + 4]
    d3dclose_code.append(0xe8)
    d3dclose_code.extend(rel32(d3dclose_va + len(d3dclose_code) - 1, 0x004bbac0))
    d3dclose_code.extend(bytes([0x83, 0xc4, 0x04]))                   # add esp, 4
    d3dclose_code.append(0xe8)
    d3dclose_code.extend(rel32(d3dclose_va + len(d3dclose_code) - 1, 0x004bff30))
    d3dclose_code.append(0xe8)
    d3dclose_code.extend(rel32(d3dclose_va + len(d3dclose_code) - 1, 0x004c2b20))
    d3dclose_code.append(0xe8)
    d3dclose_code.extend(rel32(d3dclose_va + len(d3dclose_code) - 1, 0x005c1000))
    d3dclose_code.append(0xc3)                                        # ret
    write_data(d3dclose_va, bytes(d3dclose_code))

    off_4bba4e = va_to_file_offset(0x004bba4e)
    exe[off_4bba4e:off_4bba4e+5] = bytes([0xe8]) + rel32(0x004bba4e, d3dclose_va)

    def build_null_safe_release(cave_va, load_eax_bytes, clear_mem_bytes, ret_va=None):
        code = bytearray()
        code.extend(load_eax_bytes)
        code.extend(bytes([0x85, 0xc0]))                              # test eax, eax
        loc_jz = len(code)
        code.extend(bytes([0x74, 0x00]))                              # jz .skip
        code.extend(clear_mem_bytes)
        code.extend(bytes([0x8b, 0x08]))                              # mov ecx, [eax]
        code.append(0x50)                                             # push eax
        code.extend(bytes([0xff, 0x51, 0x08]))                        # call [ecx + 8]
        loc_skip = len(code)
        code[loc_jz + 1] = (loc_skip - (loc_jz + 2)) & 0xff
        if ret_va is None:
            code.append(0xc3)
        else:
            code.append(0xe9)
            code.extend(rel32(cave_va + len(code) - 1, ret_va))
        write_data(cave_va, bytes(code))
        return code

    # 0x004bff30: [0x9c7b94]+0x56d4 ResetPre
    c4bff30_va = 0x01dd0880
    c4bff30 = bytearray()
    c4bff30.extend(bytes([0x8b, 0x15, 0x94, 0x7b, 0x9c, 0x00]))       # mov edx, [0x009c7b94]
    c4bff30.extend(bytes([0x85, 0xd2]))                               # test edx, edx
    loc_4bff30_jz1 = len(c4bff30)
    c4bff30.extend(bytes([0x74, 0x00]))                               # jz .done
    c4bff30.extend(bytes([0x8b, 0x82, 0xd4, 0x56, 0x00, 0x00]))       # mov eax, [edx + 0x56d4]
    c4bff30.extend(bytes([0x85, 0xc0]))                               # test eax, eax
    loc_4bff30_jz2 = len(c4bff30)
    c4bff30.extend(bytes([0x74, 0x00]))                               # jz .done
    c4bff30.extend(bytes([0xc7, 0x82, 0xd4, 0x56, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])) # mov dword ptr [edx + 0x56d4], 0
    c4bff30.extend(bytes([0x8b, 0x08]))                               # mov ecx, [eax]
    c4bff30.append(0x50)                                              # push eax
    c4bff30.extend(bytes([0xff, 0x51, 0x08]))                         # call [ecx + 8]
    loc_4bff30_done = len(c4bff30)
    c4bff30[loc_4bff30_jz1 + 1] = (loc_4bff30_done - (loc_4bff30_jz1 + 2)) & 0xff
    c4bff30[loc_4bff30_jz2 + 1] = (loc_4bff30_done - (loc_4bff30_jz2 + 2)) & 0xff
    c4bff30.append(0xc3)
    write_data(c4bff30_va, bytes(c4bff30))
    off_4bff30 = va_to_file_offset(0x004bff30)
    exe[off_4bff30:off_4bff30+5] = bytes([0xe9]) + rel32(0x004bff30, c4bff30_va)
    for i in range(off_4bff30 + 5, va_to_file_offset(0x004bff46)):
        exe[i] = 0x90

    # 0x004bfe9f..0x004bfeab (12 bytes): [esi+0x56d4] cleanup
    c4bfe9f_va = 0x01dd08b0
    c4bfe9f = build_null_safe_release(
        c4bfe9f_va,
        bytes([0x8b, 0x86, 0xd4, 0x56, 0x00, 0x00]),                  # mov eax, [esi + 0x56d4]
        bytes([0xc7, 0x86, 0xd4, 0x56, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]), # mov dword ptr [esi+0x56d4], 0
        0x004bfeab,
    )
    off_4bfe9f = va_to_file_offset(0x004bfe9f)
    exe[off_4bfe9f:off_4bfe9f+5] = bytes([0xe9]) + rel32(0x004bfe9f, c4bfe9f_va)
    for i in range(off_4bfe9f + 5, va_to_file_offset(0x004bfeab)):
        exe[i] = 0x90

    # 0x004c2b32..0x004c2b3a (8 bytes): 0xa586d8 ResetPre element
    c4c2b32_va = 0x01dd08e0
    c4c2b32 = build_null_safe_release(
        c4c2b32_va,
        bytes([0x8b, 0x06]),                                          # mov eax, [esi]
        bytes([0xc7, 0x06, 0x00, 0x00, 0x00, 0x00]),                  # mov dword ptr [esi], 0
        0x004c2b3a,
    )
    off_4c2b32 = va_to_file_offset(0x004c2b32)
    exe[off_4c2b32:off_4c2b32+5] = bytes([0xe9]) + rel32(0x004c2b32, c4c2b32_va)
    for i in range(off_4c2b32 + 5, va_to_file_offset(0x004c2b3a)):
        exe[i] = 0x90

    # 0x004c35f2..0x004c35fa (8 bytes): 0xa586d8 cleanup element
    c4c35f2_va = 0x01dd0900
    c4c35f2 = build_null_safe_release(
        c4c35f2_va,
        bytes([0x8b, 0x06]),                                          # mov eax, [esi]
        bytes([0xc7, 0x06, 0x00, 0x00, 0x00, 0x00]),                  # mov dword ptr [esi], 0
        0x004c35fa,
    )
    off_4c35f2 = va_to_file_offset(0x004c35f2)
    exe[off_4c35f2:off_4c35f2+5] = bytes([0xe9]) + rel32(0x004c35f2, c4c35f2_va)
    for i in range(off_4c35f2 + 5, va_to_file_offset(0x004c35fa)):
        exe[i] = 0x90

    # 0x005c1000..0x005c1020: [0x1270654]+0x50/+0x54 ResetPre
    c5c1000_va = 0x01dd0920
    c5c1000 = bytearray()
    c5c1000.extend(bytes([0xa1, 0x54, 0x06, 0x27, 0x01]))             # mov eax, [0x01270654]
    c5c1000.extend(bytes([0x85, 0xc0]))                               # test eax, eax
    loc_5c1_jz = len(c5c1000)
    c5c1000.extend(bytes([0x74, 0x00]))                               # jz .done
    c5c1000.append(0x56)                                              # push esi
    c5c1000.extend(bytes([0x8b, 0xf0]))                               # mov esi, eax
    c5c1000.extend(bytes([0x8b, 0x46, 0x50]))                         # mov eax, [esi + 0x50]
    c5c1000.extend(bytes([0x85, 0xc0]))                               # test eax, eax
    loc_5c1_jz50 = len(c5c1000)
    c5c1000.extend(bytes([0x74, 0x00]))                               # jz .check54
    c5c1000.extend(bytes([0xc7, 0x46, 0x50, 0x00, 0x00, 0x00, 0x00])) # mov dword ptr [esi + 0x50], 0
    c5c1000.extend(bytes([0x8b, 0x08]))                               # mov ecx, [eax]
    c5c1000.append(0x50)                                              # push eax
    c5c1000.extend(bytes([0xff, 0x51, 0x08]))                         # call [ecx + 8]
    loc_5c1_check54 = len(c5c1000)
    c5c1000[loc_5c1_jz50 + 1] = (loc_5c1_check54 - (loc_5c1_jz50 + 2)) & 0xff
    c5c1000.extend(bytes([0x8b, 0x46, 0x54]))                         # mov eax, [esi + 0x54]
    c5c1000.extend(bytes([0x85, 0xc0]))                               # test eax, eax
    loc_5c1_jz54 = len(c5c1000)
    c5c1000.extend(bytes([0x74, 0x00]))                               # jz .pop_done
    c5c1000.extend(bytes([0xc7, 0x46, 0x54, 0x00, 0x00, 0x00, 0x00])) # mov dword ptr [esi + 0x54], 0
    c5c1000.extend(bytes([0x8b, 0x10]))                               # mov edx, [eax]
    c5c1000.append(0x50)                                              # push eax
    c5c1000.extend(bytes([0xff, 0x52, 0x08]))                         # call [edx + 8]
    loc_5c1_pop = len(c5c1000)
    c5c1000[loc_5c1_jz54 + 1] = (loc_5c1_pop - (loc_5c1_jz54 + 2)) & 0xff
    c5c1000.append(0x5e)                                              # pop esi
    loc_5c1_done = len(c5c1000)
    c5c1000[loc_5c1_jz + 1] = (loc_5c1_done - (loc_5c1_jz + 2)) & 0xff
    c5c1000.append(0xc3)                                              # ret
    write_data(c5c1000_va, bytes(c5c1000))
    off_5c1000 = va_to_file_offset(0x005c1000)
    exe[off_5c1000:off_5c1000+5] = bytes([0xe9]) + rel32(0x005c1000, c5c1000_va)
    for i in range(off_5c1000 + 5, va_to_file_offset(0x005c1020)):
        exe[i] = 0x90

    # 0x005c08ff..0x005c0911 (18 bytes): [esi+0x50/+0x54] cleanup
    c5c08ff_va = 0x01dd0970
    c5c08ff = bytearray()
    c5c08ff.extend(bytes([0x8b, 0x46, 0x50]))                         # mov eax, [esi + 0x50]
    c5c08ff.extend(bytes([0x85, 0xc0]))                               # test eax, eax
    loc_5c0_jz50 = len(c5c08ff)
    c5c08ff.extend(bytes([0x74, 0x00]))                               # jz .check54
    c5c08ff.extend(bytes([0xc7, 0x46, 0x50, 0x00, 0x00, 0x00, 0x00])) # mov dword ptr [esi + 0x50], 0
    c5c08ff.extend(bytes([0x8b, 0x08]))                               # mov ecx, [eax]
    c5c08ff.append(0x50)                                              # push eax
    c5c08ff.extend(bytes([0xff, 0x51, 0x08]))                         # call [ecx + 8]
    loc_5c0_check54 = len(c5c08ff)
    c5c08ff[loc_5c0_jz50 + 1] = (loc_5c0_check54 - (loc_5c0_jz50 + 2)) & 0xff
    c5c08ff.extend(bytes([0x8b, 0x46, 0x54]))                         # mov eax, [esi + 0x54]
    c5c08ff.extend(bytes([0x85, 0xc0]))                               # test eax, eax
    loc_5c0_jz54 = len(c5c08ff)
    c5c08ff.extend(bytes([0x74, 0x00]))                               # jz .done
    c5c08ff.extend(bytes([0xc7, 0x46, 0x54, 0x00, 0x00, 0x00, 0x00])) # mov dword ptr [esi + 0x54], 0
    c5c08ff.extend(bytes([0x8b, 0x10]))                               # mov edx, [eax]
    c5c08ff.append(0x50)                                              # push eax
    c5c08ff.extend(bytes([0xff, 0x52, 0x08]))                         # call [edx + 8]
    loc_5c0_done = len(c5c08ff)
    c5c08ff[loc_5c0_jz54 + 1] = (loc_5c0_done - (loc_5c0_jz54 + 2)) & 0xff
    c5c08ff.append(0xe9)
    c5c08ff.extend(rel32(c5c08ff_va + len(c5c08ff) - 1, 0x005c0911))
    write_data(c5c08ff_va, bytes(c5c08ff))
    off_5c08ff = va_to_file_offset(0x005c08ff)
    exe[off_5c08ff:off_5c08ff+5] = bytes([0xe9]) + rel32(0x005c08ff, c5c08ff_va)
    for i in range(off_5c08ff + 5, va_to_file_offset(0x005c0911)):
        exe[i] = 0x90

    # -------------------------------------------------------------
    # 9d. GetMouseInput DirectInput X/Y scale hook at 0x004b57be
    # Replaces 32 bytes (0x004b57be..0x004b57de):
    #   fild  dword ptr [esp + 4]
    #   fmul  qword ptr [0x006a80d8]  (1/255.0)
    #   fstp  dword ptr [0x01d37ce4]
    #   fild  dword ptr [esp + 8]
    #   fmul  qword ptr [0x006a80d8]
    #   fstp  dword ptr [0x01d37ce8]
    # Uses g_dWinInputMouseScaleFactor when WinInput ([0x00785da0]) != 0,
    # and g_dMouseScaleFactor otherwise. Preserves esi, ebx, edi, ebp, esp.
    # -------------------------------------------------------------
    ms_va = 0x01dd0b00
    ms_code = bytearray()
    ms_code.extend(bytes([0x83, 0x3d, 0x00, 0x00, 0xdd, 0x01, 0x00])) # cmp dword ptr [0x01dd0000], 0
    ms_code.extend(bytes([0x75, 0x05]))                               # jne +5 (skip call InitConfig)
    ms_code.append(0xe8)
    ms_code.extend(rel32(ms_va + len(ms_code) - 1, init_va))          # call InitConfig
    ms_code.extend(bytes([0xb8, 0x00, 0x0a, 0xdd, 0x01]))             # mov eax, 0x01dd0a00 (MouseScale)
    ms_code.extend(bytes([0x83, 0x3d, 0xa0, 0x5d, 0x78, 0x00, 0x00])) # cmp dword ptr [0x00785da0], 0 (WinInput)
    ms_code.extend(bytes([0x74, 0x05]))                               # je +5
    ms_code.extend(bytes([0xb8, 0x08, 0x0a, 0xdd, 0x01]))             # mov eax, 0x01dd0a08 (WinInputMouseScale)
    ms_code.extend(bytes([0xdb, 0x44, 0x24, 0x04]))                   # fild dword ptr [esp + 4] (lX)
    ms_code.extend(bytes([0xdc, 0x08]))                               # fmul qword ptr [eax]
    ms_code.extend(bytes([0xd9, 0x1d, 0xe4, 0x7c, 0xd3, 0x01]))       # fstp dword ptr [0x01d37ce4]
    ms_code.extend(bytes([0xdb, 0x44, 0x24, 0x08]))                   # fild dword ptr [esp + 8] (lY)
    ms_code.extend(bytes([0xdc, 0x08]))                               # fmul qword ptr [eax]
    ms_code.extend(bytes([0xd9, 0x1d, 0xe8, 0x7c, 0xd3, 0x01]))       # fstp dword ptr [0x01d37ce8]
    ms_code.append(0xe9)
    ms_code.extend(rel32(ms_va + len(ms_code) - 1, 0x004b57de))       # jmp 0x004b57de
    write_data(ms_va, bytes(ms_code))

    off_4b57be = va_to_file_offset(0x004b57be)
    exe[off_4b57be:off_4b57be+5] = bytes([0xe9]) + rel32(0x004b57be, ms_va)
    for i in range(off_4b57be + 5, va_to_file_offset(0x004b57de)):
        exe[i] = 0x90

    # -------------------------------------------------------------
    # 9e. Enable Process DPI Awareness in WinMain before CreateWindowExA
    # Replaces 13 bytes (0x004b4ec8..0x004b4ed5):
    #   push ebx; call [0x01d98dc8] (CoInitialize); nop x 6
    # Ensures GetSystemMetrics(SM_CXSCREEN/SM_CYSCREEN) and DisplayOpen's
    # SetWindowPos use physical screen pixels on >100% DPI scaling laptops.
    # -------------------------------------------------------------
    dpi_va = 0x01dd0b60
    dpi_code = bytearray()
    dpi_code.append(0x53)                                              # push ebx
    dpi_code.extend(bytes([0xff, 0x15, 0xc8, 0x8d, 0xd9, 0x01]))       # call [0x01d98dc8] (CoInitialize)
    dpi_code.append(0x50)                                              # push eax (save HRESULT)
    dpi_code.extend(bytes([0x68, 0x70, 0x0a, 0xdd, 0x01]))             # push 0x01dd0a70 ("user32.dll")
    dpi_code.extend(bytes([0xff, 0x15, 0xb4, 0x8a, 0xd9, 0x01]))       # call [0x01d98ab4] (GetModuleHandleA)
    dpi_code.extend(bytes([0x85, 0xc0]))                               # test eax, eax
    loc_dpi_jz1 = len(dpi_code)
    dpi_code.extend(bytes([0x74, 0x00]))                               # jz .done
    dpi_code.extend(bytes([0x68, 0x80, 0x0a, 0xdd, 0x01]))             # push 0x01dd0a80 ("SetProcessDPIAware")
    dpi_code.append(0x50)                                              # push eax
    dpi_code.extend(bytes([0xff, 0x15, 0xd4, 0x8a, 0xd9, 0x01]))       # call [0x01d98ad4] (GetProcAddress)
    dpi_code.extend(bytes([0x85, 0xc0]))                               # test eax, eax
    loc_dpi_jz2 = len(dpi_code)
    dpi_code.extend(bytes([0x74, 0x00]))                               # jz .done
    dpi_code.extend(bytes([0xff, 0xd0]))                               # call eax
    loc_dpi_done = len(dpi_code)
    dpi_code[loc_dpi_jz1 + 1] = (loc_dpi_done - (loc_dpi_jz1 + 2)) & 0xff
    dpi_code[loc_dpi_jz2 + 1] = (loc_dpi_done - (loc_dpi_jz2 + 2)) & 0xff
    dpi_code.append(0x58)                                              # pop eax (restore CoInitialize HRESULT)
    dpi_code.append(0xe9)
    dpi_code.extend(rel32(dpi_va + len(dpi_code) - 1, 0x004b4ed5))     # jmp 0x004b4ed5
    write_data(dpi_va, bytes(dpi_code))

    off_4b4ec8 = va_to_file_offset(0x004b4ec8)
    exe[off_4b4ec8:off_4b4ec8+5] = bytes([0xe9]) + rel32(0x004b4ec8, dpi_va)
    for i in range(off_4b4ec8 + 5, va_to_file_offset(0x004b4ed5)):
        exe[i] = 0x90

    # -------------------------------------------------------------
    # 9f. Cap ComboBox entries (max 64) at 0x0041e69e and Adapter
    #     display modes (max 256) at 0x00407715 to prevent Graphics
    #     Settings menu buffer overflow crash at 0x0041e692.
    # -------------------------------------------------------------
    combo_va = 0x01dd0ba0
    combo_code = bytearray()
    combo_code.extend(bytes([0x83, 0x3b, 0x40]))                         # cmp dword ptr [ebx], 0x40
    combo_code.extend(bytes([0x72, 0x05]))                               # jb .ok (+5)
    combo_code.append(0xe9)
    combo_code.extend(rel32(combo_va + len(combo_code) - 1, 0x0041e6b5)) # jmp 0x0041e6b5
    combo_code.extend(bytes([0x8b, 0x44, 0x24, 0x10]))                   # mov eax, dword ptr [esp + 0x10]
    combo_code.extend(bytes([0x8d, 0x56, 0x04]))                         # lea edx, [esi + 4]
    combo_code.append(0xe9)
    combo_code.extend(rel32(combo_va + len(combo_code) - 1, 0x0041e6a5)) # jmp 0x0041e6a5
    write_data(combo_va, bytes(combo_code))

    off_41e69e = va_to_file_offset(0x0041e69e)
    exe[off_41e69e:off_41e69e+5] = bytes([0xe9]) + rel32(0x0041e69e, combo_va)
    for i in range(off_41e69e + 5, va_to_file_offset(0x0041e6a5)):
        exe[i] = 0x90

    modecap_va = 0x01dd0bc0
    modecap_code = bytearray()
    modecap_code.extend(bytes([0x8b, 0x87, 0x00, 0x72, 0x76, 0x00]))     # mov eax, dword ptr [edi + 0x767200]
    modecap_code.extend(bytes([0x3d, 0x00, 0x01, 0x00, 0x00]))           # cmp eax, 0x100
    modecap_code.extend(bytes([0x72, 0x05]))                             # jb .ok (+5)
    modecap_code.append(0xe9)
    modecap_code.extend(rel32(modecap_va + len(modecap_code) - 1, 0x00407743))
    modecap_code.append(0xe9)
    modecap_code.extend(rel32(modecap_va + len(modecap_code) - 1, 0x0040771b))
    write_data(modecap_va, bytes(modecap_code))

    off_407715 = va_to_file_offset(0x00407715)
    exe[off_407715:off_407715+5] = bytes([0xe9]) + rel32(0x00407715, modecap_va)
    exe[off_407715+5] = 0x90

    # -------------------------------------------------------------
    # 9g. Always recompile config.qsc -> config.qvm on SaveConfig
    # Replaces 2 bytes at 0x004046fd (je 0x404708 -> nop; nop) so
    # 0x0051e4c0("config.qsc") always refreshes config.qvm on disk.
    # -------------------------------------------------------------
    off_4046fd = va_to_file_offset(0x004046fd)
    assert exe[off_4046fd:off_4046fd+2] == bytes([0x74, 0x09])
    exe[off_4046fd:off_4046fd+2] = bytes([0x90, 0x90])

    # -------------------------------------------------------------
    # 9h. Defer synchronous SquadPush (0x00465020) calls targeting
    #     the currently executing Squad ([0x0077f7e0] = g_CurSquad)
    #     until Squad_ProcessEvents (0x004619b0) exits (Retail fix).
    #     Prevents mid-script stack push (e.g. FollowGraph cancel ->
    #     event 34 AIEVENT_PATROL_STOPPED) from displacing event[0]
    #     (AIEVENT_ALARMON) and leaving Squad_PostScript popping the
    #     wrong top event in an infinite loop.
    # -------------------------------------------------------------
    u32 = lambda x: struct.pack('<I', x)
    sq_defer_cnt_va = 0x01dd1000
    sq_defer_buf_va = 0x01dd1080  # 32 * 0x80 = 0x1000 bytes (0x01dd1080..0x01dd207f)
    sq_push_va = 0x01dd0c00
    sq_flush_va = 0x01dd0d40

    # Hook_SquadPush at 0x01dd0c00 (replaces `sub esp, 0x88` at 0x00465020)
    sqp = bytearray()
    # mov eax, [esp + 4] (sq)
    sqp.extend(bytes([0x8b, 0x44, 0x24, 0x04]))
    # test eax, eax
    sqp.extend(bytes([0x85, 0xc0]))
    loc_sqp_jz_orig = len(sqp)
    sqp.extend(bytes([0x0f, 0x84, 0, 0, 0, 0]))
    # cmp eax, [0x0077f7e0]
    sqp.extend(bytes([0x3b, 0x05]) + u32(0x0077f7e0))
    loc_sqp_jne_orig = len(sqp)
    sqp.extend(bytes([0x0f, 0x85, 0, 0, 0, 0]))
    # mov ecx, [sq_defer_cnt_va]
    sqp.extend(bytes([0x8b, 0x0d]) + u32(sq_defer_cnt_va))
    # cmp ecx, 0x20
    sqp.extend(bytes([0x83, 0xf9, 0x20]))
    # jb .defer_store (+1); ret
    sqp.extend(bytes([0x72, 0x01, 0xc3]))
    # push ebx; push esi; push edi
    sqp.extend(bytes([0x53, 0x56, 0x57]))
    # shl ecx, 7
    sqp.extend(bytes([0xc1, 0xe1, 0x07]))
    # lea ebx, [ecx + sq_defer_buf_va]
    sqp.extend(bytes([0x8d, 0x99]) + u32(sq_defer_buf_va))
    # mov eax, [esp + 0x10] (sq); mov esi, [esp + 0x14] (ev)
    sqp.extend(bytes([0x8b, 0x44, 0x24, 0x10, 0x8b, 0x74, 0x24, 0x14]))
    # mov [ebx + 0x70], eax
    sqp.extend(bytes([0x89, 0x43, 0x70]))
    # xor eax, eax; zero h2c (+0x74), h0c (+0x78), pad (+0x7c)
    sqp.extend(bytes([0x31, 0xc0, 0x89, 0x43, 0x74, 0x89, 0x43, 0x78, 0x89, 0x43, 0x7c]))
    # mov edi, ebx; mov ecx, 0x1c; cld; rep movsd
    sqp.extend(bytes([0x89, 0xdf, 0xb9, 0x1c, 0x00, 0x00, 0x00, 0xfc, 0xf3, 0xa5]))
    # Preserve optional ev+0x2c handle ref:
    # mov eax, [ebx + 0x2c]; test eax, eax; jz .no_h2c
    sqp.extend(bytes([0x8b, 0x43, 0x2c, 0x85, 0xc0]))
    loc_jz_noh2c = len(sqp)
    sqp.extend(bytes([0x74, 0x00]))
    # mov eax, [eax]; test eax, eax; jz .zero_h2c
    sqp.extend(bytes([0x8b, 0x00, 0x85, 0xc0]))
    loc_jz_zeroh2c = len(sqp)
    sqp.extend(bytes([0x74, 0x00]))
    # push eax; call 0x00402030; add esp, 4
    sqp.append(0x50)
    sqp.append(0xe8)
    sqp.extend(rel32(sq_push_va + len(sqp) - 1, 0x00402030))
    sqp.extend(bytes([0x83, 0xc4, 0x04]))
    # mov [ebx + 0x74], eax; lea eax, [ebx + 0x74]; mov [ebx + 0x2c], eax; jmp .chk_h0c
    sqp.extend(bytes([0x89, 0x43, 0x74, 0x8d, 0x43, 0x74, 0x89, 0x43, 0x2c]))
    loc_jmp_chkh0c = len(sqp)
    sqp.extend(bytes([0xeb, 0x00]))
    # .zero_h2c: mov dword [ebx + 0x2c], 0
    loc_zeroh2c = len(sqp)
    sqp.extend(bytes([0xc7, 0x43, 0x2c, 0x00, 0x00, 0x00, 0x00]))
    # .no_h2c / .chk_h0c:
    loc_chkh0c = len(sqp)
    sqp[loc_jz_noh2c + 1] = (loc_chkh0c - (loc_jz_noh2c + 2)) & 0xff
    sqp[loc_jz_zeroh2c + 1] = (loc_zeroh2c - (loc_jz_zeroh2c + 2)) & 0xff
    sqp[loc_jmp_chkh0c + 1] = (loc_chkh0c - (loc_jmp_chkh0c + 2)) & 0xff
    # cmp dword [ebx + 0x08], 1; jne .done_handles
    sqp.extend(bytes([0x83, 0x7b, 0x08, 0x01]))
    loc_jne_doneh = len(sqp)
    sqp.extend(bytes([0x75, 0x00]))
    # mov eax, [ebx + 0x0c]; test eax, eax; jz .clear_cnt
    sqp.extend(bytes([0x8b, 0x43, 0x0c, 0x85, 0xc0]))
    loc_jz_clrcnt1 = len(sqp)
    sqp.extend(bytes([0x74, 0x00]))
    # mov eax, [eax]; test eax, eax; jz .clear_cnt
    sqp.extend(bytes([0x8b, 0x00, 0x85, 0xc0]))
    loc_jz_clrcnt2 = len(sqp)
    sqp.extend(bytes([0x74, 0x00]))
    # push eax; call 0x00402030; add esp, 4
    sqp.append(0x50)
    sqp.append(0xe8)
    sqp.extend(rel32(sq_push_va + len(sqp) - 1, 0x00402030))
    sqp.extend(bytes([0x83, 0xc4, 0x04]))
    # mov [ebx + 0x78], eax; lea eax, [ebx + 0x78]; mov [ebx + 0x0c], eax; jmp .done_handles
    sqp.extend(bytes([0x89, 0x43, 0x78, 0x8d, 0x43, 0x78, 0x89, 0x43, 0x0c]))
    loc_jmp_doneh = len(sqp)
    sqp.extend(bytes([0xeb, 0x00]))
    # .clear_cnt: mov dword [ebx + 0x08], 0; mov dword [ebx + 0x0c], 0
    loc_clrcnt = len(sqp)
    sqp.extend(bytes([0xc7, 0x43, 0x08, 0x00, 0x00, 0x00, 0x00]))
    sqp.extend(bytes([0xc7, 0x43, 0x0c, 0x00, 0x00, 0x00, 0x00]))
    # .done_handles:
    loc_doneh = len(sqp)
    sqp[loc_jne_doneh + 1] = (loc_doneh - (loc_jne_doneh + 2)) & 0xff
    sqp[loc_jz_clrcnt1 + 1] = (loc_clrcnt - (loc_jz_clrcnt1 + 2)) & 0xff
    sqp[loc_jz_clrcnt2 + 1] = (loc_clrcnt - (loc_jz_clrcnt2 + 2)) & 0xff
    sqp[loc_jmp_doneh + 1] = (loc_doneh - (loc_jmp_doneh + 2)) & 0xff
    # inc dword [sq_defer_cnt_va]; pop edi; pop esi; pop ebx; ret
    sqp.extend(bytes([0xff, 0x05]) + u32(sq_defer_cnt_va))
    sqp.extend(bytes([0x5f, 0x5e, 0x5b, 0xc3]))
    # .orig: sub esp, 0x88; jmp 0x00465026
    loc_sqp_orig = len(sqp)
    struct.pack_into('<i', sqp, loc_sqp_jz_orig + 2, loc_sqp_orig - (loc_sqp_jz_orig + 6))
    struct.pack_into('<i', sqp, loc_sqp_jne_orig + 2, loc_sqp_orig - (loc_sqp_jne_orig + 6))
    sqp.extend(bytes([0x81, 0xec, 0x88, 0x00, 0x00, 0x00]))
    sqp.append(0xe9)
    sqp.extend(rel32(sq_push_va + len(sqp) - 1, 0x00465026))
    assert sq_push_va + len(sqp) <= sq_flush_va
    write_data(sq_push_va, bytes(sqp))

    off_465020 = va_to_file_offset(0x00465020)
    assert exe[off_465020:off_465020+6] == bytes([0x81, 0xec, 0x88, 0x00, 0x00, 0x00])
    exe[off_465020:off_465020+5] = bytes([0xe9]) + rel32(0x00465020, sq_push_va)
    exe[off_465020+5] = 0x90

    # Hook_SquadFlush at 0x01dd0d40 (replaces exit epilogue at 0x004619ef & 0x00461a23)
    sqf = bytearray()
    # mov dword [0x0077f7e0], 0
    sqf.extend(bytes([0xc7, 0x05]) + u32(0x0077f7e0) + u32(0))
    # mov eax, [sq_defer_cnt_va]; test eax, eax; jz .flush_done
    sqf.extend(bytes([0xa1]) + u32(sq_defer_cnt_va) + bytes([0x85, 0xc0]))
    loc_sqf_jz_done = len(sqf)
    sqf.extend(bytes([0x74, 0x00]))
    # push ebx; push edi; mov dword [sq_defer_cnt_va], 0
    sqf.extend(bytes([0x53, 0x57, 0xc7, 0x05]) + u32(sq_defer_cnt_va) + u32(0))
    # shl eax, 7; mov ebx, sq_defer_buf_va; lea edi, [ebx + eax]
    sqf.extend(bytes([0xc1, 0xe0, 0x07, 0xbb]) + u32(sq_defer_buf_va) + bytes([0x8d, 0x3c, 0x03]))
    # .flush_loop:
    loc_sqf_loop = len(sqf)
    # push ebx; push dword [ebx + 0x70]; call 0x00465020; add esp, 8
    sqf.extend(bytes([0x53, 0xff, 0x73, 0x70]))
    sqf.append(0xe8)
    sqf.extend(rel32(sq_flush_va + len(sqf) - 1, 0x00465020))
    sqf.extend(bytes([0x83, 0xc4, 0x08]))
    # Release temp h2c (+0x74)
    sqf.extend(bytes([0x8b, 0x43, 0x74, 0x85, 0xc0]))
    loc_jz_nor2 = len(sqf)
    sqf.extend(bytes([0x74, 0x00]))
    sqf.append(0x50)
    sqf.append(0xe8)
    sqf.extend(rel32(sq_flush_va + len(sqf) - 1, 0x00402070))
    sqf.extend(bytes([0x83, 0xc4, 0x04]))
    loc_nor2 = len(sqf)
    sqf[loc_jz_nor2 + 1] = (loc_nor2 - (loc_jz_nor2 + 2)) & 0xff
    # Release temp h0c (+0x78)
    sqf.extend(bytes([0x8b, 0x43, 0x78, 0x85, 0xc0]))
    loc_jz_nor0 = len(sqf)
    sqf.extend(bytes([0x74, 0x00]))
    sqf.append(0x50)
    sqf.append(0xe8)
    sqf.extend(rel32(sq_flush_va + len(sqf) - 1, 0x00402070))
    sqf.extend(bytes([0x83, 0xc4, 0x04]))
    loc_nor0 = len(sqf)
    sqf[loc_jz_nor0 + 1] = (loc_nor0 - (loc_jz_nor0 + 2)) & 0xff
    # lea ebx, [ebx + 0x80]; cmp ebx, edi; jb .flush_loop
    sqf.extend(bytes([0x8d, 0x9b]) + u32(0x80) + bytes([0x39, 0xfb]))
    sqf.extend(bytes([0x72, (loc_sqf_loop - (len(sqf) + 2)) & 0xff]))
    # pop edi; pop ebx
    sqf.extend(bytes([0x5f, 0x5b]))
    # .flush_done: pop esi; mov eax, 1; pop ebp; ret
    loc_sqf_done = len(sqf)
    sqf[loc_sqf_jz_done + 1] = (loc_sqf_done - (loc_sqf_jz_done + 2)) & 0xff
    sqf.extend(bytes([0x5e, 0xb8, 0x01, 0x00, 0x00, 0x00, 0x5d, 0xc3]))
    assert sq_flush_va + len(sqf) <= sq_defer_cnt_va
    write_data(sq_flush_va, bytes(sqf))

    for exit_va in (0x004619ef, 0x00461a23):
        off_ex = va_to_file_offset(exit_va)
        assert exe[off_ex:off_ex+6] == bytes([0x89, 0x2d, 0xe0, 0xf7, 0x77, 0x00])
        exe[off_ex:off_ex+5] = bytes([0xe9]) + rel32(exit_va, sq_flush_va)
        exe[off_ex+5] = 0x90

    # -------------------------------------------------------------
    # 9i. Bullet impact / GunshotEffect NULL-material guards +
    #     Material ID >= 32 & undefined-slot fallback (0x00495CD1).
    #     Fixes C0000005 crash when gunfire hits Material >= 26
    #     (e.g. Sand 28 @ 0x007709B0) or Branches (32) with NULL FX.
    # -------------------------------------------------------------
    gs_exitfx_va = 0x01dd2080
    gs_exitfx = bytearray()
    gs_exitfx.extend(bytes([0x8b, 0x8e, 0x58, 0x02, 0x00, 0x00]))       # mov ecx, [esi + 0x258]
    gs_exitfx.extend(bytes([0x85, 0xc9]))                               # test ecx, ecx
    gs_exitfx.extend(bytes([0x0f, 0x84]) + rel32(gs_exitfx_va + len(gs_exitfx) + 1, 0x00495f67))
    gs_exitfx.extend(bytes([0x39, 0x79, 0x58]))                         # cmp [ecx + 0x58], edi
    gs_exitfx.extend(bytes([0x0f, 0x84]) + rel32(gs_exitfx_va + len(gs_exitfx) + 1, 0x00495f67))
    gs_exitfx.append(0xe9)
    gs_exitfx.extend(rel32(gs_exitfx_va + len(gs_exitfx) - 1, 0x00495cda))
    write_data(gs_exitfx_va, bytes(gs_exitfx))

    off_495ccb = va_to_file_offset(0x00495ccb)
    assert exe[off_495ccb:off_495ccb+15] == bytes.fromhex("8b8e580200003979580f848d020000")
    exe[off_495ccb:off_495ccb+5] = bytes([0xe9]) + rel32(0x00495ccb, gs_exitfx_va)
    for i in range(off_495ccb + 5, off_495ccb + 15):
        exe[i] = 0x90

    gs_enterfx_va = 0x01dd20b0
    gs_enterfx = bytearray()
    gs_enterfx.extend(bytes([0x3b, 0xc7]))                              # cmp eax, edi
    gs_enterfx.extend(bytes([0x0f, 0x84]) + rel32(gs_enterfx_va + len(gs_enterfx) + 1, 0x00495f67))
    gs_enterfx.extend(bytes([0x39, 0xb8, 0x60, 0x02, 0x00, 0x00]))      # cmp [eax + 0x260], edi
    gs_enterfx.extend(bytes([0x0f, 0x84]) + rel32(gs_enterfx_va + len(gs_enterfx) + 1, 0x00495f67))
    gs_enterfx.append(0xe9)
    gs_enterfx.extend(rel32(gs_enterfx_va + len(gs_enterfx) - 1, 0x00495eae))
    write_data(gs_enterfx_va, bytes(gs_enterfx))

    off_495ea6 = va_to_file_offset(0x00495ea6)
    assert exe[off_495ea6:off_495ea6+8] == bytes.fromhex("3bc70f84b9000000")
    exe[off_495ea6:off_495ea6+5] = bytes([0xe9]) + rel32(0x00495ea6, gs_enterfx_va)
    for i in range(off_495ea6 + 5, off_495ea6 + 8):
        exe[i] = 0x90

    gse_null_va = 0x01dd20e0
    gse_null = bytearray()
    gse_null.extend(bytes([0x8b, 0x37, 0x8b, 0x5f, 0x04]))              # mov esi, [edi]; mov ebx, [edi+4]
    gse_null.extend(bytes([0x85, 0xdb]))                                # test ebx, ebx
    gse_null.extend(bytes([0x0f, 0x84]) + rel32(gse_null_va + len(gse_null) + 1, 0x0043b93d))
    gse_null.append(0xe9)
    gse_null.extend(rel32(gse_null_va + len(gse_null) - 1, 0x0043b603))
    write_data(gse_null_va, bytes(gse_null))

    off_43b5fe = va_to_file_offset(0x0043b5fe)
    assert exe[off_43b5fe:off_43b5fe+5] == bytes.fromhex("8b378b5f04")
    exe[off_43b5fe:off_43b5fe+5] = bytes([0xe9]) + rel32(0x0043b5fe, gse_null_va)

    # Shared material resolver: in eax=idx, ecx=qphysics -> out eax=valid GameMaterial*
    resmat_va = 0x01dd2110
    resmat = bytearray()
    resmat.extend(bytes([0x83, 0xf8, 0x20]))                            # cmp eax, 0x20
    loc_rm_jb = len(resmat)
    resmat.extend(bytes([0x72, 0x00]))                                  # jb .idx_ok
    loc_rm_je32 = len(resmat)
    resmat.extend(bytes([0x74, 0x00]))                                  # je .try_30 (Branches 32 -> Wood Strong 30)
    resmat.extend(bytes([0xb8, 0x01, 0x00, 0x00, 0x00]))                # mov eax, 1 (Ground)
    loc_rm_jmp = len(resmat)
    resmat.extend(bytes([0xeb, 0x00]))                                  # jmp .idx_ok
    loc_rm_try3 = len(resmat)
    resmat.extend(bytes([0xb8, 0x03, 0x00, 0x00, 0x00]))                # mov eax, 3 (Wood for Branches 32)
    loc_rm_ok = len(resmat)
    resmat[loc_rm_jb + 1] = (loc_rm_ok - (loc_rm_jb + 2)) & 0xff
    resmat[loc_rm_je32 + 1] = (loc_rm_try3 - (loc_rm_je32 + 2)) & 0xff
    resmat[loc_rm_jmp + 1] = (loc_rm_ok - (loc_rm_jmp + 2)) & 0xff
    resmat.extend(bytes([0x8b, 0x84, 0x81, 0x50, 0x19, 0x00, 0x00]))    # mov eax, [ecx + eax*4 + 0x1950]
    resmat.extend(bytes([0x85, 0xc0]))                                  # test eax, eax
    loc_rm_jzfb = len(resmat)
    resmat.extend(bytes([0x74, 0x00]))                                  # jz .fallback
    resmat.extend(bytes([0x80, 0xb8, 0x64, 0x02, 0x00, 0x00, 0x00]))    # cmp byte [eax + 0x264], 0
    loc_rm_jnedone = len(resmat)
    resmat.extend(bytes([0x75, 0x00]))                                  # jne .done
    loc_rm_fb = len(resmat)
    resmat.extend(bytes([0x8b, 0x81, 0x54, 0x19, 0x00, 0x00]))          # mov eax, [ecx + 0x1954] (Mat[1] Ground)
    loc_rm_done = len(resmat)
    resmat[loc_rm_jzfb + 1] = (loc_rm_fb - (loc_rm_jzfb + 2)) & 0xff
    resmat[loc_rm_jnedone + 1] = (loc_rm_done - (loc_rm_jnedone + 2)) & 0xff
    resmat.append(0xc3)                                                 # ret
    assert resmat_va + len(resmat) <= 0x01dd2150
    write_data(resmat_va, bytes(resmat))

    # Hook_GetMaterialByIndex at 0x00531f30
    gmbi_va = 0x01dd2150
    gmbi = bytearray()
    gmbi.extend(bytes([0x8b, 0x44, 0x24, 0x08]))                        # mov eax, [esp + 8]
    gmbi.extend(bytes([0x8b, 0x4c, 0x24, 0x04]))                        # mov ecx, [esp + 4]
    gmbi.append(0xe9)
    gmbi.extend(rel32(gmbi_va + len(gmbi) - 1, resmat_va))
    write_data(gmbi_va, bytes(gmbi))

    off_531f30 = va_to_file_offset(0x00531f30)
    assert exe[off_531f30:off_531f30+16] == bytes.fromhex("8b4424088b4c24048b848150190000c3")
    exe[off_531f30:off_531f30+5] = bytes([0xe9]) + rel32(0x00531f30, gmbi_va)
    for i in range(off_531f30 + 5, off_531f30 + 16):
        exe[i] = 0x90

    # Hook_FaceMat1 (0x0058911f..0x00589137), FaceMat2 (0x0058c964..0x0058c978), FaceMat3 (0x0058dbbc..0x0058dbd0)
    fm1_va = 0x01dd2170
    fm1 = bytearray()
    fm1.extend(bytes([0x8b, 0x0d]) + u32(0x00e37988))                   # mov ecx, [0x00e37988]
    fm1.append(0xe8)
    fm1.extend(rel32(fm1_va + len(fm1) - 1, resmat_va))
    fm1.extend(bytes([0x8b, 0x4c, 0x24, 0x28, 0x89, 0x41, 0x4c]))       # mov ecx, [esp+0x28]; mov [ecx+0x4c], eax
    fm1.append(0xe9)
    fm1.extend(rel32(fm1_va + len(fm1) - 1, 0x00589141))
    write_data(fm1_va, bytes(fm1))
    off_58911f = va_to_file_offset(0x0058911f)
    assert exe[off_58911f:off_58911f+5] == bytes.fromhex("83f8207d16")
    exe[off_58911f:off_58911f+5] = bytes([0xe9]) + rel32(0x0058911f, fm1_va)
    for i in range(off_58911f + 5, va_to_file_offset(0x0058913a)):
        exe[i] = 0x90

    fm2_va = 0x01dd21a0
    fm2 = bytearray()
    fm2.extend(bytes([0x8b, 0x0d]) + u32(0x00e37988))
    fm2.append(0xe8)
    fm2.extend(rel32(fm2_va + len(fm2) - 1, resmat_va))
    fm2.extend(bytes([0x89, 0x43, 0x4c]))                               # mov [ebx+0x4c], eax
    fm2.append(0xe9)
    fm2.extend(rel32(fm2_va + len(fm2) - 1, 0x0058c97e))
    write_data(fm2_va, bytes(fm2))
    off_58c964 = va_to_file_offset(0x0058c964)
    assert exe[off_58c964:off_58c964+5] == bytes.fromhex("83f8207d12")
    exe[off_58c964:off_58c964+5] = bytes([0xe9]) + rel32(0x0058c964, fm2_va)
    for i in range(off_58c964 + 5, va_to_file_offset(0x0058c97b)):
        exe[i] = 0x90

    fm3_va = 0x01dd21d0
    fm3 = bytearray()
    fm3.append(0x51)                                                    # push ecx
    fm3.extend(bytes([0x8b, 0x0d]) + u32(0x00e37988))
    fm3.append(0xe8)
    fm3.extend(rel32(fm3_va + len(fm3) - 1, resmat_va))
    fm3.append(0x59)                                                    # pop ecx
    fm3.extend(bytes([0x89, 0x47, 0x4c]))                               # mov [edi+0x4c], eax
    fm3.append(0xe9)
    fm3.extend(rel32(fm3_va + len(fm3) - 1, 0x0058dbda))
    write_data(fm3_va, bytes(fm3))
    off_58dbbc = va_to_file_offset(0x0058dbbc)
    assert exe[off_58dbbc:off_58dbbc+5] == bytes.fromhex("83f8207d12")
    exe[off_58dbbc:off_58dbbc+5] = bytes([0xe9]) + rel32(0x0058dbbc, fm3_va)
    for i in range(off_58dbbc + 5, va_to_file_offset(0x0058dbd3)):
        exe[i] = 0x90

    # Guard all 9 inline `[base + idx*4 + 0x1950]` reads through Helper_ResolveSafeMat
    reg_id = {"eax": 0, "ecx": 1, "edx": 2, "ebx": 3, "esp": 4, "ebp": 5, "esi": 6, "edi": 7}
    inline_mat_sites = [
        ("InlineMat_52d2bd", 0x0052d2bd, "8b848850190000", "eax", "ecx", "eax"),
        ("InlineMat_530c8d", 0x00530c8d, "8b848150190000", "ecx", "eax", "eax"),
        ("InlineMat_530ca7", 0x00530ca7, "8b848150190000", "ecx", "eax", "eax"),
        ("InlineMat_537bf4", 0x00537bf4, "8b8c8a50190000", "edx", "ecx", "ecx"),
        ("InlineMat_538adb", 0x00538adb, "8b8c8150190000", "ecx", "eax", "ecx"),
        ("InlineMat_53b3fe", 0x0053b3fe, "8bbc9750190000", "edi", "edx", "edi"),
        ("InlineMat_53ccf4", 0x0053ccf4, "8b9c9a50190000", "edx", "ebx", "ebx"),
        ("InlineMat_549bf2", 0x00549bf2, "8b848250190000", "edx", "eax", "eax"),
        ("InlineMat_54afcd", 0x0054afcd, "8b949650190000", "esi", "edx", "edx"),
    ]
    inline_cursor = 0x01dd2200
    inline_verify = []
    for lbl, site_va, exp_hex, base_r, idx_r, dst_r in inline_mat_sites:
        stub_va = inline_cursor
        st = bytearray()
        st.append(0x9c)                                                 # pushfd
        st.extend(bytes([0x50, 0x51]))                                  # push eax; push ecx
        st.append(0x50 + reg_id[idx_r])                                 # push idx
        st.append(0x50 + reg_id[base_r])                                # push base
        st.extend(bytes([0x59, 0x58]))                                  # pop ecx (base); pop eax (idx)
        st.append(0xe8)
        st.extend(rel32(stub_va + len(st) - 1, resmat_va))              # call Helper_ResolveSafeMat
        if dst_r == "eax":
            st.extend(bytes([0x59, 0x83, 0xc4, 0x04]))                  # pop ecx; add esp, 4 (keep eax)
        elif dst_r == "ecx":
            st.extend(bytes([0x89, 0xc1, 0x83, 0xc4, 0x04, 0x58]))      # mov ecx, eax; add esp, 4; pop eax
        else:
            st.extend(bytes([0x89, 0xc0 + reg_id[dst_r], 0x59, 0x58]))  # mov dst, eax; pop ecx; pop eax
        st.append(0x9d)                                                 # popfd
        st.append(0xe9)
        st.extend(rel32(stub_va + len(st) - 1, site_va + 7))
        write_data(stub_va, bytes(st))
        off_site = va_to_file_offset(site_va)
        assert exe[off_site:off_site+7] == bytes.fromhex(exp_hex), f"Mismatch at {site_va:#x}"
        exe[off_site:off_site+5] = bytes([0xe9]) + rel32(site_va, stub_va)
        exe[off_site+5:off_site+7] = bytes([0x90, 0x90])
        inline_verify.append((lbl, stub_va, len(st)))
        inline_verify.append((f"Hook at 0x{site_va:x}", site_va, 7))
        inline_cursor += (len(st) + 3) & ~3
    assert inline_cursor <= 0x01dd2300

    # -------------------------------------------------------------
    # Stage 9j: QPhysics Remove/Update Null-Node Guards
    # Prevents double UnlockMemory (0x5119d2) & NULL qnode derefs when
    # culled containers/shadowvolumes (DynCubeObjRemove) are destroyed or updated.
    # -------------------------------------------------------------
    qphys_guards = [
        ("QPhysRemove_NullGuard",    0x00529dd0, "53558b6c2410", 0x00529dd6),
        ("QPhysUpdate_NullGuard",    0x00529180, "558bec83e4f8", 0x00529186),
        ("QPhysUpdateBox_NullGuard", 0x005296a0, "558bec83e4f8", 0x005296a6),
    ]
    qphys_cursor = 0x01dd2300
    qphys_verify = []
    for lbl, site_va, exp_hex, cont_va in qphys_guards:
        stub_va = qphys_cursor
        st = bytearray()
        st.extend(b"\x8b\x44\x24\x04\x85\xc0")          # mov eax, [esp+4]; test eax, eax
        jz1 = len(st); st.extend(b"\x74\x00")           # jz done_ret
        st.extend(b"\x8b\x44\x24\x08\x85\xc0")          # mov eax, [esp+8]; test eax, eax
        jz2 = len(st); st.extend(b"\x74\x00")           # jz done_ret
        st.extend(b"\x83\x78\x58\x00")                  # cmp dword ptr [eax+0x58], 0
        jz3 = len(st); st.extend(b"\x74\x00")           # jz done_ret
        orig = bytes.fromhex(exp_hex)
        st.extend(orig)
        st.append(0xe9)
        st.extend(rel32(stub_va + len(st) - 1, cont_va))
        ret_off = len(st)
        st.append(0xc3)                                 # ret
        st[jz1 + 1] = ret_off - (jz1 + 2)
        st[jz2 + 1] = ret_off - (jz2 + 2)
        st[jz3 + 1] = ret_off - (jz3 + 2)
        write_data(stub_va, bytes(st))
        off_site = va_to_file_offset(site_va)
        assert exe[off_site:off_site+len(orig)] == orig, f"Mismatch at {site_va:#x}"
        exe[off_site:off_site+5] = bytes([0xe9]) + rel32(site_va, stub_va)
        for k in range(5, len(orig)):
            exe[off_site + k] = 0x90
        qphys_verify.append((lbl, stub_va, len(st)))
        qphys_verify.append((f"Hook at 0x{site_va:x}", site_va, len(orig)))
        qphys_cursor += (len(st) + 3) & ~3
    assert qphys_cursor <= 0x01dd2400

    # -------------------------------------------------------------
    # Stage 9k: Missing Animation On-Demand Loader + Caller Guards
    # -------------------------------------------------------------
    k_cursor = 0x01dd2800
    anim9k_verify = []

    def k_alloc(blob, label):
        nonlocal k_cursor
        va = k_cursor
        write_data(va, blob)
        anim9k_verify.append((label, va, len(blob)))
        k_cursor += (len(blob) + 3) & ~3
        return va

    va_reentry = k_cursor
    write_data(va_reentry, b"\x00\x00\x00\x00")
    k_cursor += 4
    va_str_hack = k_cursor
    write_data(va_str_hack, b"hack_computer\x00\x00\x00")
    k_cursor += 16

    # Shared helper: esi = Human* -> eax = AnimFindByName(skel_via_esi74, "stand") or 0
    res_stand = bytearray()
    res_stand_va = k_cursor
    stand_fails = []
    def emit_chain_deref(code, disp=None):
        if disp is None:
            code.extend(b"\x8b\x00")
        else:
            code.extend(b"\x8b\x80" + struct.pack("<i", disp) if disp >= 0x80 else b"\x8b\x40" + struct.pack("b", disp))
        code.extend(b"\x85\xc0\x74")
        stand_fails.append(len(code))
        code.append(0x00)
    res_stand.extend(b"\x8b\x46\x74\x85\xc0\x74")
    stand_fails.append(len(res_stand))
    res_stand.append(0x00)
    emit_chain_deref(res_stand, None)
    emit_chain_deref(res_stand, 0x0c)
    emit_chain_deref(res_stand, 0x0c)
    emit_chain_deref(res_stand, 0x9c)
    res_stand.extend(b"\x68" + u32(0x006c8160))                # push "stand"
    res_stand.append(0x50)                                      # push eax
    res_stand.append(0xe8)
    res_stand.extend(rel32(res_stand_va + len(res_stand) - 1, 0x00547c00))
    res_stand.extend(b"\x83\xc4\x08\xc3")                       # add esp, 8; ret
    stand_fail_off = len(res_stand)
    res_stand.extend(b"\x33\xc0\xc3")                           # xor eax, eax; ret
    for p in stand_fails:
        res_stand[p] = (stand_fail_off - (p + 1)) & 0xff
    k_alloc(bytes(res_stand), "ResolveStandAnim_9k")

    # Shared helper: eax = anim, ecx = skel -> fallback to "hack_computer", then "stand"
    tba_fb = bytearray()
    tba_fb_va = k_cursor
    tba_fb.extend(b"\x85\xc0")                                  # test eax, eax
    fb_jnz_ok = len(tba_fb); tba_fb.extend(b"\x75\x00")
    tba_fb.extend(b"\x85\xc9")                                  # test ecx, ecx
    fb_jz_zero = len(tba_fb); tba_fb.extend(b"\x74\x00")
    tba_fb.extend(b"\x56\x89\xce")                              # push esi; mov esi, ecx
    tba_fb.extend(b"\x68" + u32(va_str_hack) + b"\x56\xe8")
    tba_fb.extend(rel32(tba_fb_va + len(tba_fb) - 1, 0x00547c00))
    tba_fb.extend(b"\x83\xc4\x08\x85\xc0")                      # add esp, 8; test eax, eax
    fb_jnz_pop = len(tba_fb); tba_fb.extend(b"\x75\x00")
    tba_fb.extend(b"\x68" + u32(0x006c8160) + b"\x56\xe8")
    tba_fb.extend(rel32(tba_fb_va + len(tba_fb) - 1, 0x00547c00))
    tba_fb.extend(b"\x83\xc4\x08")
    fb_pop_off = len(tba_fb)
    tba_fb.append(0x5e)                                         # pop esi
    fb_ok_off = len(tba_fb)
    tba_fb.append(0xc3)                                         # ret
    fb_zero_off = len(tba_fb)
    tba_fb.extend(b"\x33\xc0\xc3")                              # xor eax, eax; ret
    tba_fb[fb_jnz_ok + 1] = (fb_ok_off - (fb_jnz_ok + 2)) & 0xff
    tba_fb[fb_jz_zero + 1] = (fb_zero_off - (fb_jz_zero + 2)) & 0xff
    tba_fb[fb_jnz_pop + 1] = (fb_pop_off - (fb_jnz_pop + 2)) & 0xff
    k_alloc(bytes(tba_fb), "TbaAnimFallback_9k")

    # Hook A: On-demand loader at AnimFindByName miss (0x00547c6f)
    ondem = bytearray()
    ondem_va = k_cursor
    ret0_rel32 = []
    free_ret0_rel32 = []
    ondem.extend(b"\x5f\x5e\x5d\x33\xc0\x5b")                   # pop edi, esi, ebp; xor eax, eax; pop ebx
    ondem.extend(b"\x83\x3d" + u32(va_reentry) + b"\x00")       # cmp [va_reentry], 0
    ondem.extend(b"\x0f\x85"); ret0_rel32.append(len(ondem)); ondem.extend(b"\x00\x00\x00\x00")
    ondem.extend(b"\x8b\x04\x24")                               # mov eax, [esp] (caller ret)
    for skip_ra in (0x004aef86, 0x004af002, 0x004af01d):
        ondem.extend(b"\x3d" + u32(skip_ra))
        ondem.extend(b"\x0f\x84"); ret0_rel32.append(len(ondem)); ondem.extend(b"\x00\x00\x00\x00")
    ondem.extend(b"\x8b\x4c\x24\x08")                           # mov ecx, [esp+8] (anim_name)
    ondem.extend(b"\x85\xc9")                                   # test ecx, ecx
    ondem.extend(b"\x0f\x84"); ret0_rel32.append(len(ondem)); ondem.extend(b"\x00\x00\x00\x00")
    ondem.extend(b"\x80\x39\x00")                               # cmp byte [ecx], 0
    ondem.extend(b"\x0f\x84"); ret0_rel32.append(len(ondem)); ondem.extend(b"\x00\x00\x00\x00")
    ondem.extend(b"\x33\xd2")                                   # xor edx, edx
    chk_loop = len(ondem)
    ondem.extend(b"\x8a\x04\x11")                               # mov al, [ecx+edx]
    ondem.extend(b"\x84\xc0")                                   # test al, al
    chk_ok_j = len(ondem); ondem.extend(b"\x74\x00")
    for op, imm in ((b"\x3c", 0x20),):
        ondem.extend(b"\x3c\x20\x0f\x86"); ret0_rel32.append(len(ondem)); ondem.extend(b"\x00\x00\x00\x00")
    for ch in (0x2c, 0x2f, 0x3a, 0x5c):
        ondem.extend(bytes([0x3c, ch]) + b"\x0f\x84"); ret0_rel32.append(len(ondem)); ondem.extend(b"\x00\x00\x00\x00")
    ondem.extend(b"\x42\x83\xfa\x40")                           # inc edx; cmp edx, 64
    ondem.extend(b"\x72" + struct.pack("b", chk_loop - (len(ondem) + 2)))
    ondem.extend(b"\xe9"); ret0_rel32.append(len(ondem)); ondem.extend(b"\x00\x00\x00\x00")
    chk_ok_off = len(ondem)
    ondem[chk_ok_j + 1] = (chk_ok_off - (chk_ok_j + 2)) & 0xff
    ondem.extend(b"\x81\xec\x80\x00\x00\x00")                   # sub esp, 0x80
    ondem.extend(b"\x8d\x04\x24")                               # lea eax, [esp]
    ondem.extend(b"\x51\x68" + u32(0x006d3078) + b"\x50\xe8")   # push ecx; push fmt; push buf; call sprintf
    ondem.extend(rel32(ondem_va + len(ondem) - 1, 0x004fd3d6))
    ondem.extend(b"\x83\xc4\x0c")                               # add esp, 0x0c
    # Check cached archives first (0x00515480 FileCacheLookup), then loose disk VFS (0x005125c0 VfsOpen)
    ondem.extend(b"\x8d\x44\x24\x78\x8d\x14\x24\x50\x52\xe8")   # lea eax,[esp+0x78]; lea edx,[esp]; push eax; push edx; call 0x515480
    ondem.extend(rel32(ondem_va + len(ondem) - 1, 0x00515480))
    ondem.extend(b"\x83\xc4\x08\x85\xc0")                       # add esp, 8; test eax, eax
    do_load_j = len(ondem); ondem.extend(b"\x75\x00")           # jnz .do_load
    ondem.extend(b"\x8d\x04\x24\x68" + u32(0x006ba170) + b"\x50\xe8")  # lea eax,[esp]; push "r"; push eax; call VfsOpen
    ondem.extend(rel32(ondem_va + len(ondem) - 1, 0x005125c0))
    ondem.extend(b"\x83\xc4\x08\x85\xc0")                       # add esp, 8; test eax, eax
    ondem.extend(b"\x0f\x84"); free_ret0_rel32.append(len(ondem)); ondem.extend(b"\x00\x00\x00\x00")
    ondem.extend(b"\x50\xe8")                                   # push eax; call VfsClose
    ondem.extend(rel32(ondem_va + len(ondem) - 1, 0x00512710))
    ondem.extend(b"\x83\xc4\x04")                               # add esp, 4
    do_load_off = len(ondem)
    ondem[do_load_j + 1] = (do_load_off - (do_load_j + 2)) & 0xff
    ondem.extend(b"\xc7\x05" + u32(va_reentry) + u32(1))        # mov [va_reentry], 1
    ondem.extend(b"\x8d\x04\x24\x50\xe8")                       # lea eax, [esp]; push eax; call LoadIff
    ondem.extend(rel32(ondem_va + len(ondem) - 1, 0x00547a80))
    ondem.extend(b"\x83\xc4\x04")                               # add esp, 4
    ondem.extend(b"\x8b\x8c\x24\x88\x00\x00\x00")               # mov ecx, [esp+0x88]
    ondem.extend(b"\x8b\x94\x24\x84\x00\x00\x00")               # mov edx, [esp+0x84]
    ondem.extend(b"\x51\x52\xe8")                               # push ecx; push edx; call AnimFindByName
    ondem.extend(rel32(ondem_va + len(ondem) - 1, 0x00547c00))
    ondem.extend(b"\x83\xc4\x08")                               # add esp, 8
    ondem.extend(b"\xc7\x05" + u32(va_reentry) + u32(0))        # mov [va_reentry], 0
    ondem.extend(b"\x81\xc4\x80\x00\x00\x00\xc3")               # add esp, 0x80; ret
    free_ret0_off = len(ondem)
    ondem.extend(b"\x81\xc4\x80\x00\x00\x00")                   # add esp, 0x80
    ret0_off = len(ondem)
    ondem.extend(b"\x33\xc0\xc3")                               # xor eax, eax; ret
    for p in free_ret0_rel32:
        ondem[p:p+4] = struct.pack("<i", free_ret0_off - (p + 4))
    for p in ret0_rel32:
        ondem[p:p+4] = struct.pack("<i", ret0_off - (p + 4))
    k_alloc(bytes(ondem), "Hook_AnimOnDemand")
    off_547c6f = va_to_file_offset(0x00547c6f)
    assert exe[off_547c6f:off_547c6f+7] == bytes.fromhex("5f5e5d33c05bc3")
    exe[off_547c6f:off_547c6f+7] = bytes([0xe9]) + rel32(0x00547c6f, ondem_va) + b"\x90\x90"
    anim9k_verify.append(("Hook at 0x547c6f (AnimOnDemand)", 0x00547c6f, 7))

    # Hooks B & C: GenericTBA fallbacks (0x00473cb5, 0x00473e81)
    for lbl, site_va, exp_hex, reg_modrm, push_reg, ret_va in (
        ("Hook_TbaAnimFallback1", 0x00473cb5, "83c40c5056", b"\x8b\x8e\x3c\x01\x00\x00", 0x56, 0x00473cba),
        ("Hook_TbaAnimFallback2", 0x00473e81, "83c40c5053", b"\x8b\x8b\x3c\x01\x00\x00", 0x53, 0x00473e86),
    ):
        st = bytearray()
        st_va = k_cursor
        st.extend(reg_modrm)                                    # mov ecx, [reg+0x13c]
        st.append(0xe8); st.extend(rel32(st_va + len(st) - 1, tba_fb_va))
        st.extend(b"\x83\xc4\x0c\x50" + bytes([push_reg]))      # add esp, 0x0c; push eax; push reg
        st.append(0xe9); st.extend(rel32(st_va + len(st) - 1, ret_va))
        k_alloc(bytes(st), lbl)
        off = va_to_file_offset(site_va)
        assert exe[off:off+5] == bytes.fromhex(exp_hex)
        exe[off:off+5] = bytes([0xe9]) + rel32(site_va, st_va)
        anim9k_verify.append((f"Hook at 0x{site_va:x} ({lbl})", site_va, 5))

    # Hooks D, E, F: Human null-anim caller guards (0x004b3f46, 0x004b4578, 0x004b45e8)
    # 0x004b3f46 (15B: 8b4c241c 8b542418 83c408 51 52 50 56)
    h1 = bytearray()
    h1_va = k_cursor
    h1.extend(b"\x83\xc4\x08\x85\xc0")                          # add esp, 8; test eax, eax
    h1_ok_j = len(h1); h1.extend(b"\x75\x00")
    h1.append(0xe8); h1.extend(rel32(h1_va + len(h1) - 1, res_stand_va))
    h1.extend(b"\x85\xc0\x75\x05\xe9")
    h1.extend(rel32(h1_va + len(h1) - 1, 0x004b3f5d))
    h1_ok_off = len(h1)
    h1[h1_ok_j + 1] = (h1_ok_off - (h1_ok_j + 2)) & 0xff
    h1.extend(b"\x8b\x4c\x24\x14\x8b\x54\x24\x10\x51\x52\x50\x56\xe9")
    h1.extend(rel32(h1_va + len(h1) - 1, 0x004b3f55))
    k_alloc(bytes(h1), "Hook_Human4b3f00")
    off = va_to_file_offset(0x004b3f46)
    assert exe[off:off+15] == bytes.fromhex("8b4c241c8b54241883c40851525056")
    exe[off:off+15] = bytes([0xe9]) + rel32(0x004b3f46, h1_va) + (b"\x90" * 10)
    anim9k_verify.append(("Hook at 0x4b3f46 (Human4b3f00)", 0x004b3f46, 15))

    # 0x004b4578 (21B: 8b4c2420 8b54241c 83c408 89be24040000 51 52 50 56)
    h2 = bytearray()
    h2_va = k_cursor
    h2.extend(b"\x83\xc4\x08\x89\xbe\x24\x04\x00\x00\x85\xc0")  # add esp, 8; mov [esi+0x424], edi; test eax, eax
    h2_ok_j = len(h2); h2.extend(b"\x75\x00")
    h2.append(0xe8); h2.extend(rel32(h2_va + len(h2) - 1, res_stand_va))
    h2.extend(b"\x85\xc0\x75\x05\xe9")
    h2.extend(rel32(h2_va + len(h2) - 1, 0x004b4595))
    h2_ok_off = len(h2)
    h2[h2_ok_j + 1] = (h2_ok_off - (h2_ok_j + 2)) & 0xff
    h2.extend(b"\x8b\x4c\x24\x18\x8b\x54\x24\x14\x51\x52\x50\x56\xe9")
    h2.extend(rel32(h2_va + len(h2) - 1, 0x004b458d))
    k_alloc(bytes(h2), "Hook_Human4b4530")
    off = va_to_file_offset(0x004b4578)
    assert exe[off:off+21] == bytes.fromhex("8b4c24208b54241c83c40889be2404000051525056")
    exe[off:off+21] = bytes([0xe9]) + rel32(0x004b4578, h2_va) + (b"\x90" * 16)
    anim9k_verify.append(("Hook at 0x4b4578 (Human4b4530)", 0x004b4578, 21))

    # 0x004b45e8 (20B: 8b4c241c 83c408 89be24040000 8b5010 51 52 50 56)
    h3 = bytearray()
    h3_va = k_cursor
    h3.extend(b"\x83\xc4\x08\x89\xbe\x24\x04\x00\x00\x85\xc0")
    h3_ok_j = len(h3); h3.extend(b"\x75\x00")
    h3.append(0xe8); h3.extend(rel32(h3_va + len(h3) - 1, res_stand_va))
    h3.extend(b"\x85\xc0\x75\x05\xe9")
    h3.extend(rel32(h3_va + len(h3) - 1, 0x004b4604))
    h3_ok_off = len(h3)
    h3[h3_ok_j + 1] = (h3_ok_off - (h3_ok_j + 2)) & 0xff
    h3.extend(b"\x8b\x4c\x24\x14\x8b\x50\x10\x51\x52\x50\x56\xe9")
    h3.extend(rel32(h3_va + len(h3) - 1, 0x004b45fc))
    k_alloc(bytes(h3), "Hook_Human4b45a0")
    off = va_to_file_offset(0x004b45e8)
    assert exe[off:off+20] == bytes.fromhex("8b4c241c83c40889be240400008b501051525056")
    exe[off:off+20] = bytes([0xe9]) + rel32(0x004b45e8, h3_va) + (b"\x90" * 15)
    anim9k_verify.append(("Hook at 0x4b45e8 (Human4b45a0)", 0x004b45e8, 20))

    # Hook G: SetAnimation(NULL) non-modal diagnostic fallback (0x0053d8dc: call OutputDebugStringA)
    off_53d8dc = va_to_file_offset(0x0053d8dc)
    assert exe[off_53d8dc:off_53d8dc+8] == bytes.fromhex("e8bf46fdff83c404")
    exe[off_53d8dc:off_53d8dc+8] = bytes.fromhex("ff15d08ad9019090")
    anim9k_verify.append(("Patch at 0x53d8dc (SetAnim NULL OutputDebugStringA)", 0x0053d8dc, 8))

    # -------------------------------------------------------------
    # Stage 9l: ModelObj / BoneDynCubeObj Attachment Safety & SEH
    # Prevents 0x0053eb5a crash from:
    #   1) BoneDynCubeObj::Attach (0x00536d10) unchecked 0x148 / bone_idx >= num_bones
    #   2) BoneDynCubeObj::SetModel/Destroy (0x00538f36) freeing 0x148 while descendants still point to it
    #   3) ModelObj::ParentChanged (0x0054028d) keeping stale +0xe0..+0xec when new parent has no 0x32 handler
    #   4) ModelObj::UpdateAttachedTransform (0x0053eb40) & ComputeAttachedTransform (0x0053f760)
    #      unchecked null/dangling/undersized attachment pointers (+ lightweight FS:[0] fault recovery)
    # -------------------------------------------------------------
    class AsmBuilder:
        def __init__(self, base_va):
            self.base = base_va
            self.code = bytearray()
            self.labels = {}
            self.rel_fixups = []   # (offset, target_is_label, target)
            self.abs_fixups = []   # (offset, label_name)

        def emit(self, bs):
            self.code.extend(bs)

        def label(self, name):
            self.labels[name] = len(self.code)

        def _rel(self, op, target, is_lbl):
            self.emit(op)
            self.rel_fixups.append((len(self.code), is_lbl, target))
            self.emit(b"\x00\x00\x00\x00")

        def jmp_lbl(self, lbl):       self._rel(b"\xe9", lbl, True)
        def jcc_lbl(self, op, lbl):   self._rel(op, lbl, True)
        def call_lbl(self, lbl):      self._rel(b"\xe8", lbl, True)
        def jmp_va(self, va):         self._rel(b"\xe9", va, False)
        def call_va(self, va):        self._rel(b"\xe8", va, False)

        def push_lbl_va(self, lbl):
            self.emit(b"\x68")
            self.abs_fixups.append((len(self.code), lbl))
            self.emit(b"\x00\x00\x00\x00")

        def store_lbl_va_disp32(self, prefix_bytes, lbl):
            self.emit(prefix_bytes)
            self.abs_fixups.append((len(self.code), lbl))
            self.emit(b"\x00\x00\x00\x00")

        def finish(self):
            for off, is_lbl, target in self.rel_fixups:
                t_va = (self.base + self.labels[target]) if is_lbl else target
                struct.pack_into("<i", self.code, off, t_va - (self.base + off + 4))
            for off, lbl in self.abs_fixups:
                struct.pack_into("<I", self.code, off, self.base + self.labels[lbl])
            return bytes(self.code)

    def emit_chk_ptr(ab, reg_idx, fail_lbl, zero_lbl=None):
        """Emit 0x10000 <= r32 < 0x7ffe0000 && (r32 & 3) == 0 guard (EAX..EDI = 0..7)."""
        if zero_lbl is not None:
            ab.emit(bytes([0x85, 0xc0 + (reg_idx << 3) + reg_idx])) # test r, r
            ab.jcc_lbl(b"\x0f\x84", zero_lbl)
        ab.emit(bytes([0x81, 0xf8 + reg_idx]) + u32(0x00010000))    # cmp r, 0x10000
        ab.jcc_lbl(b"\x0f\x82", fail_lbl)                           # jb
        ab.emit(bytes([0x81, 0xf8 + reg_idx]) + u32(0x7ffe0000))    # cmp r, 0x7ffe0000
        ab.jcc_lbl(b"\x0f\x83", fail_lbl)                           # jae
        ab.emit(bytes([0xf7, 0xc0 + reg_idx]) + u32(3))             # test r, 3
        ab.jcc_lbl(b"\x0f\x85", fail_lbl)                           # jnz

    def emit_clr_attach(ab, base_reg):
        """Zero [base_reg + 0xe0..0xec] using XMM-free scratch push/xor/pop if needed, or ECX."""
        assert base_reg in (0, 3, 6, 7)  # avoid ECX (1) clobbering
        ab.emit(b"\x51\x33\xc9") # push ecx; xor ecx, ecx
        for disp in (0xe0, 0xe4, 0xe8, 0xec):
            ab.emit(bytes([0x89, 0x88 + base_reg]) + struct.pack("<i", disp))
        ab.emit(b"\x59")         # pop ecx

    def emit_chk_modelobj_size(ab, obj_reg, scratch_reg, fail_lbl):
        """Require QTask tp < 0x180 and struct size >= 0xf0."""
        assert scratch_reg == 1  # ECX scratch
        ab.emit(bytes([0x0f, 0xb7, 0x48 + obj_reg, 0x1c]))          # movzx ecx, word ptr [obj+0x1c]
        ab.emit(b"\x81\xf9" + u32(0x180))                           # cmp ecx, 0x180
        ab.jcc_lbl(b"\x0f\x83", fail_lbl)
        ab.emit(b"\x6b\xc9\x44")                                    # imul ecx, ecx, 0x44
        ab.emit(b"\x81\xb9" + u32(0x015c9044) + u32(0xf0))          # cmp dword ptr [ecx+0x15c9044], 0xf0
        ab.jcc_lbl(b"\x0f\x82", fail_lbl)

    # 9l-1: Hook_BoneDynAttach at 0x00536d10
    ab = AsmBuilder(k_cursor)
    ab.emit(b"\x8b\x4c\x24\x08\x8b\x54\x24\x04\x56\x33\xf6")        # mov ecx,[esp+8]; mov edx,[esp+4]; push esi; xor esi,esi
    ab.emit(b"\x85\xc9"); ab.jcc_lbl(b"\x0f\x84", "ret_pop")        # test ecx, ecx; jz ret_pop
    ab.emit(b"\x85\xd2"); ab.jcc_lbl(b"\x0f\x84", "clr_all")        # test edx, edx; jz clr_all
    ab.emit(b"\x8b\x41\x04\x85\xc0"); ab.jcc_lbl(b"\x0f\x8c", "fallback") # mov eax,[ecx+4]; test eax,eax; jl fallback
    ab.emit(b"\x3b\x82\x2c\x01\x00\x00"); ab.jcc_lbl(b"\x0f\x8d", "fallback") # cmp eax,[edx+0x12c]; jge fallback
    ab.emit(b"\x83\xba\x48\x01\x00\x00\x00"); ab.jcc_lbl(b"\x0f\x84", "fallback") # cmp [edx+0x148],0; je fallback
    ab.emit(b"\x83\xba\x4c\x01\x00\x00\x00"); ab.jcc_lbl(b"\x0f\x84", "fallback") # cmp [edx+0x14c],0; je fallback
    ab.jmp_va(0x00536d22)
    ab.label("fallback")
    ab.jmp_va(0x00536d50)
    ab.label("clr_all")
    ab.emit(b"\x89\x71\x08\x89\x71\x0c\x89\x71\x10\x89\x71\x14")
    ab.label("ret_pop")
    ab.emit(b"\x5e\xc3")
    hook_attach_va = k_alloc(ab.finish(), "Hook_BoneDynAttach_9l")
    off_536d10 = va_to_file_offset(0x00536d10)
    assert exe[off_536d10:off_536d10+8] == bytes.fromhex("8b4c24088b542404")
    exe[off_536d10:off_536d10+8] = bytes([0xe9]) + rel32(0x00536d10, hook_attach_va) + (b"\x90" * 3)
    anim9k_verify.append(("Hook at 0x536d10 (BoneDynCubeObj::Attach bounds)", 0x00536d10, 8))

    # 9l-2: Helper_DetachTargetChildren + Hook_BoneDynPreFreeDetach at 0x00538f36
    # Stack locals in Helper_DetachTargetChildren(target):
    #   [esp + 0x000..0x1ff] = DFS subtree head stack (128 DWORDs)
    #   ebp = current target_obj, ebx = stack pointer count (0..128)
    #   esi = current node cursor, edi = limit counter
    ab = AsmBuilder(k_cursor)
    ab.label("helper_detach")
    ab.emit(b"\x55\x53\x56\x57\x81\xec\x00\x02\x00\x00")            # push ebp;rbx;rsi;rdi; sub esp,0x200
    ab.emit(b"\x8b\xac\x24\x14\x02\x00\x00")                        # mov ebp, [esp+0x214] (target)
    ab.emit(b"\x33\xdb\xbf\x00\x10\x00\x00")                        # xor ebx, ebx; mov edi, 0x1000
    emit_chk_ptr(ab, 5, "done_detach")                              # chk target (ebp=5)
    # Local helper logic inline to detach node EAX if ModelObj & attached to target EBP:
    # (checks [eax+0xe0]==ebp+0x28 || [eax+0xe4]==ebp+0x7c || (old148 && [eax+0xec]-old148 < nb*40))
    # We put subroutine `chk_detach_node` using EAX=node, EBP=target (clobbers ECX, EDX, flags):
    ab.emit(b"\x8b\x45\x08")                                        # mov eax, [ebp+8]
    emit_chk_ptr(ab, 0, "try_m78")                                  # chk ptr eax
    ab.emit(b"\x83\x38\x00"); ab.jcc_lbl(b"\x0f\x84", "try_m78")    # cmp [eax], 0 (sentinel?)
    ab.emit(b"\x89\x04\x9c\x43")                                    # mov [esp+ebx*4], eax; inc ebx
    ab.label("try_m78")
    ab.emit(b"\x8b\x45\x78")                                        # mov eax, [ebp+0x78]
    emit_chk_ptr(ab, 0, "dfs_loop")
    ab.call_lbl("chk_detach_node")
    ab.emit(b"\x8b\x40\x08")                                        # mov eax, [eax+8]
    emit_chk_ptr(ab, 0, "dfs_loop")
    ab.emit(b"\x83\x38\x00"); ab.jcc_lbl(b"\x0f\x84", "dfs_loop")
    ab.emit(b"\x89\x04\x9c\x43")                                    # mov [esp+ebx*4], eax; inc ebx

    ab.label("dfs_loop")
    ab.emit(b"\x85\xdb"); ab.jcc_lbl(b"\x0f\x8e", "done_detach")    # test ebx, ebx; jle done
    ab.emit(b"\x85\xff"); ab.jcc_lbl(b"\x0f\x8e", "done_detach")    # test edi, edi; jle done
    ab.emit(b"\x4b\x8b\x34\x9c")                                    # dec ebx; mov esi, [esp+ebx*4]
    ab.label("sib_loop")
    ab.emit(b"\x85\xff"); ab.jcc_lbl(b"\x0f\x8e", "dfs_loop")
    emit_chk_ptr(ab, 6, "dfs_loop")                                 # chk esi (6)
    ab.emit(b"\x8b\x16\x85\xd2"); ab.jcc_lbl(b"\x0f\x84", "dfs_loop") # mov edx,[esi] (nxt); cmp 0 -> sentinel!
    ab.emit(b"\x4f\x52")                                            # dec edi; push edx (save nxt)
    ab.emit(b"\x89\xf0")                                            # mov eax, esi
    ab.call_lbl("chk_detach_node")
    # Push [esi+0x78] children if sz >= 0x7c (returned ECX=sz from chk_detach_node, or 0)
    ab.emit(b"\x83\xf9\x7c"); ab.jcc_lbl(b"\x0f\x82", "try_sib_ch")
    ab.emit(b"\x8b\x46\x78")                                        # mov eax, [esi+0x78]
    emit_chk_ptr(ab, 0, "try_sib_ch")
    ab.call_lbl("chk_detach_node")
    ab.emit(b"\x8b\x40\x08")                                        # mov eax, [eax+8]
    emit_chk_ptr(ab, 0, "try_sib_ch")
    ab.emit(b"\x83\x38\x00"); ab.jcc_lbl(b"\x0f\x84", "try_sib_ch")
    ab.emit(b"\x81\xfb\x80\x00\x00\x00"); ab.jcc_lbl(b"\x0f\x83", "try_sib_ch")
    ab.emit(b"\x89\x44\x9c\x04\x43")                                # mov [esp+ebx*4+4], eax (+4 for pushed edx!); inc ebx
    ab.label("try_sib_ch")
    ab.emit(b"\x83\xf9\x0c"); ab.jcc_lbl(b"\x0f\x82", "next_sib")
    ab.emit(b"\x8b\x46\x08")                                        # mov eax, [esi+8]
    emit_chk_ptr(ab, 0, "next_sib")
    ab.emit(b"\x83\x38\x00"); ab.jcc_lbl(b"\x0f\x84", "next_sib")
    ab.emit(b"\x81\xfb\x80\x00\x00\x00"); ab.jcc_lbl(b"\x0f\x83", "next_sib")
    ab.emit(b"\x89\x44\x9c\x04\x43")                                # mov [esp+ebx*4+4], eax; inc ebx
    ab.label("next_sib")
    ab.emit(b"\x5e")                                                # pop esi (nxt)
    ab.jmp_lbl("sib_loop")

    ab.label("done_detach")
    ab.emit(b"\x81\xc4\x00\x02\x00\x00\x5f\x5e\x5b\x5d\xc3")        # add esp,0x200; pop edi;esi;ebx;ebp; ret

    # Subroutine: chk_detach_node(EAX=node, EBP=target) -> sets ECX=size (or 0), preserves EAX, EBP, EBX, ESI, EDI
    ab.label("chk_detach_node")
    ab.emit(b"\x0f\xb7\x48\x1c\x81\xf9\x80\x01\x00\x00")            # movzx ecx, word ptr [eax+0x1c]; cmp ecx, 0x180
    ab.jcc_lbl(b"\x0f\x82", "tp_ok")
    ab.emit(b"\x33\xc9\xc3")
    ab.label("tp_ok")
    ab.emit(b"\x6b\xc9\x44\x8b\x89" + u32(0x015c9044))              # imul ecx,ecx,0x44; mov ecx,[ecx+0x15c9044]
    ab.emit(b"\x81\xf9\xf0\x00\x00\x00"); ab.jcc_lbl(b"\x0f\x82", "cdn_ret") # cmp ecx, 0xf0; jb ret
    ab.emit(b"\x8d\x55\x28\x39\x90\xe0\x00\x00\x00"); ab.jcc_lbl(b"\x0f\x84", "do_zero") # [eax+0xe0]==ebp+0x28
    ab.emit(b"\x8d\x55\x7c\x39\x90\xe4\x00\x00\x00"); ab.jcc_lbl(b"\x0f\x84", "do_zero") # [eax+0xe4]==ebp+0x7c
    ab.emit(b"\x8b\x95\x48\x01\x00\x00\x85\xd2"); ab.jcc_lbl(b"\x0f\x84", "cdn_ret") # edx=[ebp+0x148]; jz ret
    ab.emit(b"\x51\x8b\x88\xec\x00\x00\x00\x29\xd1")                # push ecx; ecx=[eax+0xec]-edx
    ab.emit(b"\x6b\x95\x2c\x01\x00\x00\x28\x39\xd1\x59")            # imul edx,[ebp+0x12c],40; cmp ecx,edx; pop ecx
    ab.jcc_lbl(b"\x0f\x83", "cdn_ret")                              # jae ret (if out of range)
    ab.label("do_zero")
    ab.emit(b"\x33\xd2\x89\x90\xe0\x00\x00\x00\x89\x90\xe4\x00\x00\x00\x89\x90\xe8\x00\x00\x00\x89\x90\xec\x00\x00\x00")
    ab.label("cdn_ret")
    ab.emit(b"\xc3")

    ab.label("hook_pre_free")
    ab.emit(b"\x50\x51\x52\x56")                                    # push eax;ecx;edx; push esi
    ab.call_lbl("helper_detach")
    ab.emit(b"\x83\xc4\x04\x5a\x59\x58")                            # add esp,4; pop edx;ecx;eax
    ab.emit(b"\x8b\x86\x48\x01\x00\x00\x3b\xc7")                    # stolen: mov eax,[esi+0x148]; cmp eax,edi
    ab.jmp_va(0x00538f3e)

    detach_base_va = k_cursor
    detach_blob = ab.finish()
    k_alloc(detach_blob, "Hook_BoneDynPreFreeDetach_9l")
    hook_pre_free_va = detach_base_va + ab.labels["hook_pre_free"]
    off_538f36 = va_to_file_offset(0x00538f36)
    assert exe[off_538f36:off_538f36+8] == bytes.fromhex("8b86480100003bc7")
    exe[off_538f36:off_538f36+8] = bytes([0xe9]) + rel32(0x00538f36, hook_pre_free_va) + (b"\x90" * 3)
    anim9k_verify.append(("Hook at 0x538f36 (BoneDynCubeObj::SetModel child detach)", 0x00538f36, 8))

    # 9l-3: Hook_ModelObjParentChanged at 0x0054028d
    ab = AsmBuilder(k_cursor)
    ab.emit(b"\x8b\x9e\xe0\x00\x00\x00")                            # stolen: mov ebx, [esi+0xe0]
    emit_clr_attach(ab, 6)                                          # zero [esi+0xe0..0xec] (preserves EAX!)
    ab.jmp_va(0x00540293)
    hook_pc_va = k_alloc(ab.finish(), "Hook_ModelObjParentChanged_9l")
    off_54028d = va_to_file_offset(0x0054028d)
    assert exe[off_54028d:off_54028d+6] == bytes.fromhex("8b9ee0000000")
    exe[off_54028d:off_54028d+6] = bytes([0xe9]) + rel32(0x0054028d, hook_pc_va) + b"\x90"
    anim9k_verify.append(("Hook at 0x54028d (ModelObj::ParentChanged clear stale)", 0x0054028d, 6))

    # 9l-4: Hook_ModelObjUpdateTransform at 0x0053eb40 (validation + SEH guard)
    ab = AsmBuilder(k_cursor)
    ab.label("entry_53eb40")
    ab.emit(b"\x8b\x44\x24\x04")                                    # mov eax, [esp+4] (obj)
    emit_chk_ptr(ab, 0, "fast_ret")                                 # valid ptr obj?
    # Save callee-saved + setup FS:[0] SEH frame covering both deeper validation & body!
    ab.emit(b"\x53\x55\x56\x57")                                    # push ebx; push ebp; push esi; push edi
    ab.emit(b"\x50\x6a\x00")                                        # push obj (+0xc); push 0 (+0x8 placeholder)
    ab.push_lbl_va("seh_handler")                                   # push handler (+0x4)
    ab.emit(b"\x64\xff\x35\x00\x00\x00\x00")                        # push dword ptr fs:[0] (+0x0)
    ab.emit(b"\x89\x64\x24\x08")                                    # mov [esp+8], esp (Frame.SavedEsp)
    ab.emit(b"\x64\x89\x25\x00\x00\x00\x00")                        # mov fs:[0], esp

    # Now safely inside SEH frame: verify obj size >= 0xf0 and attachment fields!
    emit_chk_modelobj_size(ab, 0, 1, "seh_resume")                  # tp<0x180 & sz>=0xf0 (ECX scratch)
    ab.emit(b"\x8b\x88\xe0\x00\x00\x00")                            # mov ecx, [eax+0xe0]
    emit_chk_ptr(ab, 1, "bad_parent_clr")                           # e0 valid & non-null?
    ab.emit(b"\x8b\x90\xe4\x00\x00\x00")                            # mov edx, [eax+0xe4]
    emit_chk_ptr(ab, 2, "bad_parent_clr")                           # e4 valid & non-null?

    # Check bone pointers e8 / ec: if EITHER is bad/OOB, clear ONLY e8/ec and fall through cleanly to parent-root!
    ab.emit(b"\x8b\xb0\xec\x00\x00\x00")                            # mov esi, [eax+0xec]
    ab.emit(b"\x8b\xb8\xe8\x00\x00\x00")                            # mov edi, [eax+0xe8]
    ab.emit(b"\x85\xf6"); ab.jcc_lbl(b"\x0f\x85", "chk_bone_ptrs")  # ec != 0 -> validate both
    ab.emit(b"\x85\xff"); ab.jcc_lbl(b"\x0f\x84", "call_body")      # both 0 -> valid root fallback!
    ab.jmp_lbl("clr_bones")                                         # e8!=0 with ec==0 -> clear e8
    ab.label("chk_bone_ptrs")
    emit_chk_ptr(ab, 6, "clr_bones")                                # chk esi (ec)
    emit_chk_ptr(ab, 7, "clr_bones")                                # chk edi (e8)
    # Cross-check BoneDynCubeObj parent when e4 == e0 + 0x54
    ab.emit(b"\x8d\x59\x54\x39\xd3"); ab.jcc_lbl(b"\x0f\x85", "call_body") # lea ebx,[ecx+0x54]; cmp ebx,edx
    ab.emit(b"\x8d\x51\xd8")                                        # lea edx, [ecx-0x28] (parent QTask*)
    ab.emit(b"\x0f\xb7\x5a\x1c\x81\xfb\x80\x01\x00\x00"); ab.jcc_lbl(b"\x0f\x83", "call_body") # ptp < 0x180
    ab.emit(b"\x0f\xb7\x0d" + u32(0x006d35d0))                      # movzx ecx, word ptr [0x6d35d0] (msg 0x32)
    ab.emit(b"\x81\xf9\x60\x00\x00\x00"); ab.jcc_lbl(b"\x0f\x83", "call_body") # msg < 0x60
    ab.emit(b"\x69\xc9\x80\x01\x00\x00\x01\xd9")                    # imul ecx,ecx,0x180; add ecx,ebx
    ab.emit(b"\x81\x3c\x8d" + u32(0x01509640) + u32(0x00536d10))    # cmp h32, BoneDynCubeObj::Attach
    ab.jcc_lbl(b"\x0f\x85", "call_body")
    ab.emit(b"\x8b\x8a\x48\x01\x00\x00\x85\xc9"); ab.jcc_lbl(b"\x0f\x84", "clr_bones") # arr = [p+0x148]
    ab.emit(b"\x29\xce")                                            # sub esi, ecx (ec - arr)
    ab.emit(b"\x6b\x9a\x2c\x01\x00\x00\x28")                        # imul ebx, [p+0x12c], 40
    ab.emit(b"\x39\xde"); ab.jcc_lbl(b"\x0f\x83", "clr_bones")      # cmp esi, ebx; jae clr_bones
    ab.jmp_lbl("call_body")

    ab.label("clr_bones")
    ab.emit(b"\x33\xc9\x89\x88\xe8\x00\x00\x00\x89\x88\xec\x00\x00\x00")
    ab.label("call_body")
    ab.emit(b"\x50")                                                # push obj
    ab.call_lbl("orig_body")
    ab.emit(b"\x83\xc4\x04")                                        # add esp, 4
    ab.jmp_lbl("seh_resume")

    ab.label("bad_parent_clr")
    emit_clr_attach(ab, 0)                                          # zero [eax+0xe0..0xec]
    ab.jmp_lbl("seh_resume")

    ab.label("seh_recover_fpu")                                     # SEH resumes here on fault
    ab.emit(b"\x83\xec\x04\xd9\x3c\x24\xdb\xe3\xd9\x2c\x24\x83\xc4\x04") # preserve CW, fninit clean stack!
    ab.label("seh_resume")
    ab.emit(b"\x64\x8f\x05\x00\x00\x00\x00")                        # pop dword ptr fs:[0]
    ab.emit(b"\x83\xc4\x0c\x5f\x5e\x5d\x5b")                        # add esp,12; pop edi;esi;ebp;ebx
    ab.label("fast_ret")
    ab.emit(b"\xc3")

    ab.label("orig_body")
    ab.emit(b"\x8b\x44\x24\x04\x81\xec\x84\x00\x00\x00")            # stolen: mov eax,[esp+4]; sub esp,0x84
    ab.jmp_va(0x0053eb4a)

    ab.label("seh_handler")                                         # __cdecl SEH(rec, frame, ctx, disp)
    ab.emit(b"\x8b\x44\x24\x04\xf7\x40\x04\x06\x00\x00\x00")        # mov eax,[esp+4]; test [eax+4], 6
    ab.jcc_lbl(b"\x0f\x85", "cont_search")
    ab.emit(b"\x81\x38\x05\x00\x00\xc0")                            # cmp dword ptr [eax], 0xc0000005
    ab.jcc_lbl(b"\x0f\x85", "cont_search")
    ab.emit(b"\x8b\x54\x24\x08\x8b\x4a\x0c\x85\xc9")                # edx=frame; ecx=frame->ObjPtr
    ab.jcc_lbl(b"\x0f\x84", "patch_ctx")
    ab.emit(b"\x33\xc0\x89\x81\xe0\x00\x00\x00\x89\x81\xe4\x00\x00\x00\x89\x81\xe8\x00\x00\x00\x89\x81\xec\x00\x00\x00")
    ab.label("patch_ctx")
    ab.emit(b"\x8b\x4c\x24\x0c")                                    # ecx = PCONTEXT
    ab.emit(b"\xc7\x41\x20\x00\x00\x00\x00")                        # ctx->FloatSave.StatusWord = 0
    ab.emit(b"\xc7\x41\x24\xff\xff\x00\x00")                        # ctx->FloatSave.TagWord = 0xffff
    ab.emit(b"\x81\xa1\xc0\x00\x00\x00\xff\xfb\xff\xff")            # and ctx->EFlags, ~0x400 (clear DF)
    ab.emit(b"\x8b\x42\x08\x89\x81\xc4\x00\x00\x00")                # eax=frame->SavedEsp; mov [ctx+0xc4], eax
    ab.store_lbl_va_disp32(b"\xc7\x81\xb8\x00\x00\x00", "seh_recover_fpu") # ctx->Eip = &seh_recover_fpu
    ab.emit(b"\x33\xc0\xc3")                                        # xor eax, eax (ExceptionContinueExecution)
    ab.label("cont_search")
    ab.emit(b"\x33\xc0\x40\xc3")                                    # mov eax, 1 (ExceptionContinueSearch)

    hook_53eb40_va = k_alloc(ab.finish(), "Hook_ModelObjUpdateTransform_9l")
    off_53eb40 = va_to_file_offset(0x0053eb40)
    assert exe[off_53eb40:off_53eb40+10] == bytes.fromhex("8b44240481ec84000000")
    exe[off_53eb40:off_53eb40+10] = bytes([0xe9]) + rel32(0x0053eb40, hook_53eb40_va) + (b"\x90" * 5)
    anim9k_verify.append(("Hook at 0x53eb40 (ModelObj::UpdateAttachedTransform guard)", 0x0053eb40, 10))

    # 9l-5: Hook_ComputeAttachedTransform at 0x0053f760
    ab = AsmBuilder(k_cursor)
    ab.emit(b"\x8b\x44\x24\x04")                                    # mov eax, [esp+4]
    emit_chk_ptr(ab, 0, "ret_clean")
    emit_chk_modelobj_size(ab, 0, 1, "ret_clean")
    ab.emit(b"\x8b\x88\xe0\x00\x00\x00")                            # mov ecx, [eax+0xe0]
    emit_chk_ptr(ab, 1, "clr_fail")
    ab.emit(b"\x8b\x88\xe4\x00\x00\x00")                            # mov ecx, [eax+0xe4]
    emit_chk_ptr(ab, 1, "clr_fail")
    ab.emit(b"\x8b\x44\x24\x04\x83\xec\x5c")                        # stolen: mov eax,[esp+4]; sub esp,0x5c
    ab.jmp_va(0x0053f767)
    ab.label("clr_fail")
    emit_clr_attach(ab, 0)
    ab.label("ret_clean")
    ab.emit(b"\xc3")
    hook_53f760_va = k_alloc(ab.finish(), "Hook_ComputeAttachedTransform_9l")
    off_53f760 = va_to_file_offset(0x0053f760)
    assert exe[off_53f760:off_53f760+7] == bytes.fromhex("8b44240483ec5c")
    exe[off_53f760:off_53f760+7] = bytes([0xe9]) + rel32(0x0053f760, hook_53f760_va) + (b"\x90" * 2)
    anim9k_verify.append(("Hook at 0x53f760 (ModelObj::ComputeAttachedTransform guard)", 0x0053f760, 7))

    # -------------------------------------------------------------
    # 9m. D3DTSS_TEXTURETRANSFORMFLAGS (0x18) State-Leak Fix:
    #     Thermal Goggles state block (0x004c5230) sets stage 0
    #     TSS[0x18] = D3DTTFF_COUNT1 (1), collapsing (u,v) -> (u,0).
    #     Unlike Retail igi2.exe, Beta's normal 3D/Terrain/Water/2D
    #     state blocks omit resetting TSS[0x18] = 0 (D3DTTFF_DISABLE),
    #     leaving all 3D terrain/models permanently 1D-striped after
    #     using WEAPON_ID_THERMICAL even once. Reset TSS(0,0x18,0) on
    #     all 11 non-thermal state block exit/setup paths.
    # -------------------------------------------------------------
    reset_tss18_va = k_cursor
    reset_tss18_code = (
        b"\xa1\xd8\x0f\x84\x00"              # mov eax, [0x00840fd8]
        b"\x85\xc0"                          # test eax, eax
        b"\x74\x0f"                          # jz +0x0f -> ret
        b"\x8b\x08"                          # mov ecx, [eax]
        b"\x6a\x00\x6a\x18\x6a\x00\x50"      # push 0; push 0x18; push 0; push eax
        b"\xff\x91\xfc\x00\x00\x00"          # call [ecx+0xfc]
        b"\xc3"                              # ret
    )
    k_alloc(reset_tss18_code, "Helper_ResetTSS0_0x18_9m")
    anim9k_verify.append(("Helper_ResetTSS0_0x18_9m", reset_tss18_va, len(reset_tss18_code)))

    def _emit_tail_jmp(prefix_bytes, lbl):
        va = k_cursor
        blob = bytearray(prefix_bytes)
        blob.append(0xe9); blob.extend(rel32(va + len(blob) - 1, reset_tss18_va))
        k_alloc(bytes(blob), lbl)
        anim9k_verify.append((lbl, va, len(blob)))
        return va

    def _emit_inline_call_ret(prefix_bytes, ret_va, lbl):
        va = k_cursor
        blob = bytearray(prefix_bytes)
        blob.append(0xe8); blob.extend(rel32(va + len(blob) - 1, reset_tss18_va))
        blob.append(0xe9); blob.extend(rel32(va + len(blob) - 1, ret_va))
        k_alloc(bytes(blob), lbl)
        anim9k_verify.append((lbl, va, len(blob)))
        return va

    tail_ecx_fc = _emit_tail_jmp(b"\xff\x91\xfc\x00\x00\x00", "Tail_SetTSS_ECX_9m")
    tail_edx_fc = _emit_tail_jmp(b"\xff\x92\xfc\x00\x00\x00", "Tail_SetTSS_EDX_9m")
    tail_edx_f4_esi = _emit_tail_jmp(b"\xff\x92\xf4\x00\x00\x00\x5e", "Tail_SetTex_EDX_PopEsi_9m")
    tail_ecx_f4_esi = _emit_tail_jmp(b"\xff\x91\xf4\x00\x00\x00\x5e", "Tail_SetTex_ECX_PopEsi_9m")
    hook_sprite_tss = _emit_inline_call_ret(b"\xff\x92\xfc\x00\x00\x00", 0x004cf387, "Hook_SpriteTSS_9m")
    hook_5c1449_tss = _emit_inline_call_ret(b"\xff\x91\xfc\x00\x00\x00", 0x005c144f, "Hook_Render5c1340_9m")

    for lbl, site_va, exp_hex, target_va in (
        ("0x4c4989 (4c47c0 [9c7b98])", 0x004c4989, "ff91fc000000c3", tail_ecx_fc),
        ("0x4c4d4b (4c4b10 [9cf8dc])", 0x004c4d4b, "ff91fc000000c3", tail_ecx_fc),
        ("0x4c836a (4c8280 [a5a944])", 0x004c836a, "ff92fc000000c3", tail_edx_fc),
        ("0x4c9b4e (4c9a50 [9cfb48])", 0x004c9b4e, "ff91fc000000c3", tail_ecx_fc),
        ("0x5b4c17 (5b4ac0 Terrain1)", 0x005b4c17, "ff92f40000005ec3", tail_edx_f4_esi),
        ("0x5b4cb7 (5b4ac0 Terrain2)", 0x005b4cb7, "ff91f40000005ec3", tail_ecx_f4_esi),
        ("0x618627 (618430 Water1)",   0x00618627, "ff91fc000000c3", tail_ecx_fc),
        ("0x618633 (618430 Water2)",   0x00618633, "ff92fc000000c3", tail_edx_fc),
        ("0x61c89a (61c7b0 Water3)",   0x0061c89a, "ff92fc000000c3", tail_edx_fc),
        ("0x4cf381 (Sprite 4cf2b0)",   0x004cf381, "ff92fc000000", hook_sprite_tss),
        ("0x5c1449 (Render 5c1340)",   0x005c1449, "ff91fc000000", hook_5c1449_tss),
    ):
        off_s = va_to_file_offset(site_va)
        exp_b = bytes.fromhex(exp_hex)
        assert exe[off_s:off_s+len(exp_b)] == exp_b, f"{lbl} mismatch"
        exe[off_s:off_s+len(exp_b)] = bytes([0xe9]) + rel32(site_va, target_va) + (b"\x90" * (len(exp_b) - 5))
        anim9k_verify.append((f"Hook at {lbl}", site_va, len(exp_b)))

    assert k_cursor <= 0x01dd3b00

    # -------------------------------------------------------------
    # 10. Verify all hooked sites and payloads with Capstone
    # -------------------------------------------------------------
    if not quiet:
        print("=== VERIFYING HOOK SITES ===")
        sites = [
            ("Hook at 0x402fcb (FlowTask timing)", 0x00402fcb, 20),
            ("Hook at 0x4031fb (Update exit)", 0x004031fb, 10),
            ("Patch at 0x4034b6 (Mode transition logic frames)", 0x004034b6, 10),
            ("Hook at 0x4035f0 (ResetFrameTimer)", 0x004035f0, 15),
            ("Patch at 0x4036b0 (GetRenderFrames returns logic_frames)", 0x004036b0, 10),
            ("Hook at 0x4bc051 (PresentationInterval D3D)", 0x004bc051, 10),
            ("InitConfig", init_va, len(init_code)),
            ("FlowController", fc_va, len(fc_code)),
            ("AfterUpdateHook", auh_va, len(auh_code)),
            ("CheckRender", cr_va, len(cr_code)),
            ("Hook_ResetFrameTimer", rft_va, len(rft_code)),
            ("Hook_PresentationInterval", pi_va, len(pi_code)),
            ("GetQpc64", get_qpc_va, len(get_qpc_code)),
            ("Div64By32", div64_va, len(div64_code)),
            ("InitQpcTiming", init_qpc_va, len(iq)),
            ("Hook at 0x4ba750 (DisplayShutdown)", 0x004ba750, 10),
            ("Hook_DisplayShutdown", ds_va, len(ds_code)),
            ("Hook at 0x4b4030 (AnimSlots)", 0x004b4030, 8),
            ("Hook_AnimSlots", anim_va, len(anim_code)),
            ("Hook at 0x4bc0a5 (CreateDeviceRetry)", 0x004bc0a5, 8),
            ("Hook_CreateDeviceRetry", cdr_va, len(cdr_code)),
            ("Hook at 0x4148ab (MenuIdle)", 0x004148ab, 8),
            ("Hook_MenuIdle", mi_va, len(mi_code)),
            ("Hook at 0x4a6880 (PickupHUD_Tick)", 0x004a6880, 8),
            ("Hook_PickupHUDTick", pickup_va, len(pickup_code)),
            ("Hook at 0x4bba4e (D3D8_Close list)", 0x004bba4e, 5),
            ("Hook_D3D8CloseList", d3dclose_va, len(d3dclose_code)),
            ("Hook at 0x4bff30 (9c7b94 ResetPre)", 0x004bff30, 8),
            ("Cave_4bff30", c4bff30_va, len(c4bff30)),
            ("Hook at 0x4bfe9f (9c7b94 cleanup)", 0x004bfe9f, 12),
            ("Cave_4bfe9f", c4bfe9f_va, len(c4bfe9f)),
            ("Hook at 0x4c2b32 (a586d8 ResetPre)", 0x004c2b32, 8),
            ("Cave_4c2b32", c4c2b32_va, len(c4c2b32)),
            ("Hook at 0x4c35f2 (a586d8 cleanup)", 0x004c35f2, 8),
            ("Cave_4c35f2", c4c35f2_va, len(c4c35f2)),
            ("Hook at 0x5c1000 (1270654 ResetPre)", 0x005c1000, 8),
            ("Cave_5c1000", c5c1000_va, len(c5c1000)),
            ("Hook at 0x5c08ff (1270654 cleanup)", 0x005c08ff, 8),
            ("Cave_5c08ff", c5c08ff_va, len(c5c08ff)),
            ("Hook at 0x4b57be (MouseScale)", 0x004b57be, 37),
            ("Hook_MouseScale", ms_va, len(ms_code)),
            ("Hook at 0x4b4ec8 (DPIAware)", 0x004b4ec8, 20),
            ("Hook_DPIAware", dpi_va, len(dpi_code)),
            ("Hook at 0x41e69e (ComboBoxCap)", 0x0041e69e, 14),
            ("Hook_ComboBoxCap", combo_va, len(combo_code)),
            ("Hook at 0x407715 (AdapterModeCap)", 0x00407715, 12),
            ("Hook_AdapterModeCap", modecap_va, len(modecap_code)),
            ("Patch at 0x4046f5 (SaveConfig compile QVM)", 0x004046f5, 22),
            ("Hook at 0x465020 (SquadPush)", 0x00465020, 8),
            ("Hook_SquadPush", sq_push_va, len(sqp)),
            ("Hook at 0x4619ef (Squad_ProcessEvents exit1)", 0x004619ef, 14),
            ("Hook at 0x461a23 (Squad_ProcessEvents exit2)", 0x00461a23, 14),
            ("Hook_SquadFlush", sq_flush_va, len(sqf)),
            ("Hook at 0x495ccb (Gunshot ExitFX Null)", 0x00495ccb, 16),
            ("Hook_Gunshot_ExitFXNull", gs_exitfx_va, len(gs_exitfx)),
            ("Hook at 0x495ea6 (Gunshot EnterFX Null)", 0x00495ea6, 10),
            ("Hook_Gunshot_EnterFXNull", gs_enterfx_va, len(gs_enterfx)),
            ("Hook at 0x43b5fe (GunshotEffect Null)", 0x0043b5fe, 8),
            ("Hook_GunshotEffect_NullCheck", gse_null_va, len(gse_null)),
            ("Helper_ResolveSafeMat", resmat_va, len(resmat)),
            ("Hook at 0x531f30 (GetMaterialByIndex)", 0x00531f30, 16),
            ("Hook_GetMaterialByIndex", gmbi_va, len(gmbi)),
            ("Hook at 0x58911f (FaceMat1)", 0x0058911f, 8),
            ("Hook_FaceMat1", fm1_va, len(fm1)),
            ("Hook at 0x58c964 (FaceMat2)", 0x0058c964, 8),
            ("Hook_FaceMat2", fm2_va, len(fm2)),
            ("Hook at 0x58dbbc (FaceMat3)", 0x0058dbbc, 8),
            ("Hook_FaceMat3", fm3_va, len(fm3)),
        ] + inline_verify + qphys_verify + anim9k_verify
        for label, va, size in sites:
            off = va_to_file_offset(va)
            chunk = bytes(exe[off:off+size])
            print(f"\n--- {label} (0x{va:x}, {size} bytes) ---")
            for ins in cs.disasm(chunk, va):
                print(f"0x{ins.address:08x}: {ins.mnemonic:8s} {ins.op_str}")

    # Embed Armaghan OP Org. VS_VERSION_INFO into .rsrc
    embed_rsrc_version_info(exe, build_vs_version_info())

    patched_bytes = bytes(exe)
    if manifest_path:
        _write_patch_manifest(manifest_path, raw, patched_bytes)

    if output_path:
        out_dir = os.path.dirname(os.path.abspath(output_path))
        if out_dir:
            os.makedirs(out_dir, exist_ok=True)
        with open(output_path, 'wb') as f:
            f.write(patched_bytes)
        out_sha = hashlib.sha256(patched_bytes).hexdigest().upper()
        print(f"\n[SUCCESS] Wrote patched binary to {output_path} ({len(patched_bytes):,} bytes, SHA-256: {out_sha})")


def main():
    parser = argparse.ArgumentParser(
        description="Build Windows 10 patched igi2.exe for Project IGI 2 (2002 Beta) — Armaghan OP Org."
    )
    parser.add_argument("-i", "--input", default="igi2.exe.bak", help="Path to unpacked 3,188,224-byte Beta igi2.exe backup")
    parser.add_argument("-o", "--output", default="igi2.exe", help="Output path for patched igi2.exe (pass '' to skip writing EXE)")
    parser.add_argument("--export-manifest", default=None, help="Export compact IG2P binary patch manifest for the C# GUI patcher")
    parser.add_argument("--skip-hash-check", action="store_true", help="Proceed even if input SHA-256 differs (must still be 3,188,224 bytes)")
    parser.add_argument("-q", "--quiet", action="store_true", help="Suppress Capstone disassembly dump")
    args = parser.parse_args()
    try:
        build_patch(
            args.input,
            args.output or None,
            skip_hash_check=args.skip_hash_check,
            quiet=args.quiet,
            manifest_path=args.export_manifest,
        )
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == '__main__':
    main()
