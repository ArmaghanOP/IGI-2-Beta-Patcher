#!/usr/bin/env python3
# Copyright (c) 2026 Armaghan OP Org.
# Author: Armaghan OP Org. | License: MIT
"""Build standalone native C# WinForms GUI Patcher (IGI2BetaPatcher.exe) using .NET 4.x."""

import argparse
import gzip
import hashlib
import os
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(HERE)
PATCH_BUILDER = os.path.join(REPO_ROOT, "patcher", "patch_builder.py")
DGVOODOO_CONF = os.path.join(REPO_ROOT, "configs", "dgVoodoo.conf")
APP_ICON = os.path.join(REPO_ROOT, "myicon.ico")
MANIFEST_FILE = os.path.join(HERE, "patch_manifest.bin")
STOCK_DELTA_FILE = os.path.join(HERE, "stock_delta.bin")
BUILD_DIR = os.path.join(REPO_ROOT, "build")
FX_DIR = r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319"


def generate_stock_delta(stock_path, patched_path, out_delta_path):
    """Write IG2X gzip-compressed XOR delta keyed against the original SafeDisc Beta EXE."""
    with open(stock_path, "rb") as f:
        stock_bytes = f.read()
    with open(patched_path, "rb") as f:
        patched_bytes = f.read()

    if len(stock_bytes) < len(patched_bytes):
        raise ValueError("Stock EXE must be at least as large as patched EXE.")

    xor_stream = bytes(patched_bytes[i] ^ stock_bytes[i] for i in range(len(patched_bytes)))
    compressed = gzip.compress(xor_stream, compresslevel=9)

    with open(out_delta_path, "wb") as f:
        f.write(b"IG2X")
        f.write(struct.pack("<I", len(stock_bytes)))
        f.write(hashlib.sha256(stock_bytes).digest())
        f.write(struct.pack("<I", len(patched_bytes)))
        f.write(hashlib.sha256(patched_bytes).digest())
        f.write(compressed)

    print(
        f"[SUCCESS] Exported keyed stock delta -> {out_delta_path} "
        f"({os.path.getsize(out_delta_path):,} bytes)"
    )


def main():
    parser = argparse.ArgumentParser(
        description="Build standalone IGI2BetaPatcher.exe (no Python required for end users)."
    )
    parser.add_argument(
        "-i", "--input",
        default=None,
        help="Path to unpacked 3,188,224-byte Beta igi2.exe.bak (regenerates patch_manifest.bin)",
    )
    parser.add_argument(
        "-s", "--stock",
        default=None,
        help="Optional path to original 4,733,732-byte SafeDisc Beta igi2.exe (generates keyed stock_delta.bin)",
    )
    parser.add_argument(
        "-o", "--output",
        default=os.path.join(BUILD_DIR, "IGI2BetaPatcher.exe"),
        help="Output EXE path",
    )
    args = parser.parse_args()

    if args.stock and not args.input:
        raise SystemExit("--stock requires --input path/to/unpacked_igi2.exe.bak")

    if args.input:
        tmp_patched = None
        try:
            if args.stock:
                fd, tmp_patched = tempfile.mkstemp(suffix=".exe")
                os.close(fd)
            rc = subprocess.run(
                [
                    sys.executable,
                    PATCH_BUILDER,
                    "--input", args.input,
                    "--output", tmp_patched or "",
                    "--quiet",
                    "--export-manifest", MANIFEST_FILE,
                ]
            ).returncode
            if rc != 0:
                raise SystemExit(rc)
            if args.stock:
                generate_stock_delta(args.stock, tmp_patched, STOCK_DELTA_FILE)
        finally:
            if tmp_patched and os.path.exists(tmp_patched):
                os.remove(tmp_patched)
    elif not os.path.isfile(MANIFEST_FILE):
        raise SystemExit(f"Missing {MANIFEST_FILE}. Pass --input path/to/igi2.exe.bak to generate it.")

    csc = os.path.join(FX_DIR, "csc.exe")
    if not os.path.isfile(csc):
        raise SystemExit(f"Missing .NET Framework 4.x compiler: {csc}")

    os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
    manifest_arg = f"/win32manifest:{os.path.join(HERE, 'app.manifest')}"
    cmd = [
        csc,
        "/nologo",
        "/target:winexe",
        "/platform:anycpu",
        "/optimize+",
        manifest_arg,
        f"/win32icon:{APP_ICON}",
        f"/out:{args.output}",
        f"/resource:{MANIFEST_FILE},patch_manifest.bin",
        f"/resource:{DGVOODOO_CONF},dgVoodoo.conf",
    ]
    if os.path.isfile(STOCK_DELTA_FILE):
        cmd.append(f"/resource:{STOCK_DELTA_FILE},stock_delta.bin")

    cmd.extend([
        f"/r:{FX_DIR}\\System.Windows.Forms.dll",
        f"/r:{FX_DIR}\\System.Drawing.dll",
        os.path.join(HERE, "Program.cs"),
        os.path.join(HERE, "FovSettingsForm.cs"),
    ])

    res = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if res.returncode != 0:
        print(res.stdout)
        print(res.stderr, file=sys.stderr)
        raise SystemExit(res.returncode)

    print(f"[SUCCESS] Built GUI Patcher -> {args.output} ({os.path.getsize(args.output):,} bytes)")


if __name__ == "__main__":
    main()
