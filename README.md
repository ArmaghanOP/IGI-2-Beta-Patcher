# Project IGI 2 (2002 Beta) — Windows 10 DirectX Patch

**Concept, Engineering, and Assembly by Armaghan OP Org.**

Open-source Windows 10 compatibility binary patcher, DirectX wrapper configurations, and binary analysis map for **Project IGI 2: Covert Strike (2002 Beta)**.

> **No proprietary game files are included in this repository.** You must supply your own legal copy of the 2002 Beta files.

---

## Repository Layout

- [`patcher/`](patcher/) — Deterministic x86 PE binary patcher and reverse-engineering reference:
  - [`patch_builder.py`](patcher/patch_builder.py) — Python + Capstone patch builder with site-byte assertions, `VERSIONINFO` embedding, and disassembly verification
  - [`pe_query.py`](patcher/pe_query.py) — PE binary indexer & cross-reference query tool
  - [`BINARY_MAP.md`](patcher/BINARY_MAP.md) — Section layout, IAT table, CRT thunk map, and SafeDisc unpack analysis
- [`patcher-gui/`](patcher-gui/) — Standalone native `.NET 4.x` WinForms GUI patcher (`Program.cs` + `build_gui.py` + `app.manifest`) so end users don't need Python installed
- [`configs/`](configs/) — Ready-to-use runtime configurations:
  - [`dgVoodoo.conf`](configs/dgVoodoo.conf) — Pre-tuned dgVoodoo 2 Direct3D 8 → Direct3D 11 configuration (`VRAM=2048`, `16x` AF, `8x` AA, watermark disabled)
  - [`ReShade.ini`](configs/ReShade.ini) & [`ReShadePreset.ini`](configs/ReShadePreset.ini) — Optional ReShade 4.9.1 preset
  - [`launch_mission.bat`](configs/launch_mission.bat) — Quick direct-mission launcher (`11`, `13`, `14`, `16`, `25`, or Main Menu)

---

## What `patch_builder.py` Fixes on Windows 10

All binary hooks are assembled into the unused `stxt371` PE section (`0x01dd0000`) and verified with Capstone (no external `.ini` file required — all fixes are always enabled):

- **64-bit QPC Frame Pacing & Monitor Refresh Sync**: Keeps game logic locked at `30.0 Hz` while automatically matching rendering to your monitor's native `VREFRESH` (`GetDeviceCaps`, clamped `30..500 Hz`, fallback `120 Hz`).
- **Direct3D 8 Modern Compatibility**:
  - `CreateDevice` retry & `PresentationInterval` hook
  - `D3D8_Close` and `D3DPOOL_DEFAULT` resource cleanup/reset guards
  - `D3DTSS_TEXTURETRANSFORMFLAGS` (`0x18`) state-leak fix across 3D/Terrain/Water/Sprite render paths
- **Windows 10 Input & Display**:
  - `SetProcessDPIAware` invoked in `WinMain` before window creation
  - Fixed DirectInput mouse X/Y scaling (`100%` normal DirectInput, `20%` when `WinInput` is active)
  - Combo-box entry cap (`64`) & adapter mode cap to prevent modern GPU mode-list overflows
- **Stability & Crash Guards**:
  - Bullet impact / `GunshotEffect` NULL-material guards and `Material >= 26` / `GetMaterialByIndex` fallback resolver
  - Deferred synchronous `SquadPush` flushing
  - On-demand animation loading, `GenericTBA` fallbacks, and bone-attachment transform SEH/validation guards
  - Automatic `config.qsc` → `config.qvm` recompilation on `SaveConfig`

---

## Quick Start (Windows 10 + DirectX)

The GUI includes **FOV Settings** for the unpacked 3,188,224-byte Beta EXE: separate world and weapon controls, linked scaling, aspect-ratio presets, live adjustment while igi2.exe runs, and disk saving with a one-time .fov.bak backup.

### Option A — Standalone GUI Patcher (No Python Required for Players)
Download `IGI2BetaPatcher.exe` from **Releases** (or build it yourself via `python patcher-gui/build_gui.py --input path/to/unpacked_igi2.exe.bak --stock path/to/original_igi2.exe`), select your 2002 Beta `igi2.exe` (supports both the original `4,733,732`-byte SafeDisc EXE and the unpacked `3,188,224`-byte EXE), click **Patch**, and drop `D3D8.dll` from **dgVoodoo 2** (`MS\x86\`) beside `igi2.exe`.

### Option B — Python CLI Patcher
1. Install Python 3.8+ dependencies:
   ```bash
   pip install -r requirements.txt
   ```
2. Run against your unpacked 2002 Beta `igi2.exe` (`3,188,224` bytes, `SHA-256: 6FF862C9490E913C081A47F97F1D7C54BF49BEFB7DA4BE4C06A5FCF008980A8F`):
   ```bash
   python patcher/patch_builder.py --input path/to/igi2.exe.bak --output path/to/igi2.exe
   ```
   > *Note:* The stock SafeDisc-wrapped Beta `igi2.exe` (`4,733,732` bytes) is blocked by Windows 10 (`secdrv.sys`) and cannot be patched directly without unpacking first.
3. Place these files beside your newly generated `igi2.exe`:
   - `D3D8.dll` (from **dgVoodoo 2** `MS\x86\`)
   - `configs/dgVoodoo.conf`
   - *(Optional)* `configs/launch_mission.bat`
   - *(Optional)* ReShade 4.9.1 32-bit (`dxgi.dll`) + `configs/ReShade.ini` + `configs/ReShadePreset.ini`

---

## Credits & Third-Party Notices

- **Patch Engineering, Reverse Engineering, Configs & GUI Patcher:** **Armaghan OP Org.** (`© 2026 Armaghan OP Org.`)
- **dgVoodoo 2 (`D3D8.dll`):** [Dege](https://dege.freeweb.hu/dgVoodoo2/dgVoodoo2/) (third-party freeware — download separately from the official site)
- **ReShade (`dxgi.dll`):** [crosire](https://reshade.me/) (optional third-party post-processing injector)
- **Capstone & pefile:** Open-source disassembly and PE parsing libraries
