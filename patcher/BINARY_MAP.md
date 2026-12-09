<!-- Author: Armaghan OP Org. | Date: November 2026 -->
# THE OPERATIVE — Binary & Xref Map (`igi2.exe` + Companion DLLs)

## 1. Root Cause Summary
- **Crash symptom**: Clicking `"Play IGI"` (`"Single Player"`) triggers Access Violation `0xc0000005` at `0x003a0043` (`L"C:"` UTF-16LE bytes on stack popped into `EIP` on `ret`). DEP is disabled (`DEPflags=0`).
- **Mechanism**: Original SafeDisc (`stxt371`) wrapped `KERNEL32.dll` and `USER32.dll` `call dword ptr [iat]` (`FF 15`) and `mov reg, dword ptr [iat]` (`8B ..`) references across `.text`. An automated Scylla (`.SCY`) import-rebuild pointed many `.text` IAT operands to wrong slots in `0x01d9892c..0x01d98c24`. When a `__stdcall` API with mismatched arity executes, `ESP` shifts by `4 * delta_args` on return, corrupting stack unwinding and popping stack data (`L"C:"`, heap pointers) into `EIP`.

---

## 2. Primary Target: `igi2.exe`
- **File size**: `0x0030a600` bytes (3,188,224 B)
- **ImageBase**: `0x00400000`
- **EntryPoint**: RVA `0x000fd285` -> VA `0x004fd285` (`WinMainCRTStartup`) -> `WinMain` at `0x004b4e80`
- **SizeOfImage**: `0x019d5000` | **Subsystem**: `2` (Windows GUI) | **DllCharacteristics**: `0x0`

### 2.1 PE Sections (`9` total)
| Name | VA Start | VirtualSize | RawOff | RawSize | Chars | Notes |
|---|---|---|---|---|---|---|
| `.text` | `0x00401000` | `0x2a6000` | `0x000400` | `0x2a5800` | `0x60000020` | Game code `0x401000..0x4fd285`; CRT+engine `0x4fd285..0x61a000`; data/tables `0x61a000+` |
| `.rdata` | `0x006a7000` | `0x00c000` | `0x2a5c00` | `0x00c000` | `0x40000040` | Constants, vtables, debug dir |
| `.data` | `0x006b3000` | `0x16e5000` | `0x2b1c00` | `0x031400` | `0xc0000040` | Initialized globals, source `.c` strings (`0x6b3ef8..0x6e4200`), BSS |
| `.idata` | `0x01d98000` | `0x002000` | `0x2e3000` | `0x002000` | `0xc0000040` | Active IDT + OFTs + IATs (`0x01d98794..0x01d98dcc`) |
| `.data1` | `0x01d9a000` | `0x001000` | `0x2e5000` | `0x000a00` | `0xc0000040` | Engine tables (`1226` non-zero bytes) |
| `.rsrc` | `0x01d9b000` | `0x003000` | `0x2e5a00` | `0x002800` | `0x40000040` | PE resources |
| `.reloc` | `0x01d9e000` | `0x032000` | `0x2e8200` | `0x01e000` | `0x42000040` | Base relocations |
| `stxt371` | `0x01dd0000` | `0x004000` | `0x306200` | `0x003c00` | `0xe0000020` | Leftover SafeDisc section (0 active code refs) |
| `.SCY` | `0x01dd4000` | `0x001000` | `0x309e00` | `0x000800` | `0xe0000060` | Partial/abandoned Scylla import data (0 active refs) |

### 2.2 Data Directories & Debug
- `IMAGE_DIRECTORY_ENTRY_IMPORT`: RVA `0x01998000` (`0x01d98000`), Size `0x012c`
- `IMAGE_DIRECTORY_ENTRY_RESOURCE`: RVA `0x0199b000` (`0x01d9b000`), Size `0x2656`
- `IMAGE_DIRECTORY_ENTRY_DEBUG`: RVA `0x002a7000` (`0x006a7000`), Size `0x1c`, Timestamp `0x3C4DAB91` (2002-01-22 18:12:33 UTC); raw pointer `0x326000` (stripped beyond EOF)
- **Exports**: None

---

## 3. Import Descriptors (`0x01d98000`) & IAT Tables (`0x01d98794..0x01d98dcc`)

| DLL | IDT Slot | OFT VA | IAT (FirstThunk) VA | Count | SafeDisc Wrapped |
|---|---|---|---|---|---|
| `DINPUT8.dll` | `0x01d98000` | `0x01d981c0` | `0x01d98828` | 1 | No |
| `KERNEL32.dll` | `0x01d98014` | `0x01d982c4` | `0x01d9892c..0x01d98adc` | 109 | **Yes (corrupted callers)** |
| `USER32.dll` | `0x01d98028` | `0x01d98534` | `0x01d98b9c..0x01d98c24` | 35 | **Yes (corrupted callers)** |
| `GDI32.dll` | `0x01d9803c` | `0x01d98220` | `0x01d98888..0x01d988b0` | 11 | No |
| `ole32.dll` | `0x01d98050` | `0x01d9875c` | `0x01d98dc4..0x01d98dcc` | 3 | No |
| `WINMM.dll` | `0x01d98064` | `0x01d9864c` | `0x01d98cb4..0x01d98cd4` | 9 | No |
| `DSOUND.dll` | `0x01d98078` | `0x01d981f0` | `0x01d98858` | 1 | No |
| `AVIFIL32.dll` | `0x01d9808c` | `0x01d98164` | `0x01d987cc..0x01d987f0` | 10 | No |
| `MSVFW32.dll` | `0x01d980a0` | `0x01d984f8` | `0x01d98b60..0x01d98b6c` | 4 | No |
| `d3d8.dll` | `0x01d980b4` | `0x01d9872c` | `0x01d98d94` | 1 | No |
| `WSOCK32.dll` | `0x01d980c8` | `0x01d986a0` | `0x01d98d08..0x01d98d54` | 20 | No |
| `WININET.dll` | `0x01d980dc` | `0x01d98608` | `0x01d98c70..0x01d98c80` | 5 | No |
| `IMAGEHLP.dll` | `0x01d980f0` | `0x01d98280` | `0x01d988e8..0x01d988f8` | 5 | No |
| `ADVAPI32.dll` | `0x01d98104` | `0x01d9812c` | `0x01d98794..0x01d9879c` | 3 | No |

### 3.1 `KERNEL32.dll` IAT (`0x01d9892c..0x01d98adc`, 109 slots)
- `92c` GetCurrentThreadId | `930` TlsSetValue | `934` TlsAlloc | `938` TlsFree | `93c` SetLastError | `940` TlsGetValue | `944` GetCurrentThread | `948` HeapDestroy | `94c` HeapCreate | `950` VirtualFree | `954` HeapFree | `958` WriteFile | `95c` SetConsoleCtrlHandler | `960` InitializeCriticalSection | `964` EnterCriticalSection | `968` LeaveCriticalSection | `96c` FatalAppExitA
- `970` MultiByteToWideChar | `974` LCMapStringA | `978` LCMapStringW | `97c` GetStringTypeA | `980` GetStringTypeW | `984` GetLocaleInfoA | `988` FlushFileBuffers | `98c` GetCPInfo | `990` GetACP | `994` GetOEMCP | `998` HeapAlloc | `99c` VirtualAlloc | `9a0` HeapReAlloc | `9a4` IsBadWritePtr | `9a8` SetFilePointer | `9ac` IsValidLocale | `9b0` IsValidCodePage
- `9b4` EnumSystemLocalesA | `9b8` GetUserDefaultLCID | `9bc` SetStdHandle | `9c0` CreateFileA | `9c4` SetEndOfFile | `9c8` ReadFile | `9cc` GetTimeZoneInformation | `9d0` GetLocaleInfoW | `9d4` CompareStringA | `9d8` CompareStringW | `9dc` SetEnvironmentVariableA | `9e0` CloseHandle | `9e4` ReleaseMutex | `9e8` Sleep | `9ec` GetLastError | `9f0` DeleteFileA | `9f4` QueryPerformanceCounter
- `9f8` GetFileTime | `9fc` FindNextFileA | `a00` FindFirstFileA | `a04` CreateDirectoryA | `a08` FindClose | `a0c` DeleteCriticalSection | `a10` CompareFileTime | `a14` FormatMessageA | `a18` SetUnhandledExceptionFilter | `a1c` VirtualQuery | `a20` GetLocalTime | `a24` IsProcessorFeaturePresent | `a28` GetFileSize | `a2c` MapViewOfFile | `a30` CreateFileMappingA | `a34` CreateFileW
- `a38` UnmapViewOfFile | `a3c` GetProcessHeap | `a40` LockResource | `a44` LoadResource | `a48` SizeofResource | `a4c` FindResourceA | `a50` FindResourceW | `a54` RaiseException | `a58` WaitForSingleObject | `a5c` CreateThread | `a60` GetExitCodeThread | `a64` IsBadReadPtr | `a68` GetFileType | `a6c` GetStdHandle | `a70` SetHandleCount | `a74` GetEnvironmentStringsW | `a78` GetEnvironmentStrings
- `a7c` WideCharToMultiByte | `a80` FreeEnvironmentStringsW | `a84` FreeEnvironmentStringsA | `a88` GetModuleFileNameA | `a8c` UnhandledExceptionFilter | `a90` RtlUnwind | `a94` GetCurrentProcess | `a98` TerminateProcess | `a9c` InterlockedIncrement | `aa0` InterlockedDecrement | `aa4` ExitProcess | `aa8` GetVersion | `aac` GetCommandLineA | `ab0` GetStartupInfoA | `ab4` GetModuleHandleA
- `ab8` GetEnvironmentVariableA | `abc` GetVersionExA | `ac0` IsBadCodePtr | `ac4` CreateMutexA | `ac8` DebugBreak | `acc` LoadLibraryA | `ad0` OutputDebugStringA | `ad4` GetProcAddress | `ad8` FreeLibrary | `adc` GetTickCount

### 3.2 `USER32.dll` IAT (`0x01d98b9c..0x01d98c24`, 35 slots)
- `b9c` DrawTextA | `ba0` DrawTextW | `ba4` SetWindowTextA | `ba8` SetFocus | `bac` InvalidateRect | `bb0` GetAsyncKeyState | `bb4` LoadCursorA | `bb8` DestroyWindow | `bbc` RegisterClassA | `bc0` SetCapture | `bc4` ReleaseCapture | `bc8` GetDC | `bcc` SetWindowPos | `bd0` AdjustWindowRect | `bd4` PostQuitMessage | `bd8` ReleaseDC | `bdc` PostMessageA | `be0` ShowWindow
- `be4` GetWindowRect | `be8` **GetMessageA (duplicate slot, OFT=0x019993fe)** | `bec` GetForegroundWindow | `bf0` DefWindowProcA | `bf4` CreateWindowExA | `bf8` ShowCursor | `bfc` LoadIconA | `c00` PeekMessageA | `c04` TranslateMessage | `c08` DispatchMessageA | `c0c` GetWindowLongA | `c10` GetMessageA | `c14` SetForegroundWindow | `c18` UnregisterClassA | `c1c` MessageBoxA | `c20` SetCursorPos | `c24` GetSystemMetrics
- Note: `0x01d98be8` duplicates `GetMessageA` (`0x01d98c10`); likely replaced an original import (such as `GetClientRect` or `ClientToScreen`) during Scylla dump. Verify callers of `0x50f454` (`jmp [0x1d98be8]`) and direct refs to `0x01d98be8`.

### 3.3 Remaining Non-Wrapped IAT Slots
- `ADVAPI32`: `794` RegQueryValueExA, `798` RegOpenKeyA, `79c` RegCloseKey
- `AVIFIL32`: `7cc` AVIFileExit, `7d0` AVIFileOpenA, `7d4` AVIFileRelease, `7d8` AVIStreamRead, `7dc` AVIFileInit, `7e0` AVIFileInfoA, `7e4` AVIFileGetStream, `7e8` AVIStreamInfoA, `7ec` AVIStreamReadFormat, `7f0` AVIStreamRelease
- `DINPUT8`: `828` DirectInput8Create | `DSOUND`: `858` ord_1 (`DirectSoundCreate`) | `d3d8`: `d94` Direct3DCreate8
- `GDI32`: `888` SetBkMode, `88c` GetObjectA, `890` DeleteObject, `894` CreateFontIndirectA, `898` DeleteDC, `89c` SelectObject, `8a0` SetTextColor, `8a4` SetBkColor, `8a8` GetDeviceCaps, `8ac` CreateDIBSection, `8b0` CreateCompatibleDC
- `IMAGEHLP`: `8e8` SymFunctionTableAccess, `8ec` SymGetSymFromAddr, `8f0` StackWalk, `8f4` SymGetModuleBase, `8f8` SymCleanup
- `MSVFW32`: `b60` ICLocate, `b64` ICSendMessage, `b68` ICClose, `b6c` ICDecompress
- `WININET`: `c70..c80` Internet{SetFilePointer,ReadFile,CloseHandle,OpenUrlA,OpenA}
- `WINMM`: `cb4..cd4` mixer* (8) + `cd4` mciSendCommandA
- `WSOCK32`: `d08..d54` ioctlsocket, ntohl, socket, htons, bind, setsockopt, closesocket, listen, accept, ntohs, sendto, htonl, WSAStartup, inet_ntoa, gethostbyname, gethostname, WSACleanup, recvfrom, send, recv
- `ole32`: `dc4` CoUninitialize, `dc8` CoInitialize, `dcc` CoCreateInstance

---

## 4. XOR / Crypto Keys & Protection Artifacts
- **Executable crypto**: None active. SafeDisc `stxt371` (`0x01dd0000`, `13378` non-zero bytes) contains residual SafeDisc header/wrapper bytes (`64 04 6f 0d 7d 08 68 19 ...`) and `.SCY` (`0x01dd4000`, `1523` non-zero bytes) contains abandoned import hint strings (`advapi32.dll..ole32.dll`). Zero instructions in `.text` reference either section.
- **Unpack artifact signature**: SafeDisc API-emulation stub redirections were overwritten inline in `.text`, corrupting `KERNEL32`/`USER32` IAT displacements (`FF 15` / `8B xx`).

---

## 5. CRT & Jump Thunk Table (`0x0050f220..0x0050f520`)
`128` contiguous 6-byte `jmp dword ptr [iat]` stubs (`0x50f220..0x50f51a`):
- `0x50f220..0x50f238`: RaiseException, CloseHandle, ReleaseMutex, Sleep, GetLastError
- `0x50f23e..0x50f2a4`: CreateMutexA, GetTickCount, FreeLibrary, GetProcAddress, OutputDebugStringA, LoadLibraryA, DebugBreak, GetVersionExA..TerminateProcess, GetCurrentProcess
- `0x50f2aa`: `RtlUnwind` (called from CRT SEH `0x4fe927` and `0x618ab6`)
- `0x50f2b0..0x50f3fa`: CRT/Kernel32 core (`GetModuleFileNameA`..`SetEnvironmentVariableA`)
- `0x50f400..0x50f4c0`: `USER32.dll` thunks (`0x50f454` -> `[0x1d98be8]` duplicate `GetMessageA`)
- `0x50f4c6..0x50f51a`: `GetDeviceCaps`, `ole32`, `WINMM`, `DSOUND` (`0x50f514` called from `0x4b72fc`), `AVIFIL32` (`0x50f51a` `AVIFileInit` called from `0x4b5f01`)

---

## 6. Mapped Functions, Corrupt IAT Sites & Key Strings

### 6.1 Key Mapped Engine / CRT Functions
| Func VA | Identity / Role | Evidence / Callers |
|---|---|---|
| `0x004fd285` | `WinMainCRTStartup` (PE EntryPoint) | Calls `GetVersion`, `GetCommandLineA`, `GetStartupInfoA`, `GetModuleHandleA`, `WinMain` (`0x4b4e80`) |
| `0x004b4e80` | `WinMain` (Main entry) | Creates mutex, parses `"window"` cmdline, checks DX8, runs main loop |
| `0x004b525d` | `WinMain` cleanup tail | Releases/closes mutex (`0x4b52f6`, `0x4b52fd` corrupt) |
| `0x004b63f0` | AVI video player / DC init | Calls `GetDC`/`ReleaseDC` (`0x4b6418`, `0x4b6430` corrupt) |
| `0x004e0a10` | OS `"username"` reader | Calls `[0x1d989e8]` at `0x4e0a25` with `(buf, 0x100, "username")` |
| `0x0051c200` | `GetSystemTimeAsInts` | Called by `0x4df70f`, `0x51c3cb`, `0x58ed84`, `0x58ee78`, `0x58ef5c`, `0x596ff4`; calls `[0x1d98a60]` at `0x51c208` |
| `0x0041343e..0x00414d68` | `MenuManager` (`menumanager.c`) | Menu screen stack / transitions (`MenuManager_PushScreen` area) |
| `0x00411b40`, `0x00412831` | `game.c` (`GAME_GAMEMODE_SINGLEPLAYER` at `0x411c18`) | Single player game flow |
| `0x005af4e0..0x005b0150` | Crash/ExceptionHandler & Diag Dump (`IMAGEHLP.DLL`, `NTDLL.DLL`, `WriteFile()`) | Heavy corrupted IAT cluster |
| `0x00616530`, `0x0061670c` | Thread / Async loader (`username:` at `0x6e3df4`) | Corrupted `CreateThread` / process/find calls |

### 6.2 Confirmed & Suspect Corrupted IAT Call Sites (`igi2.exe`)
| Call Site VA | Func VA | Current Wrong Target (Args) | Intended Target / Evidence |
|---|---|---|---|
| `0x004b5151` | `0x004b4e80` | `USER32!ShowCursor` `[0x1d98bf8]` (1) | `USER32!MessageBoxA` `[0x1d98c1c]` (4: `0x10, "Error", eax, ebx`) |
| `0x004b52f6` | `0x004b525d` | `KERNEL32!GetCPInfo` `[0x1d9898c]` (2) | `KERNEL32!ReleaseMutex` `[0x1d989e4]` (1: `push esi`) |
| `0x004b52fd` | `0x004b525d` | `KERNEL32!IsBadWritePtr` `[0x1d989a4]` (2) | `KERNEL32!CloseHandle` `[0x1d989e0]` (1: `push esi`) |
| `0x004b6418` | `0x004b63f0` | `USER32!ShowCursor` `[0x1d98bf8]` (1) | `USER32!GetDC` `[0x1d98bc8]` (1: `push 0` -> `hDC` for `GetDeviceCaps(hDC, 0xc)`) |
| `0x004b6430` | `0x004b63f0` | `USER32!PostMessageA` `[0x1d98bdc]` (4) | `USER32!ReleaseDC` `[0x1d98bd8]` (2: `push esi; push 0`) |
| `0x004e0a25` | `0x004e0a10` | `KERNEL32!Sleep` `[0x1d989e8]` (1) | `KERNEL32!GetEnvironmentVariableA` `[0x1d98ab8]` (3: `0x100, buf, "username"`) |
| `0x0051c208` | `0x0051c200` | `KERNEL32!GetExitCodeThread` `[0x1d98a60]` (2) | `KERNEL32!GetLocalTime` `[0x1d98a20]` (1: `lea eax,[esp]; push eax`) |
| `0x005af50c` | `0x005af4e0` | `KERNEL32!GetTickCount` `[0x1d98adc]` (0) | Suspect (3 args pushed) |
| `0x005af698` | `0x005af620` | `KERNEL32!LCMapStringA` `[0x1d98974]` (6) | Suspect `CreateFileA` `[0x1d989c0]` (`0x40000000`, share/disp/path) |
| `0x005af8b0` | `0x005af8a0` | `KERNEL32!IsProcessorFeaturePresent` `[0x1d98a24]` (1) | Suspect `VirtualQuery` `[0x1d98a1c]` (`eax, 0x400000`? check args) |
| `0x005afade` | `0x005afaca` | `KERNEL32!GetEnvironmentStrings` `[0x1d98a78]` (0) | Suspect `GetModuleFileNameA` or `GetProcAddress` (`"NTDLL.DLL"`, 5 args pushed across calls) |
| `0x005afaea` | `0x005afaca` | `KERNEL32!FindClose` `[0x1d98a08]` (1) | Suspect `FormatMessageA` / `WideCharToMultiByte` |
| `0x005aff41` | `0x005aff00` | `KERNEL32!CreateFileW` `[0x1d98a34]` (7) | Suspect (`0` args pushed) |
| `0x005aff7e` | `0x005aff00` | `USER32!ShowWindow` `[0x1d98be0]` (2) | Suspect `USER32!MessageBoxA` `[0x1d98c1c]` (`"WriteFile()"`, `0`) |
| `0x005aff9e` | `0x005aff90` | `KERNEL32!GetProcAddress` `[0x1d98ad4]` (2) | Suspect `LoadLibraryA` `[0x1d98acc]` (`"IMAGEHLP.DLL"`) |
| `0x005b00e9` | `0x005b00c5` | `KERNEL32!CreateDirectoryA` `[0x1d98a04]` (2) | Suspect `GetLastError` `[0x1d989ec]` (0 args after failed write/sym) |
| `0x005c4c04` | `0x005c4bfe` | `KERNEL32!SetUnhandledExceptionFilter` `[0x1d98a18]` | Suspect `EnterCriticalSection` (arg `0x1d97654`) |
| `0x005c4c13` | `0x005c4bfe` | `KERNEL32!InterlockedDecrement` `[0x1d98aa0]` | Suspect `LeaveCriticalSection` (arg `0x1d97654`) |
| `0x005c4c46` | `0x005c4c45` | `KERNEL32!MultiByteToWideChar` `[0x1d98970]` | Suspect CRT lock op (`push edi`) |
| `0x005c4cde` | `0x005c4cdd` | `KERNEL32!VirtualQuery` `[0x1d98a1c]` | Suspect CRT lock op (`push edi`) |
| `0x005ca348` | `0x005ca301` | `KERNEL32!UnhandledExceptionFilter` `[0x1d98a8c]` | Suspect `MultiByteToWideChar` / `WideCharToMultiByte` (6 args) |
| `0x005ca782` | `0x005ca75b` | `KERNEL32!CreateDirectoryA` `[0x1d98a04]` (2) | Suspect `GetVersionExA` `[0x1d98abc]` (1 arg, `OSVERSIONINFOA` size `0x94`) |
| `0x005cdb12` | CRT/file | `KERNEL32!CreateFileMappingA` `[0x1d98a30]` (6) | Suspect `GetVersionExA` `[0x1d98abc]` (`OSVERSIONINFOA` `0x94`) |
| `0x005cda7a` | CRT/file | `KERNEL32!GetProcessHeap` `[0x1d98a3c]` (0) | Suspect `CreateFileW` / `CreateFileA` (6+ args) |
| `0x005cda8e..0x005cdaa2` | CRT/file | `HeapDestroy` / `GetOEMCP` | Suspect `CreateFileMappingA` / `MapViewOfFile` (4-6 args) |
| `0x005cdb7d..0x005cdb8a` | CRT/file | `GetCurrentThreadId` / `GetCPInfo` | Suspect `CreateFileA` (7 args) / `GetLastError` (0 args) |
| `0x005e051a..0x005e05c4` | CRT/d3d | `SetHandleCount` / `GetFileType` / `TlsSetValue` / `IsValidCodePage` | Suspect `WriteFile` `[0x1d98958]` (5 args each) |
| `0x0061657d` | `0x00616530` | `KERNEL32!QueryPerformanceCounter` `[0x1d989f4]` (2) | `KERNEL32!CreateThread` `[0x1d98a5c]` (6 args: `&tid, 0, esi, 0x6165a0, 0, 0`) |
| `0x00616851` | `0x0061670c` | `KERNEL32!GetCurrentProcess` `[0x1d98a94]` (0) | `KERNEL32!FindClose` `[0x1d98a08]` (1 arg: `ebx`) |

### 6.3 Key Mapped Strings (`igi2.exe`)
- `0x006b8a54`: `'GAME_GAMEMODE_SINGLEPLAYER'` (ref `0x411c18@0x411b40`)
- `0x006b8c64`: `'C:\\project\\IGI2\\J\\0\\menusystem\\menumanager.c'` (`0x41343e..0x414d68`)
- `0x006b8a94`: `'C:\\project\\IGI2\\J\\0\\game.c'` (`0x411b40`, `0x412831`, `0x412b70`)
- `0x006cb878`: `'username'` (ref `0x4e0a20@0x4e0a10`)
- `0x006c8aa4`: `'Error'` (ref `0x4b514a@0x4b4e80`)
- `0x006c9ae8..0x006c9d08`: DDraw/DInput/D3D8 error messages (`0x4bf846..0x4bfc10`)
- `0x006dd98c`: `'NTDLL.DLL'` (`0x5afad9`) | `0x006ddbf0`: `'WriteFile()'` (`0x5aff76`) | `0x006dde24`: `'IMAGEHLP.DLL'` (`0x5aff99`)
- `0x006e2610`: `'BreakPoint reached, press cancel to disable all breakpoints.'` (`0x607f53`)
- `0x006e3df4`: `'username:'` (`0x61670c`)

---

## 7. Companion DLLs (Indexed in `xref_cache.json`)
- **`gconvapi.dll`**: ImageBase `0x10000000`, EP `0x1000d9f6`, SizeOfImage `0x23ff000`, 25 exports (`0x10006710` `gcInit` .. `0x1000bfe0` `gcOverrideUpToDateCheck`), imports 78 APIs (incl. `vqdll.dll`).
- **`vqdll.dll`**: ImageBase `0x10000000`, EP `0x10004950`, SizeOfImage `0xc1000`, 1 export (`0x100035f0` `VqCalc`), imports 54 APIs (`KERNEL32`, `USER32`).

---

## 8. Query Tool Usage (`pe_query.py` + `xref_cache.json`)
- Re-index: `python pe_query.py --index`
- Summary: `python pe_query.py --info`
- Multi-hop callers/callees: `python pe_query.py --xrefs 0x51c200 --dir in --depth 3`
- Batch disassemble: `python pe_query.py --disasm 0x4b6418,0x4e0a25,0x51c208 --before 20 --after 12`
- String search: `python pe_query.py --strings "username"`
- IAT lookup + refs: `python pe_query.py --iat GetExitCodeThread --refs`
