import os
import struct
import ctypes
import ctypes.wintypes as wt
from pathlib import Path

import pefile
import psutil
from capstone import Cs, CS_ARCH_X86, CS_MODE_64


class SYMBOL_INFO(ctypes.Structure):
    _fields_ = [
        ("SizeOfStruct", wt.ULONG), ("TypeIndex", wt.ULONG),
        ("Reserved", ctypes.c_uint64 * 2), ("Index", wt.ULONG),
        ("Size", wt.ULONG), ("ModBase", ctypes.c_uint64),
        ("Flags", wt.ULONG), ("Value", ctypes.c_uint64),
        ("Address", ctypes.c_uint64), ("Register", wt.ULONG),
        ("Scope", wt.ULONG), ("Tag", wt.ULONG),
        ("NameLen", wt.ULONG), ("MaxNameLen", wt.ULONG),
        ("Name", ctypes.c_char * 512),
    ]


class STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ("cb", wt.DWORD), ("lpReserved", wt.LPWSTR), ("lpDesktop", wt.LPWSTR),
        ("lpTitle", wt.LPWSTR), ("dwX", wt.DWORD), ("dwY", wt.DWORD),
        ("dwXSize", wt.DWORD), ("dwYSize", wt.DWORD), ("dwXCountChars", wt.DWORD),
        ("dwYCountChars", wt.DWORD), ("dwFillAttribute", wt.DWORD), ("dwFlags", wt.DWORD),
        ("wShowWindow", wt.WORD), ("cbReserved2", wt.WORD), ("lpReserved2", ctypes.POINTER(wt.BYTE)),
        ("hStdInput", wt.HANDLE), ("hStdOutput", wt.HANDLE), ("hStdError", wt.HANDLE),
    ]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", wt.HANDLE), ("hThread", wt.HANDLE),
        ("dwProcessId", wt.DWORD), ("dwThreadId", wt.DWORD),
    ]


def _make_kernel32():
    k32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)
    k32.CreateProcessW.argtypes = [
        wt.LPCWSTR, wt.LPWSTR, ctypes.c_void_p, ctypes.c_void_p,
        wt.BOOL, wt.DWORD, ctypes.c_void_p, wt.LPCWSTR,
        ctypes.POINTER(STARTUPINFOW), ctypes.POINTER(PROCESS_INFORMATION),
    ]
    k32.CreateProcessW.restype = wt.BOOL
    k32.VirtualAllocEx.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wt.DWORD, wt.DWORD]
    k32.VirtualAllocEx.restype = ctypes.c_void_p
    k32.VirtualFreeEx.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wt.DWORD]
    k32.VirtualFreeEx.restype = wt.BOOL
    k32.WriteProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
    k32.WriteProcessMemory.restype = wt.BOOL
    k32.CreateRemoteThread.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD)]
    k32.CreateRemoteThread.restype = wt.HANDLE
    k32.GetModuleHandleW.argtypes = [wt.LPCWSTR]
    k32.GetModuleHandleW.restype = wt.HMODULE
    k32.GetProcAddress.argtypes = [wt.HMODULE, wt.LPCSTR]
    k32.GetProcAddress.restype = ctypes.c_void_p
    k32.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]
    k32.WaitForSingleObject.restype = wt.DWORD
    k32.GetExitCodeThread.argtypes = [wt.HANDLE, ctypes.POINTER(wt.DWORD)]
    k32.GetExitCodeThread.restype = wt.BOOL
    k32.ResumeThread.argtypes = [wt.HANDLE]
    k32.ResumeThread.restype = wt.DWORD
    k32.TerminateProcess.argtypes = [wt.HANDLE, wt.UINT]
    k32.TerminateProcess.restype = wt.BOOL
    k32.CloseHandle.argtypes = [wt.HANDLE]
    k32.CloseHandle.restype = wt.BOOL
    return k32


def _make_dbghelp():
    dbghelp = ctypes.WinDLL("dbghelp.dll", use_last_error=True)
    dbghelp.SymLoadModuleExW.argtypes = [wt.HANDLE, wt.HANDLE, wt.LPCWSTR, wt.LPCWSTR, ctypes.c_uint64, wt.DWORD, ctypes.c_void_p, wt.DWORD]
    dbghelp.SymLoadModuleExW.restype = ctypes.c_uint64
    dbghelp.SymFromName.argtypes = [wt.HANDLE, wt.LPCSTR, ctypes.POINTER(SYMBOL_INFO)]
    dbghelp.SymFromName.restype = wt.BOOL
    return dbghelp


def _check_steal_len(md: Cs, raw: bytes, off: int, rva: int) -> int:
    cum = 0
    for ins in md.disasm(raw[off:off + 36], 0x140000000 + rva):
        if "rip" in ins.op_str.lower() or ins.mnemonic in ("call", "jmp") or ins.mnemonic.startswith("j"):
            if cum < 14:
                return 0
        cum += ins.size
        if cum >= 14:
            break
    return cum if 14 <= cum <= 32 else 0


def get_pe_signature(exe_path: Path) -> tuple[int, int] | None:
    """Return (TimeDateStamp, SizeOfImage) from PE headers."""
    if not exe_path.is_file():
        return None
    try:
        pe = pefile.PE(str(exe_path), fast_load=True)
        return (int(pe.FILE_HEADER.TimeDateStamp), int(pe.OPTIONAL_HEADER.SizeOfImage))
    except Exception:
        return None


def resolve_symbols_from_pdb(
    exe_path: Path,
    pdb_dir: Path,
    targets: list[tuple[str, str]],
) -> list[tuple[str, int, int, str]]:
    """Resolve list of (key, symbol_name) -> [(key, rva, stolen_len, symbol_name)] using dbghelp + Capstone."""
    pe = pefile.PE(str(exe_path), fast_load=True)
    raw = exe_path.read_bytes()
    dbghelp = _make_dbghelp()

    hProc = wt.HANDLE(0x7171)
    dbghelp.SymSetOptions(0x00000002 | 0x00000004)
    if not dbghelp.SymInitializeW(hProc, str(pdb_dir), False):
        raise RuntimeError(f"SymInitializeW failed: {ctypes.get_last_error()}")
    base = dbghelp.SymLoadModuleExW(hProc, None, str(exe_path), None, 0x140000000, pe.OPTIONAL_HEADER.SizeOfImage, None, 0)
    if not base:
        dbghelp.SymCleanup(hProc)
        raise RuntimeError(f"SymLoadModuleExW failed: {ctypes.get_last_error()}")

    md = Cs(CS_ARCH_X86, CS_MODE_64)
    hooks: list[tuple[str, int, int, str]] = []
    try:
        for key, sym in targets:
            si = SYMBOL_INFO()
            si.SizeOfStruct = 88
            si.MaxNameLen = 512
            if not dbghelp.SymFromName(hProc, sym.encode("utf-8"), ctypes.byref(si)):
                continue
            rva = int(si.Address - base)
            off = pe.get_offset_from_rva(rva)
            stolen = _check_steal_len(md, raw, off, rva)
            if stolen >= 14:
                hooks.append((key, rva, stolen, sym))
    finally:
        dbghelp.SymCleanup(hProc)
    return hooks


PROF_CPU_TARGETS = [
    ("LoadPackage", "LoadPackage"),
    ("AsyncTick", "FAsyncPackage::Tick"),
    ("EndLoad", "EndLoad"),
    ("CreateExport", "ULinkerLoad::CreateExport"),
    ("Preload", "ULinkerLoad::Preload"),
    ("PostLoad", "UObject::ConditionalPostLoad"),
    ("LoadFromFile", "UWorld::LoadFromFile"),
    ("FlushStream", "UWorld::FlushLevelStreaming"),
    ("AddToWorld", "UWorld::AddToWorld"),
    ("InitActors", "UWorld::InitializeActorsForPlay"),
    ("InitGame", "AShooterGameMode::InitGame"),
    ("GC", "CollectGarbage"),
    ("InitBody", "FBodyInstance::InitBody"),
    ("InitRHI", "FShaderResource::InitRHI"),
]


def resolve_prof_cpu_hooks(exe_path: Path, pdb_dir: Path) -> list[tuple[str, int, int]]:
    """Resolve millisecond CPU profiler hooks from ShooterGame.pdb."""
    resolved = resolve_symbols_from_pdb(exe_path, pdb_dir, PROF_CPU_TARGETS)
    return [(key, rva, stolen) for key, rva, stolen, _ in resolved]


def resolve_ue4_turbo_hooks(exe_path: Path, pdb_dir: Path) -> list[tuple[str, int, int]]:
    """Resolve LoadMap + GObjLoaded/TArray::Add/AddUniqueImpl RVAs from ShooterGame.pdb."""
    pe = pefile.PE(str(exe_path), fast_load=True)
    raw = exe_path.read_bytes()
    dbghelp = _make_dbghelp()

    hProc = wt.HANDLE(0x8888)
    dbghelp.SymSetOptions(0x00000002 | 0x00000004)
    if not dbghelp.SymInitializeW(hProc, str(pdb_dir), False):
        return []
    base = dbghelp.SymLoadModuleExW(hProc, None, str(exe_path), None, 0x140000000, pe.OPTIONAL_HEADER.SizeOfImage, None, 0)
    if not base:
        dbghelp.SymCleanup(hProc)
        return []

    md = Cs(CS_ARCH_X86, CS_MODE_64)
    out: list[tuple[str, int, int]] = []
    try:
        si = SYMBOL_INFO()
        si.SizeOfStruct = 88
        si.MaxNameLen = 512
        if dbghelp.SymFromName(hProc, b"UEngine::LoadMap", ctypes.byref(si)):
            rva = int(si.Address - base)
            off = pe.get_offset_from_rva(rva)
            stolen = _check_steal_len(md, raw, off, rva)
            if stolen >= 14:
                out.append(("LoadMap", rva, stolen))

        si = SYMBOL_INFO()
        si.SizeOfStruct = 88
        si.MaxNameLen = 512
        if dbghelp.SymFromName(hProc, b"GObjLoaded", ctypes.byref(si)):
            gobj_rva = int(si.Address - base)
            out.append(("GObjLoaded", gobj_rva, 0))

            def _find_gobj_call(fn_sym: bytes) -> tuple[int, int] | None:
                s2 = SYMBOL_INFO()
                s2.SizeOfStruct = 88
                s2.MaxNameLen = 512
                if not dbghelp.SymFromName(hProc, fn_sym, ctypes.byref(s2)):
                    return None
                fn_rva = s2.Address - base
                fn_off = pe.get_offset_from_rva(fn_rva)
                insns = list(md.disasm(raw[fn_off:fn_off + min(max(s2.Size, 512), 4096)], fn_rva))
                for idx_i, ins in enumerate(insns):
                    if ins.mnemonic == "lea" and "rip" in ins.op_str.lower():
                        if len(ins.bytes) >= 7 and ins.bytes[0] in (0x48, 0x4C) and ins.bytes[1] == 0x8D:
                            disp32 = struct.unpack_from("<i", ins.bytes, len(ins.bytes) - 4)[0]
                            if ins.address + ins.size + disp32 == gobj_rva:
                                for nxt in insns[idx_i + 1:idx_i + 4]:
                                    if nxt.mnemonic == "call" and nxt.op_str.startswith("0x"):
                                        tgt_rva = int(nxt.op_str, 16)
                                        tgt_off = pe.get_offset_from_rva(tgt_rva)
                                        stolen = _check_steal_len(md, raw, tgt_off, tgt_rva)
                                        return (tgt_rva, stolen)
                return None

            tadd = _find_gobj_call(b"ULinkerLoad::Preload")
            if tadd:
                out.append(("TArrayAdd", tadd[0], 0))
            addu = _find_gobj_call(b"ULinkerLoad::CreateExport")
            if addu and addu[1] >= 14:
                out.append(("AddUnique", addu[0], addu[1]))

        # Native ARK loading screen real progress bar & status text hooks (optional)
        ls_targets = [
            ("LS_BaseProgress", b"SShooterLoadingScreen::BaseGetProgress", True),
            ("LS_GameProgress", b"SShooterGameLoadingScreen::BaseGetProgress", True),
            ("LS_LoadAsset", b"SShooterLoadingScreen::GetLoadAsset", True),
            ("LS_GameLoadAsset", b"SShooterGameLoadingScreen::GetLoadAsset", True),
            ("FText_FromString", b"FText::FromString", False),
            ("TArray_WCharAdd", b"TArray<wchar_t,TSizedDefaultAllocator<32> >::AddUninitialized", False),
            ("Stristr_W", b"TCString<wchar_t>::Stristr", True),
            ("FName_InitAnsi", b"FName::InitInternal_FindOrAddNameEntry<char>", True),
            ("FName_GetNames", b"FName::GetNames", False),
        ]
        for key, sym, need_steal in ls_targets:
            si = SYMBOL_INFO()
            si.SizeOfStruct = 88
            si.MaxNameLen = 512
            if dbghelp.SymFromName(hProc, sym, ctypes.byref(si)):
                rva = int(si.Address - base)
                if need_steal:
                    off = pe.get_offset_from_rva(rva)
                    stolen = _check_steal_len(md, raw, off, rva)
                    if stolen >= 14:
                        out.append((key, rva, stolen))
                else:
                    out.append((key, rva, 0))

        # Locate hardcoded 200x30 (0xc8 x 0x1e) SProgressBar SBox WidthOverride immediates in Construct()
        for key, sym in (
            ("LS_BarWidth1", b"SShooterLoadingScreen::Construct"),
            ("LS_BarWidth2", b"SShooterGameLoadingScreen::Construct"),
        ):
            si = SYMBOL_INFO()
            si.SizeOfStruct = 88
            si.MaxNameLen = 512
            if dbghelp.SymFromName(hProc, sym, ctypes.byref(si)):
                fn_rva = int(si.Address - base)
                fn_off = pe.get_offset_from_rva(fn_rva)
                insns = list(md.disasm(raw[fn_off:fn_off + 4500], fn_rva))
                for idx_i, ins in enumerate(insns):
                    if ins.mnemonic == "mov" and ins.bytes[-4:] == b"\xc8\x00\x00\x00":
                        for nxt in insns[idx_i + 1:idx_i + 22]:
                            if nxt.mnemonic == "mov" and nxt.bytes[-4:] == b"\x1e\x00\x00\x00":
                                out.append((key, ins.address + ins.size - 4, 0))
                                break
                        else:
                            continue
                        break
    finally:
        dbghelp.SymCleanup(hProc)
    return out


def launch_and_inject_dll(
    exe_path: Path,
    cwd: Path,
    cmd_line: str,
    dll_path: Path,
    wait_exit: bool = False,
    resume: bool = True,
    timeout_ms: int = 30000,
) -> tuple[int, wt.HANDLE | None, wt.HANDLE | None]:
    """Create process suspended, inject DLL via LoadLibraryW, free remote buffer, optionally resume/wait.
    When resume=True and wait_exit=True, closes handles and returns (pid, None, None).
    When resume=False, caller owns (hProcess, hThread) and must resume & close them."""
    k32 = _make_kernel32()
    si = STARTUPINFOW()
    si.cb = ctypes.sizeof(STARTUPINFOW)
    pi = PROCESS_INFORMATION()
    cmd_buf = ctypes.create_unicode_buffer(cmd_line)
    CREATE_SUSPENDED = 0x00000004
    if not k32.CreateProcessW(str(exe_path), cmd_buf, None, None, False, CREATE_SUSPENDED, None, str(cwd), ctypes.byref(si), ctypes.byref(pi)):
        raise RuntimeError(f"CreateProcessW failed: {ctypes.get_last_error()}")

    rmem = None
    ht = None
    try:
        dll_bytes = (str(dll_path) + "\0").encode("utf-16-le")
        rmem = k32.VirtualAllocEx(pi.hProcess, None, len(dll_bytes), 0x3000, 0x04)
        if not rmem:
            raise RuntimeError(f"VirtualAllocEx failed: {ctypes.get_last_error()}")
        written = ctypes.c_size_t(0)
        if not k32.WriteProcessMemory(pi.hProcess, rmem, dll_bytes, len(dll_bytes), ctypes.byref(written)) or written.value != len(dll_bytes):
            raise RuntimeError(f"WriteProcessMemory failed: {ctypes.get_last_error()}")
        p_ll = k32.GetProcAddress(k32.GetModuleHandleW("kernel32.dll"), b"LoadLibraryW")
        if not p_ll:
            raise RuntimeError(f"GetProcAddress(LoadLibraryW) failed: {ctypes.get_last_error()}")
        ht = k32.CreateRemoteThread(pi.hProcess, None, 0, p_ll, rmem, 0, None)
        if not ht:
            raise RuntimeError(f"CreateRemoteThread failed: {ctypes.get_last_error()}")
        wait_res = k32.WaitForSingleObject(ht, timeout_ms)
        if wait_res != 0:
            raise RuntimeError(f"Injected LoadLibraryW did not finish cleanly (wait_res=0x{wait_res:x})")
        exit_code = wt.DWORD(0)
        if k32.GetExitCodeThread(ht, ctypes.byref(exit_code)) and exit_code.value == 0:
            print(f"[WARN] LoadLibraryW returned low-32=0 for {dll_path.name}; verifica el log.")
        k32.CloseHandle(ht)
        ht = None
        k32.VirtualFreeEx(pi.hProcess, rmem, 0, 0x8000)
        rmem = None

        if resume:
            if k32.ResumeThread(pi.hThread) == 0xFFFFFFFF:
                raise RuntimeError(f"ResumeThread failed: {ctypes.get_last_error()}")
            if wait_exit:
                k32.WaitForSingleObject(pi.hProcess, 0xFFFFFFFF)
            k32.CloseHandle(pi.hThread)
            k32.CloseHandle(pi.hProcess)
            return pi.dwProcessId, None, None
        return pi.dwProcessId, pi.hProcess, pi.hThread
    except Exception:
        if ht:
            k32.CloseHandle(ht)
        if rmem:
            k32.VirtualFreeEx(pi.hProcess, rmem, 0, 0x8000)
        k32.TerminateProcess(pi.hProcess, 1)
        k32.CloseHandle(pi.hThread)
        k32.CloseHandle(pi.hProcess)
        raise


def detect_hardware_profile() -> dict:
    """Detect system RAM (GB), dedicated GPU VRAM (GB, >4GB safe via registry), and CPU threads."""
    ram_gb = round(psutil.virtual_memory().total / (1024 ** 3), 1)
    cpu_threads = os.cpu_count() or 4
    vram_bytes = 0
    gpu_name = "Unknown"
    try:
        import winreg
        base_key = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}"
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base_key) as cls_key:
            idx = 0
            while True:
                try:
                    sub_name = winreg.EnumKey(cls_key, idx)
                    idx += 1
                except OSError:
                    break
                if not sub_name.isdigit():
                    continue
                try:
                    with winreg.OpenKey(cls_key, sub_name) as dev_key:
                        cur_vram = 0
                        for val_name in ("HardwareInformation.qwMemorySize", "HardwareInformation.MemorySize"):
                            try:
                                val, _ = winreg.QueryValueEx(dev_key, val_name)
                                if isinstance(val, int) and val > cur_vram:
                                    cur_vram = val
                                elif isinstance(val, (bytes, bytearray)) and len(val) >= 4:
                                    parsed = int.from_bytes(val[:8] if len(val) >= 8 else val[:4], "little")
                                    if parsed > cur_vram:
                                        cur_vram = parsed
                            except OSError:
                                pass
                        if cur_vram > vram_bytes:
                            vram_bytes = cur_vram
                            try:
                                desc, _ = winreg.QueryValueEx(dev_key, "DriverDesc")
                                if desc:
                                    gpu_name = str(desc)
                            except OSError:
                                pass
                except OSError:
                    pass
    except Exception:
        pass

    vram_gb = round(vram_bytes / (1024 ** 3), 1) if vram_bytes > 0 else 4.0
    return {
        "ram_gb": ram_gb,
        "vram_gb": vram_gb,
        "cpu_threads": cpu_threads,
        "gpu_name": gpu_name,
    }
