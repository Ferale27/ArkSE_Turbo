import os
import sys
import json
import time
import ctypes
import ctypes.wintypes as wt
import argparse
from datetime import datetime
from pathlib import Path

import pefile
import psutil
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

ARK_ROOT = Path(os.environ.get("ARK_ROOT", r"D:\SteamLibrary\steamapps\common\ARK"))
ARK_BIN = ARK_ROOT / "ShooterGame" / "Binaries" / "Win64"
EXE_PATH = ARK_BIN / "ShooterGame.exe"
PROF_DIR = Path(__file__).resolve().parent
DLL_PATH = PROF_DIR / "ark_prof.dll"

HOOK_TARGETS = [
    ("PreInit", "FEngineLoop::PreInit"),
    ("LoopInit", "FEngineLoop::Init"),
    ("GameEngineInit", "UGameEngine::Init"),
    ("LoadMap", "UEngine::LoadMap"),
    ("LoadPackage", "LoadPackage"),
    ("OpenRead", "FWindowsPlatformFile::OpenRead"),
    ("UncompressMemory", "FCompression::UncompressMemory"),
    ("BulkDataLoad", "FUntypedBulkData::LoadDataIntoMemory"),
    ("TryLoadMips", "FTexturePlatformData::TryLoadMips"),
    ("PlayMovie", "FDefaultGameMoviePlayer::PlayMovie"),
    ("WaitMovie", "FDefaultGameMoviePlayer::WaitForMovieToFinish"),
    ("AsyncTick", "FAsyncPackage::Tick"),
    ("RedirectorSerialize", "FOutputDeviceRedirector::Serialize"),
]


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


def resolve_hooks():
    pe = pefile.PE(str(EXE_PATH), fast_load=True)
    raw = EXE_PATH.read_bytes()
    img_size = pe.OPTIONAL_HEADER.SizeOfImage

    dbghelp = ctypes.WinDLL("dbghelp.dll", use_last_error=True)
    dbghelp.SymLoadModuleExW.argtypes = [wt.HANDLE, wt.HANDLE, wt.LPCWSTR, wt.LPCWSTR, ctypes.c_uint64, wt.DWORD, ctypes.c_void_p, wt.DWORD]
    dbghelp.SymLoadModuleExW.restype = ctypes.c_uint64
    dbghelp.SymFromName.argtypes = [wt.HANDLE, wt.LPCSTR, ctypes.POINTER(SYMBOL_INFO)]
    dbghelp.SymFromName.restype = wt.BOOL

    hProc = wt.HANDLE(0x7171)
    dbghelp.SymSetOptions(0x00000002 | 0x00000004)
    if not dbghelp.SymInitializeW(hProc, str(ARK_BIN), False):
        raise RuntimeError(f"SymInitializeW failed: {ctypes.get_last_error()}")
    base = dbghelp.SymLoadModuleExW(hProc, None, str(EXE_PATH), None, 0x140000000, img_size, None, 0)
    if not base:
        raise RuntimeError(f"SymLoadModuleExW failed: {ctypes.get_last_error()}")

    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = False
    hooks = []
    for key, sym in HOOK_TARGETS:
        si = SYMBOL_INFO()
        si.SizeOfStruct = 88
        si.MaxNameLen = 512
        if not dbghelp.SymFromName(hProc, sym.encode("utf-8"), ctypes.byref(si)):
            print(f"[WARN] Symbol not found: {sym}")
            continue
        rva = si.Address - base
        off = pe.get_offset_from_rva(rva)
        code = raw[off:off + 36]
        cum = 0
        safe = True
        for ins in md.disasm(code, 0x140000000 + rva):
            if "rip" in ins.op_str.lower() or ins.mnemonic in ("call", "jmp") or ins.mnemonic.startswith("j"):
                if cum < 14:
                    safe = False
                    break
            cum += ins.size
            if cum >= 14:
                break
        if safe and 14 <= cum <= 32:
            hooks.append((key, rva, cum, sym))
        else:
            print(f"[WARN] Skipping {sym} (cannot safely steal >=14 bytes: cum={cum}, safe={safe})")

    dbghelp.SymCleanup(hProc)
    return hooks


def launch_and_profile(extra_args: list[str], timeout_sec: int | None, stop_on_loadmap: bool = False):
    if not DLL_PATH.exists():
        raise FileNotFoundError(f"Missing {DLL_PATH}; compile ark_prof.c first.")

    run_id = datetime.now().strftime("%Y%m%d_%H%M%S")
    run_dir = PROF_DIR / "runs" / run_id
    run_dir.mkdir(parents=True, exist_ok=True)

    print("[1/4] Resolving PDB hooks from ShooterGame.pdb...")
    hooks = resolve_hooks()
    print(f"      Resolved {len(hooks)}/{len(HOOK_TARGETS)} UE4 hooks cleanly.")

    cfg_path = run_dir / "ark_prof_config.txt"
    cfg_lines = [f"OUT_DIR={run_dir}"]
    for key, rva, stolen, sym in hooks:
        cfg_lines.append(f"HOOK={key}|0x{rva:x}|{stolen}")
    cfg_path.write_text("\n".join(cfg_lines) + "\n", encoding="utf-8")

    # Build command line (-NoBattlEye is required for user-mode profiling DLL)
    cmd_args = ["-NoBattlEye", "-log", "-FORCELOGFLUSH"] + extra_args
    cmd_line = f'"{EXE_PATH}" ' + " ".join(cmd_args)
    print(f"[2/4] Launching suspended: {cmd_line}")
    print(f"      Trace output dir: {run_dir}")

    # Set ARK_PROF_CFG in current env so child inherits it
    os.environ["ARK_PROF_CFG"] = str(cfg_path)

    k32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)
    k32.CreateProcessW.argtypes = [
        wt.LPCWSTR, wt.LPWSTR, ctypes.c_void_p, ctypes.c_void_p,
        wt.BOOL, wt.DWORD, ctypes.c_void_p, wt.LPCWSTR,
        ctypes.POINTER(STARTUPINFOW), ctypes.POINTER(PROCESS_INFORMATION)
    ]
    k32.CreateProcessW.restype = wt.BOOL
    k32.VirtualAllocEx.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wt.DWORD, wt.DWORD]
    k32.VirtualAllocEx.restype = ctypes.c_void_p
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
    k32.ResumeThread.argtypes = [wt.HANDLE]
    k32.ResumeThread.restype = wt.DWORD

    si = STARTUPINFOW()
    si.cb = ctypes.sizeof(STARTUPINFOW)
    pi = PROCESS_INFORMATION()
    CREATE_SUSPENDED = 0x00000004
    cmd_buf = ctypes.create_unicode_buffer(cmd_line)

    if not k32.CreateProcessW(str(EXE_PATH), cmd_buf, None, None, False, CREATE_SUSPENDED, None, str(ARK_BIN), ctypes.byref(si), ctypes.byref(pi)):
        raise RuntimeError(f"CreateProcessW failed: {ctypes.get_last_error()}")

    print(f"[3/4] Injecting ark_prof.dll into PID {pi.dwProcessId}...")
    dll_bytes = (str(DLL_PATH) + "\0").encode("utf-16-le")
    remote_mem = k32.VirtualAllocEx(pi.hProcess, None, len(dll_bytes), 0x3000, 0x04)
    if not remote_mem:
        raise RuntimeError(f"VirtualAllocEx failed: {ctypes.get_last_error()}")
    written = ctypes.c_size_t(0)
    if not k32.WriteProcessMemory(pi.hProcess, remote_mem, dll_bytes, len(dll_bytes), ctypes.byref(written)):
        raise RuntimeError(f"WriteProcessMemory failed: {ctypes.get_last_error()}")

    h_k32 = k32.GetModuleHandleW("kernel32.dll")
    p_loadlib = k32.GetProcAddress(h_k32, b"LoadLibraryW")
    h_thread = k32.CreateRemoteThread(pi.hProcess, None, 0, p_loadlib, remote_mem, 0, None)
    if not h_thread:
        raise RuntimeError(f"CreateRemoteThread failed: {ctypes.get_last_error()}")
    k32.WaitForSingleObject(h_thread, 15000)
    k32.CloseHandle(h_thread)

    print("[4/4] Resuming ShooterGame.exe and sampling process telemetry...")
    k32.ResumeThread(pi.hThread)

    proc = psutil.Process(pi.dwProcessId)
    proc.cpu_percent(interval=None)
    samples_path = run_dir / "process_samples.csv"
    t_start = time.perf_counter()
    last_summary_print = 0.0

    with open(samples_path, "w", encoding="utf-8") as sf:
        sf.write("elapsed_s,cpu_pct,rss_mb,vms_mb,threads,io_read_mb,io_read_ops,io_other_ops\n")
        while proc.is_running():
            try:
                status = proc.status()
                if status == psutil.STATUS_ZOMBIE:
                    break
                elapsed = time.perf_counter() - t_start
                cpu = proc.cpu_percent(interval=None)
                mem = proc.memory_info()
                io = proc.io_counters()
                nthr = proc.num_threads()
                sf.write(f"{elapsed:.2f},{cpu:.1f},{mem.rss/1048576:.1f},{mem.vms/1048576:.1f},{nthr},{io.read_bytes/1048576:.2f},{io.read_count},{io.other_count}\n")
                sf.flush()

                if elapsed - last_summary_print >= 5.0:
                    last_summary_print = elapsed
                    print(f"  t={elapsed:6.1f}s | CPU={cpu:5.1f}% | RAM={mem.rss/1048576:6.0f} MB | Thr={nthr:3d} | DiskRead={io.read_bytes/1048576:7.1f} MB ({io.read_count:,} ops)")

                # Auto-stop cleanly 5s after LoadMapEnd if --stop-on-loadmap is enabled
                if stop_on_loadmap:
                    trace_p = run_dir / "ark_trace.jsonl"
                    if trace_p.exists() and '"LoadMapEnd"' in trace_p.read_text(encoding="utf-8", errors="ignore"):
                        print(f"[INFO] LoadMapEnd detected at t={elapsed:.1f}s! Waiting 3s for flush then closing...")
                        time.sleep(3.0)
                        import subprocess
                        subprocess.run(["taskkill", "/PID", str(pi.dwProcessId)], capture_output=True)
                        try:
                            proc.wait(timeout=6)
                        except psutil.TimeoutExpired:
                            proc.terminate()
                        break

                if timeout_sec and elapsed >= timeout_sec:
                    print(f"[INFO] Timeout {timeout_sec}s reached; closing ShooterGame.exe gracefully...")
                    import subprocess
                    subprocess.run(["taskkill", "/PID", str(pi.dwProcessId)], capture_output=True)
                    try:
                        proc.wait(timeout=6)
                    except psutil.TimeoutExpired:
                        proc.terminate()
                        try:
                            proc.wait(timeout=3)
                        except psutil.TimeoutExpired:
                            proc.kill()
                    break
                time.sleep(0.25)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                break

    k32.CloseHandle(pi.hThread)
    k32.CloseHandle(pi.hProcess)
    print(f"\nProfiling finished. Run directory: {run_dir}")
    return run_dir


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="ARK Reverse-Engineering Runtime Profiler")
    ap.add_argument("--timeout", type=int, default=None, help="Auto-stop after N seconds (optional)")
    ap.add_argument("--stop-on-loadmap", action="store_true", help="Stop automatically shortly after LoadMapEnd")
    ap.add_argument("--extra", nargs=argparse.REMAINDER, default=[], help="Extra args for ShooterGame.exe (e.g. TheIsland?listen -nomansky)")
    args = ap.parse_args()
    run_dir = launch_and_profile(args.extra, args.timeout, args.stop_on_loadmap)
    # Run analyzer automatically
    from analyze_run import analyze_run
    analyze_run(run_dir)
