import os
import sys
import time
import argparse
from datetime import datetime
from pathlib import Path

import psutil

PROF_DIR = Path(__file__).resolve().parent
TURBO_DIR = PROF_DIR.parent / "turbo"
sys.path.insert(0, str(TURBO_DIR))
from paths import detect_ark_root
from win32_utils import resolve_symbols_from_pdb, launch_and_inject_dll

ARK_ROOT = detect_ark_root()
ARK_BIN = ARK_ROOT / "ShooterGame" / "Binaries" / "Win64"
EXE_PATH = ARK_BIN / "ShooterGame.exe"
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


def resolve_hooks():
    return resolve_symbols_from_pdb(EXE_PATH, ARK_BIN, HOOK_TARGETS)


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
    print(f"[3/4] Injecting ark_prof.dll and resuming ShooterGame.exe...")
    pid, _, _ = launch_and_inject_dll(EXE_PATH, ARK_BIN, cmd_line, DLL_PATH, wait_exit=False, resume=True)

    print(f"[4/4] Sampling process telemetry for PID {pid}...")
    proc = psutil.Process(pid)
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
                        subprocess.run(["taskkill", "/PID", str(pid)], capture_output=True)
                        try:
                            proc.wait(timeout=6)
                        except psutil.TimeoutExpired:
                            proc.terminate()
                        break

                if timeout_sec and elapsed >= timeout_sec:
                    print(f"[INFO] Timeout {timeout_sec}s reached; closing ShooterGame.exe gracefully...")
                    import subprocess
                    subprocess.run(["taskkill", "/PID", str(pid)], capture_output=True)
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
