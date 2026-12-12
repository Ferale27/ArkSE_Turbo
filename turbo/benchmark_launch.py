import sys
import time
import argparse
import subprocess
from pathlib import Path
import psutil

TURBO_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TURBO_DIR))
import turbo_manager as tm


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--duration", type=int, default=45)
    ap.add_argument("--stop-on-loadmap", action="store_true")
    ap.add_argument("--loadmaps", type=int, default=1, help="Number of LoadMap END events to wait for")
    ap.add_argument("--profile-cpu", action="store_true")
    args = ap.parse_args()

    log_path = TURBO_DIR / "ark_turbo.log"
    if log_path.exists():
        log_path.unlink()

    t0 = time.perf_counter()
    pid = tm.cmd_launch(["TheIsland?listen", "-Windowed", "-ResX=1024", "-ResY=576"], wait_exit=False, profile_cpu=args.profile_cpu)
    proc = psutil.Process(pid)
    proc.cpu_percent(interval=None)

    last_print = 0.0
    load_done = False
    while proc.is_running():
        try:
            if proc.status() == psutil.STATUS_ZOMBIE:
                break
            elapsed = time.perf_counter() - t0
            cpu = proc.cpu_percent(interval=None)
            mem = proc.memory_info()
            io = proc.io_counters()
            if elapsed - last_print >= 5.0:
                last_print = elapsed
                print(f"  t={elapsed:6.1f}s | CPU={cpu:5.1f}% | RAM={mem.rss/1048576:6.0f} MB | Thr={proc.num_threads():3d} | IO_Read={io.read_bytes/1048576:7.1f} MB", flush=True)

            if args.stop_on_loadmap and log_path.exists():
                txt = log_path.read_text(encoding="utf-8", errors="ignore")
                if txt.count("UEngine::LoadMap END") >= args.loadmaps and not load_done:
                    load_done = True
                    print(f"\n[SUCCESS] LoadMap END detected at t={elapsed:.2f}s! Holding 5s...", flush=True)
                    time.sleep(5.0)
                    subprocess.run(["taskkill", "/PID", str(pid)], capture_output=True)
                    try:
                        proc.wait(timeout=6)
                    except psutil.TimeoutExpired:
                        proc.terminate()
                    break

            if elapsed >= args.duration:
                print(f"\n[INFO] Duration {args.duration}s reached; closing...", flush=True)
                subprocess.run(["taskkill", "/PID", str(pid)], capture_output=True)
                try:
                    proc.wait(timeout=6)
                except psutil.TimeoutExpired:
                    proc.terminate()
                break
            time.sleep(0.5)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            break

    total_dt = time.perf_counter() - t0
    print(f"\n=== BENCHMARK FINISHED (total={total_dt:.2f}s) ===")
    if log_path.exists():
        print("=== ark_turbo.log ===")
        print(log_path.read_text(encoding="utf-8", errors="ignore"))


if __name__ == "__main__":
    main()
