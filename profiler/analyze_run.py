import sys
import json
import csv
from pathlib import Path
from collections import defaultdict


def analyze_run(run_dir: Path):
    print(f"\n============================================================")
    print(f"ARK PROFILE ANALYSIS: {run_dir.name}")
    print(f"============================================================")

    summary_file = run_dir / "ark_prof_summary.json"
    if summary_file.exists():
        s = json.loads(summary_file.read_text(encoding="utf-8"))
        w = s["win32"]
        u = s["ue4"]
        print(f"Total Runtime        : {s['elapsed_ms']/1000:.2f} s")
        print("\n--- WIN32 I/O & MODULE SUMMARY ---")
        print(f"  CreateFileW        : {w['createfile_calls']:,} calls ({w['createfile_fail']:,} failed) | {w['createfile_ms']:.1f} ms")
        print(f"  ReadFile           : {w['readfile_calls']:,} calls | {w['readfile_bytes']/1048576:.1f} MB | {w['readfile_ms']:.1f} ms")
        print(f"  GetFileAttributes  : {w['getattr_calls']:,} calls ({w['getattr_fail']:,} failed) | {w['getattr_ms']:.1f} ms")
        print(f"  FindFirstFile      : {w['findfile_calls']:,} calls | {w['findfile_ms']:.1f} ms")
        print(f"  LoadLibrary        : {w['loadlib_calls']:,} calls | {w['loadlib_ms']:.1f} ms")
        print("\n--- UE4 ENGINE SUMMARY ---")
        print(f"  OpenRead (UE4)     : {u['openread_calls']:,} calls ({u['openread_fail']:,} failed) | {u['openread_ms']:.1f} ms")
        print(f"  LoadPackage (Sync) : {u['loadpkg_calls']:,} calls | {u['loadpkg_ms']:.1f} ms")
        print(f"  AsyncPackage::Tick : {u['async_tick_calls']:,} calls | {u['async_tick_ms']:.1f} ms")
        print(f"  UncompressMemory   : {u['uncompress_calls']:,} calls | src={u['uncompress_src_bytes']/1048576:.1f} MB -> dst={u['uncompress_dst_bytes']/1048576:.1f} MB | {u['uncompress_ms']:.1f} ms")
        print(f"  BulkData::LoadMem  : {u['bulkdata_calls']:,} calls | {u['bulkdata_ms']:.1f} ms")
        print(f"  Texture::TryLoadMip: {u['tryloadmips_calls']:,} calls | {u['tryloadmips_ms']:.1f} ms")
        print(f"  UE4 Log Lines      : {u['log_lines']:,}")

    trace_file = run_dir / "ark_trace.jsonl"
    if not trace_file.exists():
        print("[WARN] No ark_trace.jsonl found.")
        return

    phases = []
    file_reads = defaultdict(lambda: [0.0, 0, 0])  # path -> [ms, bytes, ops]
    ext_reads = defaultdict(lambda: [0.0, 0, 0])
    dir_reads = defaultdict(lambda: [0.0, 0, 0])
    load_pkgs = []
    dll_loads = []
    openread_fails = []
    slow_creates = []
    slow_reads = []
    movies = []

    with open(trace_file, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            kind = ev.get("ev")
            t = ev.get("t", 0.0)
            d = ev.get("d", 0.0)
            n = ev.get("n", "")
            a = ev.get("a", 0)
            b = ev.get("b", 0)

            if kind in ("PreInitStart", "PreInitEnd", "LoopInitStart", "LoopInitEnd",
                        "GameEngineInitStart", "GameEngineInitEnd", "LoadMapStart", "LoadMapEnd"):
                phases.append((t, kind, d, n))
            elif kind in ("PlayMovie", "WaitForMovie"):
                movies.append((t, kind, d, a))
            elif kind in ("FileReadSummary", "OpenHandleRead"):
                file_reads[n][0] += d
                file_reads[n][1] += a
                file_reads[n][2] += b
                ext = Path(n).suffix.lower() or "(none)"
                ext_reads[ext][0] += d
                ext_reads[ext][1] += a
                ext_reads[ext][2] += b
                parts = Path(n).parts
                grp = "/".join(parts[-4:-1]) if len(parts) >= 4 else str(Path(n).parent)
                dir_reads[grp][0] += d
                dir_reads[grp][1] += a
                dir_reads[grp][2] += b
            elif kind == "ReadSlow":
                slow_reads.append((d, t, a, n))
            elif kind == "LoadPackage":
                load_pkgs.append((d, t, n, a))
            elif kind in ("LoadLibraryExW", "LoadLibraryW"):
                dll_loads.append((d, t, n, a))
            elif kind == "UE_OpenReadFail":
                openread_fails.append((t, n))
            elif kind in ("CreateFileSlow", "CreateFileFail", "GetAttrSlow", "FindFirstSlow"):
                slow_creates.append((d, t, kind, n))

    if phases or movies:
        print("\n--- ENGINE LIFECYCLE PHASES ---")
        for t, kind, d, n in phases + [(t, k, d, f"ok={a}") for t, k, d, a in movies]:
            print(f"  t={t/1000:7.2f}s | {kind:20s} | dur={d/1000:7.2f}s | {n[:90]}")

    if dll_loads:
        print("\n--- TOP 15 SLOWEST DLL LOADS ---")
        for d, t, n, ok in sorted(dll_loads, reverse=True)[:15]:
            print(f"  {d:8.2f} ms @ t={t/1000:6.2f}s | ok={ok} | {n}")

    if ext_reads:
        print("\n--- DISK READ TIME BY EXTENSION ---")
        for ext, (ms, bytes_, ops) in sorted(ext_reads.items(), key=lambda x: -x[1][0])[:15]:
            mb = bytes_ / 1048576
            mbps = mb / (ms / 1000.0) if ms > 0 else 0
            print(f"  {ext:10s} | {ms/1000:7.2f} s | {mb:8.1f} MB | {ops:7,d} ops | {mbps:6.1f} MB/s")

    if dir_reads:
        print("\n--- TOP 15 SLOWEST DIRECTORIES READ ---")
        for grp, (ms, bytes_, ops) in sorted(dir_reads.items(), key=lambda x: -x[1][0])[:15]:
            print(f"  {ms/1000:7.2f} s | {bytes_/1048576:7.1f} MB | {ops:6,d} ops | {grp}")

    if file_reads:
        print("\n--- TOP 20 SLOWEST INDIVIDUAL FILES READ ---")
        for path, (ms, bytes_, ops) in sorted(file_reads.items(), key=lambda x: -x[1][0])[:20]:
            mb = bytes_ / 1048576
            print(f"  {ms:8.1f} ms | {mb:7.2f} MB ({ops:4d} ops) | {path}")

    if load_pkgs:
        print("\n--- TOP 20 SLOWEST LoadPackage() CALLS ---")
        for d, t, n, ok in sorted(load_pkgs, reverse=True)[:20]:
            print(f"  {d:8.1f} ms @ t={t/1000:6.2f}s | {n}")

    if slow_reads:
        print("\n--- TOP 20 SLOWEST SINGLE ReadFile() CALLS (>=5ms) ---")
        for d, t, bytes_, n in sorted(slow_reads, reverse=True)[:20]:
            print(f"  {d:8.1f} ms @ t={t/1000:6.2f}s | {bytes_/1024:7.1f} KB | {n}")

    if slow_creates:
        print("\n--- TOP 15 SLOWEST METADATA / CREATEFILE CALLS ---")
        for d, t, k, n in sorted(slow_creates, reverse=True)[:15]:
            print(f"  {d:8.1f} ms | {k:14s} | {n}")

    if openread_fails:
        print(f"\n--- SAMPLE UE_OpenRead FAILURES (first {min(15, len(openread_fails))} of {len(openread_fails)}) ---")
        for t, n in openread_fails[:15]:
            print(f"  t={t/1000:6.2f}s | {n}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        runs = sorted((Path(__file__).resolve().parent / "runs").iterdir())
        if not runs:
            print("No runs found.")
            sys.exit(1)
        analyze_run(runs[-1])
    else:
        analyze_run(Path(sys.argv[1]))
