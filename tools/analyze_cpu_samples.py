"""Resolve and analyze 1 kHz GameThread CPU samples captured in turbo/cpu_samples.bin."""
from __future__ import annotations

import argparse
import ctypes
import ctypes.wintypes as wt
import struct
import sys
from collections import Counter
from pathlib import Path

import pefile

REPO_ROOT = Path(__file__).resolve().parent.parent
TURBO_DIR = REPO_ROOT / "turbo"
sys.path.insert(0, str(TURBO_DIR))

from paths import detect_ark_root, get_default_vault_root  # noqa: E402
from win32_utils import SYMBOL_INFO, _make_dbghelp  # noqa: E402

ARK_ROOT = detect_ark_root()
ARK_BIN = ARK_ROOT / "ShooterGame" / "Binaries" / "Win64"
EXE_PATH = ARK_BIN / "ShooterGame.exe"
PDB_PATH = ARK_BIN / "ShooterGame.pdb"
VAULT_ROOT = get_default_vault_root(ARK_ROOT)

HDR_FMT = "<8sIIIIQ"
HDR_SIZE = struct.calcsize(HDR_FMT)
REC_FMT = "<IHHIIIIII"
REC_SIZE = struct.calcsize(REC_FMT)

PRELOAD_MARKERS = (
    "FAsyncPackage::",
    "ULinkerLoad::",
    "LoadPackage",
    "AsyncLoadGameMedia",
    "FlushAsyncLoading",
    "ProcessAsyncLoading",
    "StaticAllocateObject",
    "StaticConstructObject",
)

IDLE_MARKERS = (
    "FEventWin::Wait",
    "FPlatformProcess::Sleep",
    "FD3D11Viewport::Present",
    "FSlateApplication::Tick",
    "FEngineLoop::Tick",
)


def load_samples(path: Path) -> tuple[dict, list[tuple]]:
    raw = path.read_bytes()
    if len(raw) < HDR_SIZE:
        raise ValueError(f"{path} is truncated ({len(raw)} bytes)")
    magic, exe_ts, exe_soi, dll_soi, count, _ = struct.unpack_from(HDR_FMT, raw, 0)
    if magic != b"ARKSMP01":
        raise ValueError(f"Bad magic {magic!r} in {path}")
    max_cnt = (len(raw) - HDR_SIZE) // REC_SIZE
    count = min(count, max_cnt)
    recs = []
    off = HDR_SIZE
    for _ in range(count):
        ms, lm_seq, flags, rip, c0, c1, c2, c3, c4 = struct.unpack_from(REC_FMT, raw, off)
        recs.append((ms, lm_seq, flags, rip, (c0, c1, c2, c3, c4)))
        off += REC_SIZE
    hdr = {"exe_ts": exe_ts, "exe_soi": exe_soi, "dll_soi": dll_soi, "count": count}
    return hdr, recs


def resolve_rvas(rvas: set[int]) -> dict[int, str]:
    pdb_dir = ARK_BIN if PDB_PATH.exists() else (VAULT_ROOT / "dev")
    if not (pdb_dir / "ShooterGame.pdb").exists():
        raise FileNotFoundError(f"Missing ShooterGame.pdb in {pdb_dir}")
    pe = pefile.PE(str(EXE_PATH), fast_load=True)
    img_size = pe.OPTIONAL_HEADER.SizeOfImage

    dbg = _make_dbghelp()
    dbg.SymFromAddr.argtypes = [
        wt.HANDLE,
        ctypes.c_uint64,
        ctypes.POINTER(ctypes.c_uint64),
        ctypes.POINTER(SYMBOL_INFO),
    ]
    dbg.SymFromAddr.restype = wt.BOOL

    h = wt.HANDLE(0x7123)
    dbg.SymSetOptions(0x00000002 | 0x00000004)
    if not dbg.SymInitializeW(h, str(pdb_dir), False):
        raise RuntimeError("SymInitializeW failed")
    base = dbg.SymLoadModuleExW(h, None, str(EXE_PATH), None, 0x140000000, img_size, None, 0)
    if not base:
        dbg.SymCleanup(h)
        raise RuntimeError("SymLoadModuleExW failed")

    resolved: dict[int, str] = {}
    si = SYMBOL_INFO()
    si.SizeOfStruct = 88
    si.MaxNameLen = 512
    disp = ctypes.c_uint64(0)
    try:
        for rva in rvas:
            if rva == 0 or rva == 0xFFFFFFFF:
                continue
            if dbg.SymFromAddr(h, base + rva, ctypes.byref(disp), ctypes.byref(si)):
                resolved[rva] = si.Name.decode("utf-8", errors="replace")
            else:
                resolved[rva] = f"ShooterGame+0x{rva:x}"
    finally:
        dbg.SymCleanup(h)
    return resolved


def shorten(name: str, limit: int = 86) -> str:
    if len(name) <= limit:
        return name
    return name[: limit - 3] + "..."


def categorize(fn: str) -> str:
    if fn.startswith("[ark_turbo.dll]"):
        return "VFS (ark_turbo.dll)"
    if fn.startswith("[EXTERNAL]"):
        return "OS / Kernel / External DLL"
    low = fn.lower()
    if "fname" in low or "nameentry" in low or "fnamemap" in low:
        return "FName / String Hashing"
    if "malloc" in low or "free" in low or "realloc" in low or "fmemory" in low or "resizeallocation" in low or "memcpy" in low or "memmove" in low or "memset" in low:
        return "Memory Alloc / Copy"
    if "uobjecthash" in low or "staticfindobject" in low or "staticallocateobject" in low or "staticconstructobject" in low or "fuobjectarray" in low or "hashobject" in low or "makeuniqueobjectname" in low:
        return "UObject Alloc & HashTables"
    if "blueprint" in low or "kismet" in low or "regenerate" in low or "referencefinder" in low or "fbytecode" in low or "usstruct::link" in low or "ustruct::link" in low:
        return "Blueprint / Struct Link"
    if "linker" in low or "serialize" in low or "preload" in low or "farchive" in low or "asyncpackage" in low or "loadpackage" in low or "packagename" in low or "property" in low:
        return "LinkerLoad / Serialization"
    if "postload" in low or "shader" in low or "texture" in low or "rhi" in low or "render" in low or "material" in low:
        return "PostLoad / Texture / Shader"
    if "physx" in low or "bodyinstance" in low or "collision" in low:
        return "PhysX / Collision"
    return "Other UE4 CPU"


def analyze_window(title: str, recs: list[tuple], sym_map: dict[int, str], top_n: int = 35):
    print(f"\n{'=' * 96}")
    print(f" {title}")
    print(f"{'=' * 96}")
    if not recs:
        print("  (no samples)")
        return

    t0 = recs[0][0]
    t1 = recs[-1][0]
    wall_s = max((t1 - t0) / 1000.0, 0.001)
    n = len(recs)
    hz = n / wall_s

    self_cnt: Counter[str] = Counter()
    incl_cnt: Counter[str] = Counter()
    ext_caller_cnt: Counter[str] = Counter()
    cat_cnt: Counter[str] = Counter()
    n_exe = n_dll = n_ext = 0

    for _, _, flags, rip, callers in recs:
        if flags & 0x0004:
            c0_name = sym_map.get(callers[0], "unknown") if callers[0] else "unknown"
            fn = f"[ark_turbo.dll] <- {shorten(c0_name, 56)}"
            n_dll += 1
        elif (flags & 0x0008) or rip == 0xFFFFFFFF:
            c0_name = sym_map.get(callers[0], "unknown") if callers[0] else "unknown"
            fn = f"[EXTERNAL] <- {shorten(c0_name, 64)}"
            ext_caller_cnt[c0_name] += 1
            n_ext += 1
        else:
            fn = sym_map.get(rip, f"ShooterGame+0x{rip:x}")
            n_exe += 1

        self_cnt[fn] += 1
        cat_cnt[categorize(fn)] += 1

        seen = {fn}
        for crva in callers:
            if crva:
                cname = sym_map.get(crva, f"ShooterGame+0x{crva:x}")
                seen.add(cname)
        for s in seen:
            incl_cnt[s] += 1

    print(
        f"  Samples: {n:,} | Window: {t0/1000.0:.2f}s -> {t1/1000.0:.2f}s ({wall_s:.2f}s wall, {hz:.0f} Hz) | "
        f"EXE={n_exe*100.0/n:.1f}% DLL={n_dll*100.0/n:.1f}% EXT={n_ext*100.0/n:.1f}%"
    )

    print("\n  [CATEGORY BREAKDOWN (SELF TIME)]")
    for cat, cnt in cat_cnt.most_common():
        pct = cnt * 100.0 / n
        est = wall_s * cnt / n
        print(f"    {pct:5.1f}% | {est:5.2f}s | {cnt:6d} | {cat}")

    print(f"\n  [TOP {top_n} SELF-TIME HOTSPOTS]")
    for fn, cnt in self_cnt.most_common(top_n):
        pct = cnt * 100.0 / n
        est = wall_s * cnt / n
        print(f"    {pct:5.1f}% | {est:5.2f}s | {cnt:6d} | {shorten(fn)}")

    print("\n  [TOP 25 INCLUSIVE CALL-STACK PRESENCE (RIP + TOP 1KB STACK)]")
    for fn, cnt in incl_cnt.most_common(25):
        if fn.startswith("[EXTERNAL]"):
            continue
        pct = cnt * 100.0 / n
        est = wall_s * cnt / n
        print(f"    {pct:5.1f}% | {est:5.2f}s | {cnt:6d} | {shorten(fn)}")


def main():
    ap = argparse.ArgumentParser(description="Analyze 1 kHz GameThread CPU samples against ShooterGame.pdb")
    ap.add_argument("sample_file", nargs="?", default=str(TURBO_DIR / "cpu_samples.bin"))
    ap.add_argument("--top", type=int, default=35)
    args = ap.parse_args()

    sample_path = Path(args.sample_file)
    if not sample_path.exists():
        raise FileNotFoundError(f"Missing {sample_path}. Run: turbo_manager.py launch --sample-cpu")

    hdr, recs = load_samples(sample_path)
    print(f"[SAMPLES] Loaded {hdr['count']:,} records from {sample_path} (exe_ts=0x{hdr['exe_ts']:08x})")

    rvas: set[int] = set()
    for _, _, flags, rip, callers in recs:
        if not (flags & 0x000C) and rip != 0xFFFFFFFF:
            rvas.add(rip)
        for c in callers:
            if c:
                rvas.add(c)

    print(f"[PDB] Resolving {len(rvas):,} unique RVAs from ShooterGame.pdb...")
    sym_map = resolve_rvas(rvas)

    # Split into phases:
    # 1) Preload window: loadmap_seq == 1 and in_loadmap == 0, starting where sustained preload begins
    seq1_out = [r for r in recs if r[1] == 1 and not (r[2] & 0x0001)]
    is_preload_flags = []
    for _, _, flags, rip, callers in seq1_out:
        names = []
        if not (flags & 0x000C) and rip in sym_map:
            names.append(sym_map[rip])
        for c in callers:
            if c in sym_map:
                names.append(sym_map[c])
        is_preload_flags.append(any(any(m in nm for m in PRELOAD_MARKERS) for nm in names))

    preload_start_idx = None
    win = 40
    run_sum = sum(is_preload_flags[:win])
    for i in range(len(is_preload_flags)):
        if run_sum >= 12:
            preload_start_idx = i
            break
        if i + win < len(is_preload_flags):
            run_sum += is_preload_flags[i + win] - is_preload_flags[i]
    if preload_start_idx is None:
        for i, flag in enumerate(is_preload_flags):
            if flag:
                preload_start_idx = i
                break

    preload_recs = seq1_out[preload_start_idx:] if preload_start_idx is not None else seq1_out
    loadmap1_recs = [r for r in recs if r[1] == 1 and (r[2] & 0x0001)]
    loadmap2_recs = [r for r in recs if r[1] == 2 and (r[2] & 0x0001)]

    if preload_recs:
        analyze_window("PRELOAD GLOBAL (PrimalGameData, loadmap_seq=1 active)", preload_recs, sym_map, top_n=args.top)
    if loadmap2_recs:
        analyze_window("LOADMAP THE ISLAND (loadmap_seq=2, in_loadmap=1)", loadmap2_recs, sym_map, top_n=25)
    if not preload_recs and not loadmap2_recs and loadmap1_recs:
        analyze_window("LOADMAP MAINMENU (smoke test)", loadmap1_recs, sym_map, top_n=20)


if __name__ == "__main__":
    main()
