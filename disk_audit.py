import os
import sys
import json
import zlib
import time
import struct
import ctypes
from pathlib import Path
from collections import defaultdict

ARK_ROOT = Path(os.environ.get("ARK_ROOT", r"D:\SteamLibrary\steamapps\common\ARK"))
FILE_ATTRIBUTE_COMPRESSED = 0x0800
FILE_ATTRIBUTE_SPARSE_FILE = 0x0200


def fmt_gb(b: int) -> str:
    return f"{b / (1024**3):.2f} GB"


def fmt_mb(b: int) -> str:
    return f"{b / (1024**2):.1f} MB"


def detect_ue_compression(path: Path) -> str:
    """Inspect magic bytes / header of .uasset / .umap / .z files."""
    try:
        with open(path, "rb") as f:
            hdr = f.read(16)
        if len(hdr) < 4:
            return "tiny"
        magic = struct.unpack("<I", hdr[:4])[0]
        if magic == 0x9E2A83C1:
            return "UE_PKG_RAW"
        if magic == 0xC1832A9E:
            return "UE_PKG_BE"
        # ARK .z compressed chunk magic is often 0x9E2A83C1 or zlib 0x78 0x9C
        if hdr[:2] in (b"\x78\x9c", b"\x78\x01", b"\x78\xda"):
            return "ZLIB_RAW"
        return f"0x{magic:08X}"
    except Exception:
        return "err"


def sample_compressibility(paths, max_bytes=4 * 1024 * 1024):
    raw_total = 0
    comp_total = 0
    for p in paths:
        try:
            with open(p, "rb") as f:
                chunk = f.read(min(512 * 1024, max_bytes - raw_total))
            if not chunk:
                continue
            raw_total += len(chunk)
            comp_total += len(zlib.compress(chunk, level=6))
            if raw_total >= max_bytes:
                break
        except Exception:
            pass
    if raw_total == 0:
        return 1.0
    return comp_total / raw_total


def parse_mod_name(mod_dir: Path) -> str:
    # Try .mod file in Mods/ or mod.info / modmeta.info inside mod_dir
    parent_mod = mod_dir.parent / f"{mod_dir.name}.mod"
    for candidate in [parent_mod, mod_dir / "mod.info", mod_dir / "modmeta.info"]:
        if candidate.exists():
            try:
                data = candidate.read_bytes()
                # Extract readable ASCII runs
                runs = []
                cur = []
                for b in data[:512]:
                    if 32 <= b < 127:
                        cur.append(chr(b))
                    else:
                        if len(cur) >= 4:
                            runs.append("".join(cur))
                        cur = []
                if len(cur) >= 4:
                    runs.append("".join(cur))
                if runs:
                    return " | ".join(runs[:3])
            except Exception:
                pass
    return ""


def audit_ark(root: Path):
    t0 = time.perf_counter()
    ext_stats = defaultdict(lambda: [0, 0])  # ext -> [count, bytes]
    content_stats = defaultdict(lambda: [0, 0])
    seekfree_stats = defaultdict(lambda: [0, 0])
    mod_stats = {}
    zero_files = []
    compressed_cnt = 0
    compressed_bytes = 0
    total_files = 0
    total_bytes = 0
    samples_by_ext = defaultdict(list)

    stack = [str(root)]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for e in it:
                    if e.is_dir(follow_symlinks=False):
                        stack.append(e.path)
                    elif e.is_file(follow_symlinks=False):
                        st = e.stat(follow_symlinks=False)
                        sz = st.st_size
                        total_files += 1
                        total_bytes += sz
                        attrs = getattr(st, "st_file_attributes", 0)
                        if attrs & FILE_ATTRIBUTE_COMPRESSED:
                            compressed_cnt += 1
                            compressed_bytes += sz
                        if sz == 0:
                            zero_files.append(e.path)

                        name = e.name
                        lower = name.lower()
                        if lower.endswith(".uasset.z") or lower.endswith(".umap.z"):
                            ext = "." + ".".join(lower.split(".")[-2:])
                        else:
                            ext = os.path.splitext(lower)[1] or "(none)"

                        ext_stats[ext][0] += 1
                        ext_stats[ext][1] += sz
                        if len(samples_by_ext[ext]) < 15 and sz > 65536:
                            samples_by_ext[ext].append(Path(e.path))

                        rel = os.path.relpath(e.path, str(root))
                        parts = rel.split(os.sep)
                        if len(parts) >= 3 and parts[0] == "ShooterGame":
                            if parts[1] == "Content":
                                content_stats[parts[2]][0] += 1
                                content_stats[parts[2]][1] += sz
                                if parts[2] == "Mods" and len(parts) >= 4:
                                    m = parts[3]
                                    if m not in mod_stats:
                                        mod_stats[m] = [0, 0]
                                    mod_stats[m][0] += 1
                                    mod_stats[m][1] += sz
                            elif parts[1] == "SeekFreeContent":
                                seekfree_stats[parts[2]][0] += 1
                                seekfree_stats[parts[2]][1] += sz
        except Exception as ex:
            print(f"[WARN] {cur}: {ex}")

    dt = time.perf_counter() - t0
    print(f"=== ARK DISK AUDIT ({root}) ===")
    print(f"Scan time       : {dt:.2f}s")
    print(f"Total files     : {total_files:,}")
    print(f"Total size      : {fmt_gb(total_bytes)} ({total_bytes:,} bytes)")
    print(f"NTFS compressed : {compressed_cnt:,} files ({fmt_gb(compressed_bytes)})")
    print(f"Zero-byte files : {len(zero_files)}")
    for z in zero_files[:15]:
        print(f"  [0B] {z}")

    print("\n--- TOP FILE EXTENSIONS (Count | Size | Sample Compressibility) ---")
    for ext, (cnt, sz) in sorted(ext_stats.items(), key=lambda x: -x[1][1])[:20]:
        ratio = sample_compressibility(samples_by_ext.get(ext, []))
        hdrs = set(detect_ue_compression(p) for p in samples_by_ext.get(ext, [])[:5])
        print(f"  {ext:12s} | {cnt:8,d} files | {fmt_gb(sz):>10s} | zlib_ratio={ratio:.2f} | hdr={','.join(sorted(hdrs)) or '-'}")

    print("\n--- ShooterGame/Content BREAKDOWN ---")
    for k, (cnt, sz) in sorted(content_stats.items(), key=lambda x: -x[1][1]):
        if sz > 10 * 1024**2 or cnt > 50:
            print(f"  {k:24s} | {cnt:8,d} files | {fmt_gb(sz):>10s}")

    print("\n--- ShooterGame/SeekFreeContent BREAKDOWN ---")
    for k, (cnt, sz) in sorted(seekfree_stats.items(), key=lambda x: -x[1][1]):
        print(f"  {k:24s} | {cnt:8,d} files | {fmt_gb(sz):>10s}")

    print("\n--- ShooterGame/Content/Mods BREAKDOWN ---")
    mods_root = root / "ShooterGame" / "Content" / "Mods"
    for k, (cnt, sz) in sorted(mod_stats.items(), key=lambda x: -x[1][1]):
        mpath = mods_root / k
        info = parse_mod_name(mpath) if mpath.is_dir() else ""
        print(f"  {k:20s} | {cnt:7,d} files | {fmt_gb(sz):>10s} | {info}")

    # Check SeekFreeContent vs Content overlap on Maps
    sf_maps = root / "ShooterGame" / "SeekFreeContent" / "Maps"
    c_maps = root / "ShooterGame" / "Content" / "Maps"
    print("\n--- SeekFreeContent/Maps SUBDIRS ---")
    if sf_maps.exists():
        for d in sorted(sf_maps.iterdir()):
            if d.is_dir():
                sub_sz = sum(f.stat().st_size for f in d.rglob("*") if f.is_file())
                sub_cnt = sum(1 for f in d.rglob("*") if f.is_file())
                print(f"  {d.name:24s} | {sub_cnt:6,d} files | {fmt_gb(sub_sz):>10s}")

    # Check PDB / Server binaries size
    bin_dir = root / "ShooterGame" / "Binaries" / "Win64"
    print("\n--- LARGE NON-ASSET FILES IN Binaries/Win64 (>10 MB) ---")
    for f in sorted(bin_dir.iterdir(), key=lambda p: -p.stat().st_size if p.is_file() else 0):
        if f.is_file() and f.stat().st_size > 10 * 1024**2:
            print(f"  {f.name:30s} | {fmt_mb(f.stat().st_size):>10s}")

    # Save JSON report
    out = Path(__file__).resolve().parent / "disk_audit_report.json"
    out.write_text(json.dumps({
        "total_files": total_files,
        "total_bytes": total_bytes,
        "compressed_files": compressed_cnt,
        "zero_files": zero_files,
        "extensions": {k: {"count": v[0], "bytes": v[1]} for k, v in ext_stats.items()},
        "content": {k: {"count": v[0], "bytes": v[1]} for k, v in content_stats.items()},
        "seekfree": {k: {"count": v[0], "bytes": v[1]} for k, v in seekfree_stats.items()},
        "mods": {k: {"count": v[0], "bytes": v[1]} for k, v in mod_stats.items()},
    }, indent=2), encoding="utf-8")
    print(f"\nReport saved to {out}")


if __name__ == "__main__":
    audit_ark(ARK_ROOT)
