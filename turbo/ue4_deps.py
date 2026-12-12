import os
import re
import sys
import json
import time
import struct
import argparse
from pathlib import Path
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor

TURBO_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TURBO_DIR))
from paths import detect_ark_root

GAME_REF_RE = re.compile(rb"/Game/([A-Za-z0-9_./-]+)")

BASE_SEED_PREFIXES = (
    "primalearth/",
    "endgame/",
    "oldassets/",
    "effects/",
    "firepack/",
    "gunimpacts/",
    "mountains/",
    "ocean/",
    "splatterdecals/",
    "steampunk_pack/",
    "ultimate_rocks/",
    "examplecontent/",
    "testassets/",
    "worldsettingsoverrides/",
)

MAP_SEEDS: dict[str, tuple[str, ...]] = {
    "theisland": ("maps/theislandsubmaps/", "maps/theisland_sharedassets/", "theisland"),
    "ragnarok": ("mods/ragnarok/",),
    "thecenter": ("mods/thecenter/",),
    "valguero": ("mods/valguero/", "valguero/"),
    "crystalisles": ("mods/crystalisles/",),
    "lostisland": ("mods/lostisland/", "lostisland/"),
    "fjordurofficial": ("mods/fjordurofficial/", "fjordur/"),
    "scorchedearth": ("scorchedearth/", "maps/scorchedearth/"),
    "aberration": ("aberration/", "maps/aberration/"),
    "extinction": ("extinction/", "maps/extinction/"),
    "genesis": ("genesis/", "maps/genesis/"),
    "genesis2": ("genesis2/", "maps/gen2/"),
}

DLC_DIRS = (
    "genesis2", "genesis", "abyss", "extinction", "aberration",
    "scorchedearth", "reflectioncaptures", "fjordur", "lostisland", "valguero", "mods",
)
OFFICIAL_MAP_MODS = ("ragnarok", "thecenter", "crystalisles", "valguero", "lostisland", "fjordurofficial")


def _read_fstring(buf: bytes, off: int) -> tuple[str, int]:
    if off + 4 > len(buf):
        raise ValueError("EOF reading FString length")
    slen = struct.unpack_from("<i", buf, off)[0]
    off += 4
    if slen == 0:
        return "", off
    if slen > 0:
        end = off + slen
        if end > len(buf):
            raise ValueError("EOF reading ASCII FString")
        return buf[off:end].rstrip(b"\x00").decode("latin-1", errors="ignore"), end
    n = -slen * 2
    end = off + n
    if end > len(buf):
        raise ValueError("EOF reading UTF-16 FString")
    return buf[off:end].decode("utf-16-le", errors="ignore").rstrip("\x00"), end


def parse_ue4_package_header(file_path: Path, imports_only: bool = False) -> tuple[set[str], int] | None:
    """Parse real UE4 FPackageFileSummary (including CustomVersionContainer), NameTable & ImportMap.
    Returns (refs_set, total_header_size) or None if the file is not a standard UE4 package."""
    try:
        sz = file_path.stat().st_size
        if sz < 64:
            return None
        with open(file_path, "rb") as f:
            probe = f.read(min(sz, 4096))
            tag, lver, _, _, _, cv_cnt = struct.unpack_from("<Iiiiii", probe, 0)
            if tag != 0x9E2A83C1 or lver > 0 or cv_cnt < 0 or cv_cnt > 128:
                return None
            off = 24
            for _ in range(cv_cnt):
                off += 20  # GUID(16) + Version(4)
                _, off = _read_fstring(probe, off)
            if off + 4 > len(probe):
                return None
            tot_hdr = struct.unpack_from("<i", probe, off)[0]
            off += 4
            _, off = _read_fstring(probe, off)  # FolderName
            if off + 28 > len(probe):
                return None
            _, name_cnt, name_off, _, _, imp_cnt, imp_off = struct.unpack_from("<Iiiiiii", probe, off)
            if tot_hdr <= 0 or tot_hdr > min(sz, 128 * 1024 * 1024):
                return None
            if name_cnt < 0 or name_off < 0 or name_off >= tot_hdr:
                return None
            if imp_cnt < 0 or imp_off < 0 or imp_off > tot_hdr:
                return None

            f.seek(0)
            hdata = f.read(tot_hdr)
            if len(hdata) < tot_hdr:
                return None

        names: list[str] = []
        p = name_off
        for _ in range(name_cnt):
            s, p = _read_fstring(hdata, p)
            names.append(s)

        refs: set[str] = set()
        if imports_only:
            p = imp_off
            for _ in range(imp_cnt):
                if p + 28 > len(hdata):
                    break
                _, _, _, _, _, on_i, _ = struct.unpack_from("<iiiiiii", hdata, p)
                p += 28
                if 0 <= on_i < len(names):
                    on = names[on_i]
                    if on.startswith("/Game/"):
                        pkg = on[6:].split(".", 1)[0].strip("/")
                        if pkg:
                            refs.add(pkg.lower())
        else:
            for nm in names:
                if nm.startswith("/Game/"):
                    pkg = nm[6:].split(".", 1)[0].strip("/")
                    if pkg:
                        refs.add(pkg.lower())
        return refs, tot_hdr
    except Exception:
        return None


def extract_game_refs(file_path: Path, mode: str = "full") -> set[str]:
    """Extract /Game/... package dependencies using real UE4 header parsing (+ SeekFree body scan in 'full' mode)."""
    refs: set[str] = set()
    try:
        sz = file_path.stat().st_size
        if sz == 0:
            return refs

        imports_only = (mode == "imports")
        parsed = parse_ue4_package_header(file_path, imports_only=imports_only)
        if parsed is not None:
            refs.update(parsed[0])

        is_seekfree = "seekfreecontent" in file_path.as_posix().lower()
        if imports_only:
            # In strict imports mode, only fall back to regex if header could not be parsed
            if parsed is not None:
                return refs

        if is_seekfree and mode == "full":
            with open(file_path, "rb") as f:
                tail = b""
                while True:
                    chunk = f.read(8 * 1024 * 1024)
                    if not chunk:
                        break
                    buf = tail + chunk
                    for m in GAME_REF_RE.finditer(buf):
                        raw = m.group(1).decode("ascii", errors="ignore")
                        pkg = raw.split(".", 1)[0].strip("/")
                        if pkg:
                            refs.add(pkg.lower())
                    tail = buf[-512:] if len(buf) >= 512 else buf
            return refs

        if parsed is None:
            with open(file_path, "rb") as f:
                head = f.read(min(sz, 2 * 1024 * 1024))
            for m in GAME_REF_RE.finditer(head):
                raw = m.group(1).decode("ascii", errors="ignore")
                pkg = raw.split(".", 1)[0].strip("/")
                if pkg:
                    refs.add(pkg.lower())
    except Exception:
        pass
    return refs


def build_asset_index(source_root: Path):
    t0 = time.perf_counter()
    content_dir = source_root / "ShooterGame" / "Content"
    seekfree_dir = source_root / "ShooterGame" / "SeekFreeContent"
    pkg_to_files = defaultdict(list)
    all_files = []
    for base_dir in (content_dir, seekfree_dir):
        if not base_dir.exists():
            continue
        for r, _, files in os.walk(base_dir):
            rp = Path(r)
            rel_dir = rp.relative_to(base_dir)
            for fn in files:
                low = fn.lower()
                if low.endswith(".sm4"):
                    continue
                fp = rp / fn
                sz = fp.stat().st_size
                all_files.append((fp, sz, base_dir == seekfree_dir))
                if low.endswith(".uasset") or low.endswith(".umap"):
                    stem = fn[:-7] if low.endswith(".uasset") else fn[:-5]
                    pkg = (str(rel_dir / stem) if str(rel_dir) != "." else stem).replace("\\", "/").lower()
                    pkg_to_files[pkg].append(fp)
    print(f"Indexed {len(pkg_to_files):,} unique packages ({len(all_files):,} non-SM4 files) from {source_root} in {time.perf_counter()-t0:.2f}s", flush=True)
    return pkg_to_files, all_files


def _scan_pkg_files(args):
    _, paths, mode = args
    refs = set()
    for fp in paths:
        if fp.suffix.lower() in (".uasset", ".umap"):
            refs.update(extract_game_refs(fp, mode=mode))
    return refs


def compute_map_closure(map_name: str = "TheIsland", mode: str = "full", source_root: Path | None = None, out_path: Path | None = None):
    t0 = time.perf_counter()
    root = source_root if source_root is not None else detect_ark_root()
    content_dir = root / "ShooterGame" / "Content"
    seekfree_dir = root / "ShooterGame" / "SeekFreeContent"
    pkg_to_files, all_files = build_asset_index(root)

    map_key = map_name.lower()
    extra_seeds = MAP_SEEDS.get(map_key, (f"maps/{map_key}/", f"mods/{map_key}/", map_key))
    seed_prefixes = BASE_SEED_PREFIXES + tuple(s for s in extra_seeds if s.endswith("/"))
    seed_exact = {s for s in extra_seeds if not s.endswith("/")}

    visited_pkgs = set()
    frontier = []

    for pkg in pkg_to_files:
        if pkg.startswith(seed_prefixes) or pkg in seed_exact:
            visited_pkgs.add(pkg)
            frontier.append(pkg)

    if map_key == "theisland":
        runs_dir = TURBO_DIR.parent / "profiler" / "runs"
        trace_path = None
        if runs_dir.exists():
            for run in reversed(sorted(runs_dir.iterdir())):
                cand = run / "ark_trace.jsonl"
                if cand.is_file():
                    trace_path = cand
                    break
        if trace_path is not None:
            for line in trace_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                if not line.strip():
                    continue
                try:
                    ev = json.loads(line)
                except Exception:
                    continue
                if ev.get("ev") == "LoadPackage":
                    n = ev.get("n", "")
                    if n.startswith("/Game/"):
                        p = n[6:].split(".", 1)[0].strip("/").lower()
                        if p in pkg_to_files and p not in visited_pkgs:
                            visited_pkgs.add(p)
                            frontier.append(p)

    print(f"Map={map_name} Mode={mode}: seeded {len(frontier):,} packages; walking dependency graph (BFS waves)...", flush=True)
    wave = 0
    with ThreadPoolExecutor(max_workers=4) as pool:
        while frontier:
            wave += 1
            tasks = [(p, pkg_to_files[p], mode) for p in frontier]
            next_frontier = []
            for refs in pool.map(_scan_pkg_files, tasks, chunksize=64):
                for ref in refs:
                    if ref not in visited_pkgs and ref in pkg_to_files:
                        visited_pkgs.add(ref)
                        next_frontier.append(ref)
            print(f"  Wave {wave}: scanned {len(frontier):,} pkgs -> discovered {len(next_frontier):,} new (total {len(visited_pkgs):,})", flush=True)
            frontier = next_frontier

    print(f"Dependency walk done in {time.perf_counter()-t0:.2f}s! Total reachable packages: {len(visited_pkgs):,}", flush=True)

    stats = {d: {"keep_cnt": 0, "keep_bytes": 0, "drop_cnt": 0, "drop_bytes": 0} for d in DLC_DIRS}
    keep_paths = []
    drop_paths = defaultdict(list)

    for fp, sz, is_sf in all_files:
        base = seekfree_dir if is_sf else content_dir
        rel = fp.relative_to(base)
        parts = [p.lower() for p in rel.parts]
        top = parts[0]
        if top == "mods" and len(parts) >= 2 and parts[1] not in OFFICIAL_MAP_MODS:
            continue
        low = fp.name.lower()
        if low.endswith(".uasset") or low.endswith(".umap"):
            stem = fp.name[:-7] if low.endswith(".uasset") else fp.name[:-5]
            pkg = (str(rel.parent / stem) if str(rel.parent) != "." else stem).replace("\\", "/").lower()
        else:
            pkg = None

        if top in DLC_DIRS:
            rel_ark = fp.relative_to(root).as_posix()
            if pkg and pkg in visited_pkgs:
                stats[top]["keep_cnt"] += 1
                stats[top]["keep_bytes"] += sz
                keep_paths.append(rel_ark)
            else:
                stats[top]["drop_cnt"] += 1
                stats[top]["drop_bytes"] += sz
                drop_paths[top].append(rel_ark)

    print(f"\n=== DLC DEPENDENCY CLOSURE FOR {map_name.upper()} (mode={mode}) ===", flush=True)
    tot_keep = tot_drop = 0
    for d in DLC_DIRS:
        s = stats[d]
        tot_keep += s["keep_bytes"]
        tot_drop += s["drop_bytes"]
        print(f"  {d:20s} | KEEP={s['keep_bytes']/1024**3:6.2f} GB ({s['keep_cnt']:6,d}) | PRUNE_SAFE={s['drop_bytes']/1024**3:6.2f} GB ({s['drop_cnt']:6,d})", flush=True)
    print(f"  {'TOTAL DLCs':20s} | KEEP={tot_keep/1024**3:6.2f} GB | PRUNE_SAFE={tot_drop/1024**3:6.2f} GB", flush=True)

    out = out_path if out_path is not None else (TURBO_DIR / f"{map_key}_closure.json")
    out.write_text(json.dumps({
        "map": map_name,
        "mode": mode,
        "path_format": "relative",
        "reachable_count": len(visited_pkgs),
        "dlc_stats": stats,
        "keep_dlc_paths": keep_paths,
        "drop_dlc_paths": dict(drop_paths),
    }, indent=2), encoding="utf-8")
    print(f"Saved closure map to {out}", flush=True)


def compute_theisland_closure():
    compute_map_closure("TheIsland", mode="full")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="UE4 Package Dependency Closure Scanner for ARK TurboSlim")
    ap.add_argument("--map", default="TheIsland", help=f"Target map ({', '.join(MAP_SEEDS.keys())})")
    ap.add_argument("--mode", choices=("full", "imports"), default="full", help="'full' = NameTable + SeekFree body scan (safe); 'imports' = strict ImportMap only (slimmest)")
    ap.add_argument("--source-root", default=None, help="Optional ARK root or raw_backup directory to scan")
    ap.add_argument("--out", default=None, help="Optional output JSON path")
    args = ap.parse_args()
    compute_map_closure(
        map_name=args.map,
        mode=args.mode,
        source_root=Path(args.source_root) if args.source_root else None,
        out_path=Path(args.out) if args.out else None,
    )
