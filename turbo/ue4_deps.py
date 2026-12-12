import os
import re
import sys
import json
import time
import struct
from pathlib import Path
from collections import deque, defaultdict
from concurrent.futures import ThreadPoolExecutor

TURBO_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TURBO_DIR))
from paths import detect_ark_root

ARK_ROOT = detect_ark_root()
ARK_SG = ARK_ROOT / "ShooterGame"
CONTENT_DIR = ARK_SG / "Content"
SEEKFREE_DIR = ARK_SG / "SeekFreeContent"

GAME_REF_RE = re.compile(rb"/Game/([A-Za-z0-9_./-]+)")


def extract_game_refs(file_path: Path) -> set[str]:
    """Read package header/metadata (and full SeekFree bundles) and extract /Game/... refs."""
    refs = set()
    try:
        sz = file_path.stat().st_size
        if sz == 0:
            return refs
        is_seekfree = "seekfreecontent" in file_path.as_posix().lower()
        if is_seekfree:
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

        with open(file_path, "rb") as f:
            head = f.read(min(sz, 512 * 1024))
            # If file > 512KB and TotalHeaderSize at +0x18 looks valid and larger than 512KB, read up to 128MB
            if sz > 512 * 1024 and len(head) >= 28:
                tag, legacy_ver, _, _, _, _, hdr_sz = struct.unpack("<Ii5i", head[:28])
                if tag == 0x9E2A83C1 and 512 * 1024 < hdr_sz <= 128 * 1024 * 1024:
                    head += f.read(hdr_sz - len(head))
                elif sz <= 2 * 1024 * 1024:
                    head += f.read(sz - len(head))

        for m in GAME_REF_RE.finditer(head):
            raw = m.group(1).decode("ascii", errors="ignore")
            pkg = raw.split(".", 1)[0].strip("/")
            if pkg:
                refs.add(pkg.lower())
    except Exception:
        pass
    return refs


def build_asset_index():
    t0 = time.perf_counter()
    pkg_to_files = defaultdict(list)
    all_files = []
    for base_dir in (CONTENT_DIR, SEEKFREE_DIR):
        for r, _, files in os.walk(base_dir):
            rp = Path(r)
            rel_dir = rp.relative_to(base_dir)
            for fn in files:
                low = fn.lower()
                if low.endswith(".sm4"):
                    continue
                fp = rp / fn
                sz = fp.stat().st_size
                all_files.append((fp, sz, base_dir == SEEKFREE_DIR))
                if low.endswith(".uasset") or low.endswith(".umap"):
                    stem = fn[:-7] if low.endswith(".uasset") else fn[:-5]
                    pkg = (str(rel_dir / stem) if str(rel_dir) != "." else stem).replace("\\", "/").lower()
                    pkg_to_files[pkg].append(fp)
    print(f"Indexed {len(pkg_to_files):,} unique packages ({len(all_files):,} non-SM4 files) in {time.perf_counter()-t0:.2f}s", flush=True)
    return pkg_to_files, all_files


def scan_pkg_files(args):
    pkg, paths = args
    refs = set()
    for fp in paths:
        if fp.suffix.lower() in (".uasset", ".umap"):
            refs.update(extract_game_refs(fp))
    return refs


def compute_theisland_closure():
    t0 = time.perf_counter()
    pkg_to_files, all_files = build_asset_index()

    seed_prefixes = (
        "primalearth/",
        "maps/theislandsubmaps/",
        "maps/theisland_sharedassets/",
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

    visited_pkgs = set()
    frontier = []

    for pkg in pkg_to_files:
        if pkg.startswith(seed_prefixes) or pkg == "theisland":
            visited_pkgs.add(pkg)
            frontier.append(pkg)

    runs_dir = Path(__file__).resolve().parent.parent / "profiler" / "runs"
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

    print(f"Seeded {len(frontier):,} packages; walking dependency graph (BFS waves)...", flush=True)
    wave = 0
    with ThreadPoolExecutor(max_workers=4) as pool:
        while frontier:
            wave += 1
            tasks = [(p, pkg_to_files[p]) for p in frontier]
            next_frontier = []
            for refs in pool.map(scan_pkg_files, tasks, chunksize=64):
                for ref in refs:
                    if ref not in visited_pkgs and ref in pkg_to_files:
                        visited_pkgs.add(ref)
                        next_frontier.append(ref)
            print(f"  Wave {wave}: scanned {len(frontier):,} pkgs -> discovered {len(next_frontier):,} new (total {len(visited_pkgs):,})", flush=True)
            frontier = next_frontier

    print(f"Dependency walk done in {time.perf_counter()-t0:.2f}s! Total reachable packages: {len(visited_pkgs):,}", flush=True)

    dlc_dirs = ("genesis2", "genesis", "abyss", "extinction", "aberration", "scorchedearth", "reflectioncaptures", "fjordur", "lostisland", "valguero", "mods")
    stats = {d: {"keep_cnt": 0, "keep_bytes": 0, "drop_cnt": 0, "drop_bytes": 0} for d in dlc_dirs}
    keep_paths = []
    drop_paths = defaultdict(list)

    for fp, sz, is_sf in all_files:
        base = SEEKFREE_DIR if is_sf else CONTENT_DIR
        rel = fp.relative_to(base)
        parts = [p.lower() for p in rel.parts]
        top = parts[0]
        if top == "mods" and len(parts) >= 2 and parts[1] not in ("ragnarok", "thecenter", "crystalisles", "valguero", "lostisland", "fjordurofficial"):
            continue
        low = fp.name.lower()
        if low.endswith(".uasset") or low.endswith(".umap"):
            stem = fp.name[:-7] if low.endswith(".uasset") else fp.name[:-5]
            pkg = (str(rel.parent / stem) if str(rel.parent) != "." else stem).replace("\\", "/").lower()
        else:
            pkg = None

        if top in dlc_dirs:
            rel_ark = fp.relative_to(ARK_ROOT).as_posix()
            if pkg and pkg in visited_pkgs:
                stats[top]["keep_cnt"] += 1
                stats[top]["keep_bytes"] += sz
                keep_paths.append(rel_ark)
            else:
                stats[top]["drop_cnt"] += 1
                stats[top]["drop_bytes"] += sz
                drop_paths[top].append(rel_ark)

    print("\n=== DLC DEPENDENCY CLOSURE FOR THE ISLAND ===", flush=True)
    tot_keep = tot_drop = 0
    for d in dlc_dirs:
        s = stats[d]
        tot_keep += s["keep_bytes"]
        tot_drop += s["drop_bytes"]
        print(f"  {d:20s} | KEEP={s['keep_bytes']/1024**3:6.2f} GB ({s['keep_cnt']:6,d}) | PRUNE_SAFE={s['drop_bytes']/1024**3:6.2f} GB ({s['drop_cnt']:6,d})", flush=True)
    print(f"  {'TOTAL DLCs':20s} | KEEP={tot_keep/1024**3:6.2f} GB | PRUNE_SAFE={tot_drop/1024**3:6.2f} GB", flush=True)

    out = Path(__file__).resolve().parent / "theisland_closure.json"
    out.write_text(json.dumps({
        "path_format": "relative",
        "reachable_count": len(visited_pkgs),
        "dlc_stats": stats,
        "keep_dlc_paths": keep_paths,
        "drop_dlc_paths": dict(drop_paths),
    }, indent=2), encoding="utf-8")
    print(f"Saved closure map to {out}", flush=True)


if __name__ == "__main__":
    compute_theisland_closure()
