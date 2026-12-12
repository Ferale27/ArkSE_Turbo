import os
import sys
import json
import time
import shutil
import argparse
from pathlib import Path

TURBO_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TURBO_DIR))
from arkpak import build_arkpak, verify_arkpak_sample, verify_arkpak_full, unpack_arkpak, repack_arkpak
from ini_tuner import apply_turbo_ini, restore_ini, PROFILES as GFX_PROFILES
from paths import (
    detect_ark_root,
    get_default_vault_root,
    get_default_pak_dir,
    is_subpath,
)
from win32_utils import (
    get_pe_signature,
    resolve_ue4_turbo_hooks,
    resolve_prof_cpu_hooks,
    launch_and_inject_dll,
    detect_hardware_profile,
)

ARK_ROOT = detect_ark_root()
ARK_SG = ARK_ROOT / "ShooterGame"
ARK_BIN = ARK_SG / "Binaries" / "Win64"
EXE_PATH = ARK_BIN / "ShooterGame.exe"
PDB_PATH = ARK_BIN / "ShooterGame.pdb"
DLL_PATH = TURBO_DIR / "ark_turbo.dll"
CLOSURE_JSON = TURBO_DIR / "theisland_closure.json"
MANIFEST_JSON = TURBO_DIR / "turbo_manifest.json"
CFG_PATH = TURBO_DIR / "ark_turbo.cfg"
ACCESS_LOG_PATH = TURBO_DIR / "vfs_accessed.txt"
VAULT_ROOT = get_default_vault_root(ARK_ROOT)
DEFAULT_PAK_DIR = get_default_pak_dir(ARK_ROOT)

OFFICIAL_MAP_MODS = {
    "LostIsland", "FjordurOfficial", "CrystalIsles",
    "Valguero", "TheCenter", "Ragnarok",
}
DLC_DIRS = {
    "genesis2", "genesis", "abyss", "extinction", "aberration",
    "scorchedearth", "reflectioncaptures", "fjordur", "lostisland", "valguero",
}
CORE_CONTENT_DIRS = {
    "primalearth", "maps", "endgame", "oldassets", "effects", "firepack",
    "gunimpacts", "mountains", "ocean", "splatterdecals", "steampunk_pack",
    "ultimate_rocks", "examplecontent", "testassets", "worldsettingsoverrides", "ogg",
}


def get_exe_signature(exe_path: Path = EXE_PATH) -> tuple[int, int] | None:
    return get_pe_signature(exe_path)


def _rel_key(fp: Path) -> str:
    return fp.relative_to(ARK_ROOT).as_posix().lower()


def _closure_entry_to_rel_key(raw_path: str) -> str:
    norm = raw_path.replace("\\", "/")
    low = norm.lower()
    for marker in ("/shootergame/", "/engine/"):
        pos = low.find(marker)
        if pos >= 0:
            return low[pos + 1:]
    return low.lstrip("/")


def _closure_entry_to_path(raw_path: str) -> Path:
    p = Path(raw_path)
    if p.is_absolute():
        if p.exists():
            return p
        return ARK_ROOT / Path(_closure_entry_to_rel_key(raw_path))
    return ARK_ROOT / p


def resolve_ue4_hook_rvas() -> list[tuple[str, int, int]]:
    """Resolve LoadMap + GObjLoaded/TArray::Add/AddUniqueImpl RVAs from ShooterGame.pdb (or Vault copy)."""
    pdb_dir = ARK_BIN if PDB_PATH.exists() else (VAULT_ROOT / "dev")
    if not (pdb_dir / "ShooterGame.pdb").exists():
        if MANIFEST_JSON.exists():
            m = json.loads(MANIFEST_JSON.read_text(encoding="utf-8"))
            if "hook_rvas" in m:
                return [tuple(x) for x in m["hook_rvas"]]
        return []
    return resolve_ue4_turbo_hooks(EXE_PATH, pdb_dir)


def load_profiler_priority() -> dict[str, int]:
    """Read real VFS access order (turbo/vfs_accessed.txt preferred) or profiler trace so hot files pack first."""
    prio: dict[str, int] = {}
    if ACCESS_LOG_PATH.exists():
        idx = 0
        for line in ACCESS_LOG_PATH.read_text(encoding="utf-8", errors="ignore").splitlines():
            if not line or line.startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) >= 4:
                rel = parts[3].strip().replace("\\", "/").lower()
                if rel and rel not in prio:
                    prio[rel] = idx
                    idx += 1
        if prio:
            print(f"[PRIO] Loaded {len(prio):,} real hot-load paths from {ACCESS_LOG_PATH.name}.")
            return prio

    runs_dir = TURBO_DIR.parent / "profiler" / "runs"
    if not runs_dir.exists():
        return prio
    runs = sorted(runs_dir.iterdir())
    if not runs:
        return prio
    trace = runs[-1] / "ark_trace.jsonl"
    if not trace.exists():
        return prio
    idx = 0
    ark_prefix = str(ARK_ROOT).replace("\\", "/").lower().rstrip("/") + "/"
    for line in trace.read_text(encoding="utf-8", errors="ignore").splitlines():
        if not line.strip():
            continue
        try:
            ev = json.loads(line)
        except Exception:
            continue
        n = ev.get("n", "").replace("\\\\?\\", "").replace("\\", "/").lower()
        if n.startswith(ark_prefix):
            rel = n[len(ark_prefix):]
            if rel not in prio:
                prio[rel] = idx
                idx += 1
    print(f"[PRIO] Loaded {len(prio):,} hot-load paths from profiler trace.")
    return prio


def move_to_vault(files: list[Path], vault_subdir: Path, keep_backup: bool):
    for fp in files:
        if not fp.exists():
            continue
        if keep_backup:
            rel = fp.relative_to(ARK_ROOT)
            dst = vault_subdir / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(fp), str(dst))
        else:
            fp.unlink()


def remove_empty_dirs(root: Path):
    if not root.exists():
        return
    for dirpath, _, _ in os.walk(root, topdown=False):
        p = Path(dirpath)
        try:
            if not any(p.iterdir()):
                p.rmdir()
        except Exception:
            pass


def get_dir_size(p: Path, exclude: Path | None = None) -> int:
    if not p.exists():
        return 0
    ex_res = exclude.resolve() if exclude and exclude.exists() else None
    tot = 0
    for r, dirs, files in os.walk(p):
        if ex_res is not None:
            rp = Path(r).resolve()
            if rp == ex_res:
                dirs.clear()
                continue
            dirs[:] = [d for d in dirs if (rp / d) != ex_res]
        for fn in files:
            try:
                tot += os.path.getsize(os.path.join(r, fn))
            except OSError:
                pass
    return tot


def default_cache_mb_for_hw(hw: dict | None = None) -> int:
    hw = hw or detect_hardware_profile()
    ram = float(hw.get("ram_gb", 0.0))
    if ram >= 30.0:
        return 512
    if ram >= 22.0:
        return 384
    return 256


def write_turbo_cfg(
    active_paks: list[Path],
    hook_rvas: list[tuple[str, int, int]],
    cache_mb: int = 384,
    exe_sig: tuple[int, int] | None = None,
    prefetch: bool = True,
):
    lines = [
        f"ARK_ROOT={ARK_ROOT}",
        f"LOG_PATH={TURBO_DIR / 'ark_turbo.log'}",
        f"ACCESS_LOG={ACCESS_LOG_PATH}",
        "VFS_STRICT=1",
        f"PREFETCH={1 if prefetch else 0}",
        f"CACHE_MB={cache_mb}",
    ]
    if exe_sig is not None:
        lines.append(f"EXE_SIG=0x{exe_sig[0]:08x}|0x{exe_sig[1]:08x}")
    for p in active_paks:
        if p.exists():
            lines.append(f"PAK={p}")
    for key, rva, stolen in hook_rvas:
        lines.append(f"HOOK={key}|0x{rva:x}|{stolen}")
    CFG_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")


def cmd_optimize(
    pak_dir: Path,
    zstd_level: int = 6,
    keep_raw_backup: bool = True,
    prune_dlc_unused: bool = True,
    clean_junk: bool = True,
    archive_inactive_mods: bool = True,
    compress_vault: bool = False,
    cache_mb: int | None = None,
    progress_cb=None,
):
    def log(msg: str):
        print(msg, flush=True)
        if progress_cb:
            progress_cb(msg)

    t0 = time.perf_counter()
    pak_dir.mkdir(parents=True, exist_ok=True)
    vault_mods = VAULT_ROOT / "modules"
    vault_mods.mkdir(parents=True, exist_ok=True)
    vault_raw = VAULT_ROOT / "raw_backup"

    log("[1/6] Resolviendo simbolos PDB, firma PE y orden de carga del profiler...")
    exe_sig = get_exe_signature()
    hook_rvas = resolve_ue4_hook_rvas()
    prio = load_profiler_priority()

    # Load DLC + official Mods dependency closure if available
    keep_dlc_set: set[str] = set()
    drop_dlc_map: dict[str, list[str]] = {}
    if CLOSURE_JSON.exists():
        cl = json.loads(CLOSURE_JSON.read_text(encoding="utf-8"))
        keep_dlc_set = {_closure_entry_to_rel_key(p) for p in cl.get("keep_dlc_paths", [])}
        drop_dlc_map = cl.get("drop_dlc_paths", {})
        log(f"      Grafo de dependencias cargado: {len(keep_dlc_set):,} archivos compartidos necesarios para TheIsland.")
    else:
        log("[WARN] No existe theisland_closure.json; no se podaran archivos internos de DLC (solo se comprimiran con Zstd).")

    # Step 2: Clean pure junk (.sm4, movies, dev pdbs, extra locales, PGARK/Abyss SF, dumps)
    junk_freed = 0
    if clean_junk:
        log("[2/6] Recortando archivos innecesarios (.SM4 DX10, Movies, PDBs/Server, idiomas extra, PGARK)...")
        junk_files = []
        # 2a. .SM4 files across ShooterGame
        for base in (ARK_SG / "Content", ARK_SG / "SeekFreeContent"):
            for fp in base.rglob("*"):
                if fp.is_file() and fp.name.lower().endswith(".sm4"):
                    junk_files.append(fp)
        # 2b. Movies
        movies_dir = ARK_SG / "Content" / "Movies"
        if movies_dir.exists():
            junk_files.extend(p for p in movies_dir.rglob("*") if p.is_file())
        # 2c. Localization other than es & en
        loc_dir = ARK_SG / "Content" / "Localization" / "Game"
        if loc_dir.exists():
            for d in loc_dir.iterdir():
                if d.is_dir() and d.name.lower() not in ("es", "en"):
                    junk_files.extend(p for p in d.rglob("*") if p.is_file())
        # 2d. SeekFree PGARK (keep Abyss/Aquatica.umap as shared bulk data is referenced by PrimalGameData/TheIsland)
        for sub in ("PGARK",):
            d = ARK_SG / "SeekFreeContent" / "Maps" / sub
            if d.exists():
                junk_files.extend(p for p in d.rglob("*") if p.is_file())
        # 2e. Dev PDBs & Server binary (keep ShooterGame.pdb in VAULT/dev!)
        for name in ("ShooterGameServer.exe", "ShooterGameServer.pdb", "ShooterGame.pdb"):
            p = ARK_BIN / name
            if p.exists():
                if name == "ShooterGame.pdb":
                    dev_dir = VAULT_ROOT / "dev"
                    dev_dir.mkdir(parents=True, exist_ok=True)
                    dst_pdb = dev_dir / name
                    if dst_pdb.exists():
                        dst_pdb.unlink()
                    shutil.move(str(p), str(dst_pdb))
                else:
                    junk_files.append(p)
        # 2f. Crash dumps
        logs_dir = ARK_SG / "Saved" / "Logs"
        if logs_dir.exists():
            junk_files.extend(p for p in logs_dir.glob("*.dmp"))

        for jf in junk_files:
            if jf.exists():
                junk_freed += jf.stat().st_size
        move_to_vault(junk_files, VAULT_ROOT / "junk", keep_raw_backup)
        log(f"      Recorte basura limpia: {junk_freed / 1024**3:.2f} GB ({len(junk_files):,} archivos).")

    # Step 3: Modular Official Map Mods & Workshop Mods (preserving shared assets referenced by TheIsland!)
    modules_manifest = {}
    shared_mod_files: list[Path] = []
    if archive_inactive_mods:
        log("[3/6] Modularizando mapas oficiales adicionales y mods de Workshop...")
        mods_dir = ARK_SG / "Content" / "Mods"
        if mods_dir.exists():
            for d in sorted(mods_dir.iterdir()):
                if not d.is_dir():
                    continue
                all_mod_files = [p for p in d.rglob("*") if p.is_file() and not p.name.lower().endswith(".sm4")]
                mod_files = []
                for p in all_mod_files:
                    if keep_dlc_set and _rel_key(p) in keep_dlc_set:
                        shared_mod_files.append(p)
                    else:
                        mod_files.append(p)
                mod_file_dot = mods_dir / f"{d.name}.mod"
                if mod_file_dot.exists():
                    mod_files.append(mod_file_dot)
                if not mod_files:
                    continue
                raw_b = sum(f.stat().st_size for f in mod_files)
                if compress_vault:
                    mod_pak = vault_mods / f"mod_{d.name}.arkpak"
                    info = build_arkpak(mod_files, ARK_ROOT, mod_pak, zstd_level=zstd_level, priority_order=prio)
                    assert verify_arkpak_sample(mod_pak, 15)
                    move_to_vault(mod_files, vault_raw, keep_raw_backup)
                    modules_manifest[f"mod_{d.name}"] = {
                        "type": "official_map" if d.name in OFFICIAL_MAP_MODS else "workshop_mod",
                        "active": False,
                        "pak": str(mod_pak),
                        **(info or {}),
                    }
                else:
                    mod_vault_dir = VAULT_ROOT / "modules_raw" / f"mod_{d.name}"
                    move_to_vault(mod_files, mod_vault_dir, True)
                    modules_manifest[f"mod_{d.name}"] = {
                        "type": "official_map" if d.name in OFFICIAL_MAP_MODS else "workshop_mod",
                        "active": False,
                        "pak": "",
                        "raw_dir": str(mod_vault_dir),
                        "raw_bytes": raw_b,
                        "pak_bytes": 0,
                    }
        if shared_mod_files:
            log(f"      Conservados {len(shared_mod_files):,} assets compartidos de Mods/* para core_shared_extra.arkpak.")

    # Step 4: Dependency-safe pruning of unreferenced DLC environment assets into modular packs
    if prune_dlc_unused and drop_dlc_map:
        log("[4/6] Separando assets de DLC no referenciados por TheIsland...")
        for dlc_name, str_paths in drop_dlc_map.items():
            if dlc_name.lower() == "mods":
                continue  # Already modularized per official map in Step 3
            files = []
            for p_str in str_paths:
                fp = _closure_entry_to_path(p_str)
                if fp.exists() and not fp.name.lower().endswith(".sm4"):
                    files.append(fp)
            if not files:
                continue
            raw_b = sum(f.stat().st_size for f in files)
            if compress_vault:
                dlc_pak = vault_mods / f"dlc_extra_{dlc_name}.arkpak"
                info = build_arkpak(files, ARK_ROOT, dlc_pak, zstd_level=zstd_level, priority_order=prio)
                assert verify_arkpak_sample(dlc_pak, 15)
                move_to_vault(files, vault_raw, keep_raw_backup)
                modules_manifest[f"dlc_extra_{dlc_name}"] = {
                    "type": "dlc_extra",
                    "active": False,
                    "pak": str(dlc_pak),
                    **(info or {}),
                }
            else:
                dlc_vault_dir = VAULT_ROOT / "modules_raw" / f"dlc_extra_{dlc_name}"
                move_to_vault(files, dlc_vault_dir, True)
                modules_manifest[f"dlc_extra_{dlc_name}"] = {
                    "type": "dlc_extra",
                    "active": False,
                    "pak": "",
                    "raw_dir": str(dlc_vault_dir),
                    "raw_bytes": raw_b,
                    "pak_bytes": 0,
                }

    # Step 5: Pack active Core + TheIsland + Shared DLC/Mods Closure into active Zstd .arkpak containers!
    log("[5/6] Comprimiendo nucleo activo + TheIsland + dependencias compartidas en .arkpak Zstd...")
    buckets = {
        "core_seekfree": [],
        "map_theisland": [],
        "core_primalearth": [],
        "core_dlc_shared": [],
        "core_shared_extra": list(shared_mod_files),
        "engine_content": [],
    }

    # SeekFreeContent
    sf_dir = ARK_SG / "SeekFreeContent"
    if sf_dir.exists():
        for fp in sf_dir.rglob("*"):
            if not fp.is_file() or fp.name.lower().endswith(".sm4"):
                continue
            rel_parts = [p.lower() for p in fp.relative_to(sf_dir).parts]
            if len(rel_parts) >= 2 and rel_parts[0] == "maps" and "theisland" in rel_parts[1]:
                buckets["map_theisland"].append(fp)
            else:
                buckets["core_seekfree"].append(fp)

    # Content
    ct_dir = ARK_SG / "Content"
    if ct_dir.exists():
        for d in sorted(ct_dir.iterdir()):
            if not d.is_dir():
                continue
            dl = d.name.lower()
            if dl == "movies":
                continue
            if dl == "mods":
                if not archive_inactive_mods and keep_dlc_set:
                    for fp in d.rglob("*"):
                        if fp.is_file() and not fp.name.lower().endswith(".sm4") and _rel_key(fp) in keep_dlc_set:
                            buckets["core_shared_extra"].append(fp)
                continue
            files = [p for p in d.rglob("*") if p.is_file() and not p.name.lower().endswith(".sm4")]
            if dl == "maps":
                for fp in files:
                    if "theisland" in str(fp).lower():
                        buckets["map_theisland"].append(fp)
                    else:
                        buckets["core_primalearth"].append(fp)
            elif dl in DLC_DIRS:
                if keep_dlc_set:
                    for fp in files:
                        if _rel_key(fp) in keep_dlc_set:
                            buckets["core_dlc_shared"].append(fp)
                else:
                    buckets["core_dlc_shared"].extend(files)
            else:
                buckets["core_primalearth"].extend(files)

    # Engine/Content (skip ICU/fonts if small? Keep all Engine/Content in engine_content.arkpak except ICU .res? Actually Engine/Content is small, pack it cleanly!)
    eng_ct = ARK_ROOT / "Engine" / "Content"
    if eng_ct.exists():
        buckets["engine_content"] = [p for p in eng_ct.rglob("*") if p.is_file()]

    active_paks = []
    for name, flist in buckets.items():
        if not flist:
            continue
        out_pak = pak_dir / f"{name}.arkpak"
        info = build_arkpak(flist, ARK_ROOT, out_pak, zstd_level=zstd_level, priority_order=prio)
        assert verify_arkpak_sample(out_pak, 30), f"Verification failed for {out_pak}"
        move_to_vault(flist, vault_raw, keep_raw_backup)
        active_paks.append(out_pak)
        modules_manifest[name] = {
            "type": "core_active",
            "active": True,
            "pak": str(out_pak),
            **(info or {}),
        }

    # Remove empty dirs from Content, SeekFreeContent, Engine/Content
    remove_empty_dirs(ARK_SG / "Content")
    remove_empty_dirs(ARK_SG / "SeekFreeContent")
    remove_empty_dirs(ARK_ROOT / "Engine" / "Content")

    # Step 6: Write config, manifest, and tune INIs using detected hardware profile
    log("[6/6] Generando ark_turbo.cfg y ajustando Engine.ini/GameUserSettings.ini segun hardware...")
    hw = detect_hardware_profile()
    if cache_mb is None:
        cache_mb = default_cache_mb_for_hw(hw)
    write_turbo_cfg(active_paks, hook_rvas, cache_mb=cache_mb, exe_sig=exe_sig)
    apply_turbo_ini()

    manifest = {
        "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "ark_root": str(ARK_ROOT),
        "pak_dir": str(pak_dir),
        "vault_root": str(VAULT_ROOT),
        "cache_mb": cache_mb,
        "zstd_level": zstd_level,
        "hardware": hw,
        "exe_sig": list(exe_sig) if exe_sig else None,
        "hook_rvas": hook_rvas,
        "modules": modules_manifest,
    }
    MANIFEST_JSON.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    active_ark_sz = get_dir_size(ARK_ROOT, exclude=pak_dir if is_subpath(pak_dir, ARK_ROOT) else None)
    active_pak_sz = sum(p.stat().st_size for p in active_paks if p.exists())
    dt = time.perf_counter() - t0
    log(f"\n=== OPTIMIZACION COMPLETADA en {dt:.1f}s ===")
    log(f"  Carpeta ARK (binarios/config/saved): {active_ark_sz / 1024**3:.2f} GB")
    log(f"  Paquetes activos ({pak_dir})       : {active_pak_sz / 1024**3:.2f} GB")
    log(f"  TOTAL ACTIVO PARA JUGAR THEISLAND  : {(active_ark_sz + active_pak_sz) / 1024**3:.2f} GB")
    if keep_raw_backup:
        log(f"  Nota: Backup temporal guardado en {VAULT_ROOT}. Usa 'purge-vault' o el boton de la GUI tras probar el juego para liberar espacio.")


def cmd_toggle_module(mod_name: str, enable: bool, progress_cb=None):
    def log(msg: str):
        print(msg, flush=True)
        if progress_cb:
            progress_cb(msg)

    if not MANIFEST_JSON.exists():
        log("No manifest found. Run optimize first.")
        return
    manifest = json.loads(MANIFEST_JSON.read_text(encoding="utf-8"))
    mods = manifest.get("modules", {})
    if mod_name not in mods:
        log(f"Module '{mod_name}' not found. Available:")
        for k, v in sorted(mods.items()):
            log(f"  {k:28s} | active={v['active']} | {v.get('pak_bytes', 0)/1048576:7.1f} MB | {v['type']}")
        return

    entry = mods[mod_name]
    pak_dir = Path(manifest["pak_dir"])
    pak_str = entry.get("pak", "")
    cur_pak = Path(pak_str) if pak_str else None
    vault_root = Path(manifest.get("vault_root", str(VAULT_ROOT)))
    vault_mods = vault_root / "modules"
    zstd_level = int(manifest.get("zstd_level", 6))
    cache_mb = int(manifest.get("cache_mb", 256))
    raw_sig = manifest.get("exe_sig")
    exe_sig = (int(raw_sig[0]), int(raw_sig[1])) if raw_sig and len(raw_sig) == 2 else get_exe_signature()

    if enable and not entry["active"]:
        if (not cur_pak or not cur_pak.exists()) and entry.get("raw_dir") and Path(entry["raw_dir"]).exists():
            # Pack on-demand from modules_raw!
            raw_dir = Path(entry["raw_dir"])
            log(f"[PACK] Comprimiendo {mod_name} desde {raw_dir} (zstd={zstd_level})...")
            files = [p for p in raw_dir.rglob("*") if p.is_file()]
            dst = pak_dir / f"{mod_name}.arkpak"
            info = build_arkpak(files, raw_dir, dst, zstd_level=zstd_level)
            assert verify_arkpak_sample(dst, 15)
            entry.update(info or {})
        elif cur_pak and cur_pak.exists():
            dst = pak_dir / cur_pak.name
            if cur_pak != dst:
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(cur_pak), str(dst))
        else:
            log(f"[ERR] No se encontraron datos para activar el modulo '{mod_name}' (ni .arkpak ni raw_dir).")
            return
        entry["pak"] = str(dst)
        entry["active"] = True
        log(f"[ON] Enabled module {mod_name} -> {dst}")
    elif not enable and entry["active"]:
        if entry["type"] == "core_active":
            log("[WARN] Cannot disable core_active module.")
            return
        if cur_pak:
            dst = vault_mods / cur_pak.name
            if cur_pak.exists() and cur_pak != dst:
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(cur_pak), str(dst))
            entry["pak"] = str(dst)
        entry["active"] = False
        log(f"[OFF] Disabled module {mod_name}")

    active_paks = [Path(v["pak"]) for v in mods.values() if v["active"] and v.get("pak")]
    hook_rvas = [tuple(x) for x in manifest.get("hook_rvas", [])]
    write_turbo_cfg(active_paks, hook_rvas, cache_mb=cache_mb, exe_sig=exe_sig)
    MANIFEST_JSON.write_text(json.dumps(manifest, indent=2), encoding="utf-8")


def _sync_hooks_if_exe_updated():
    """Verify ShooterGame.exe PE signature before launching; refresh RVAs if updated and PDB exists."""
    cur_sig = get_exe_signature()
    if cur_sig is None or not MANIFEST_JSON.exists():
        return
    manifest = json.loads(MANIFEST_JSON.read_text(encoding="utf-8"))
    saved_sig = manifest.get("exe_sig")
    if saved_sig and len(saved_sig) == 2 and (int(saved_sig[0]), int(saved_sig[1])) == cur_sig:
        # Ensure EXE_SIG, ACCESS_LOG, loading screen, and CPU fast-path hooks are present in ark_turbo.cfg
        cfg_txt = CFG_PATH.read_text(encoding="utf-8", errors="ignore") if CFG_PATH.exists() else ""
        has_latest_hooks = (
            ("LS_BaseProgress" in cfg_txt)
            and ("LS_BarWidth1" in cfg_txt)
            and ("Stristr_W" in cfg_txt)
            and ("FName_InitAnsi" in cfg_txt)
        )
        if not has_latest_hooks:
            new_rvas = resolve_ue4_hook_rvas()
            if new_rvas:
                manifest["hook_rvas"] = new_rvas
                MANIFEST_JSON.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        if "EXE_SIG=" not in cfg_txt or "ACCESS_LOG=" not in cfg_txt or not has_latest_hooks:
            active_paks = [Path(v["pak"]) for v in manifest.get("modules", {}).values() if v.get("active") and v.get("pak")]
            hook_rvas = [tuple(x) for x in manifest.get("hook_rvas", [])]
            write_turbo_cfg(active_paks, hook_rvas, cache_mb=int(manifest.get("cache_mb", default_cache_mb_for_hw())), exe_sig=cur_sig)
        return

    print(f"[INFO] Verificando firma PE de ShooterGame.exe (0x{cur_sig[0]:08x}|0x{cur_sig[1]:08x})...")
    new_rvas = resolve_ue4_hook_rvas()
    if new_rvas:
        manifest["hook_rvas"] = new_rvas
    manifest["exe_sig"] = list(cur_sig)
    active_paks = [Path(v["pak"]) for v in manifest.get("modules", {}).values() if v.get("active") and v.get("pak")]
    write_turbo_cfg(active_paks, [tuple(x) for x in manifest.get("hook_rvas", [])],
                    cache_mb=int(manifest.get("cache_mb", 256)), exe_sig=cur_sig)
    MANIFEST_JSON.write_text(json.dumps(manifest, indent=2), encoding="utf-8")


def _default_launch_flags() -> list[str]:
    """Build hardware-appropriate launch flags (never forcing -lowmemory/-nomansky on high-end PCs)."""
    hw = detect_hardware_profile()
    flags = ["-NoBattlEye", "-useallavailablecores"]
    if hw["vram_gb"] <= 6.0:
        flags.append("-nomansky")
    if hw["ram_gb"] <= 16.5:
        flags.append("-lowmemory")
    return flags


def cmd_launch(
    extra_args: list[str],
    wait_exit: bool = True,
    low_memory: bool | None = None,
    no_sky: bool | None = None,
    profile_cpu: bool = False,
    sample_cpu: bool = False,
):
    if not DLL_PATH.exists():
        raise FileNotFoundError(f"Missing {DLL_PATH}")
    if not CFG_PATH.exists():
        raise FileNotFoundError(f"Missing {CFG_PATH}. Run optimize first.")
    _sync_hooks_if_exe_updated()

    cfg_to_use = CFG_PATH
    if profile_cpu or sample_cpu:
        prof_cfg = TURBO_DIR / "ark_turbo_prof.cfg"
        base_lines = CFG_PATH.read_text(encoding="utf-8").splitlines()
        if profile_cpu:
            pdb_dir = ARK_BIN if PDB_PATH.exists() else (VAULT_ROOT / "dev")
            if not (pdb_dir / "ShooterGame.pdb").exists():
                raise FileNotFoundError(f"Missing ShooterGame.pdb in {pdb_dir} for --profile-cpu")
            print("[PROF] Resolving 14 UE4 CPU profiler hooks from ShooterGame.pdb...")
            prof_hooks = resolve_prof_cpu_hooks(EXE_PATH, pdb_dir)
            base_lines.append("PROF_CPU=1")
            for key, rva, stolen in prof_hooks:
                base_lines.append(f"PROF_HOOK={key}|0x{rva:x}|{stolen}")
            print(f"[PROF] Resolved {len(prof_hooks)} CPU hooks -> {prof_cfg.name}")
        if sample_cpu:
            sample_out = TURBO_DIR / "cpu_samples.bin"
            base_lines.append("SAMPLE_CPU=1")
            base_lines.append(f"SAMPLE_PATH={sample_out}")
            print(f"[SAMPLER] 1 kHz zero-hook CPU sampler enabled -> {sample_out.name}")
        prof_cfg.write_text("\n".join(base_lines) + "\n", encoding="utf-8")
        cfg_to_use = prof_cfg

    base_args = _default_launch_flags()
    if low_memory is True and "-lowmemory" not in base_args:
        base_args.append("-lowmemory")
    elif low_memory is False and "-lowmemory" in base_args:
        base_args.remove("-lowmemory")
    if no_sky is True and "-nomansky" not in base_args:
        base_args.append("-nomansky")
    elif no_sky is False and "-nomansky" in base_args:
        base_args.remove("-nomansky")

    extra_low = {x.lower() for x in extra_args}
    pos_args = [x for x in extra_args if not x.startswith("-")]
    flag_extras = [x for x in extra_args if x.startswith("-")]
    cmd_args = pos_args + [a for a in base_args if a.lower() not in extra_low] + flag_extras
    cmd_line = f'"{EXE_PATH}" ' + " ".join(cmd_args)
    os.environ["ARK_TURBO_CFG"] = str(cfg_to_use)
    print(f"[LAUNCH] {cmd_line}")

    pid, _, _ = launch_and_inject_dll(EXE_PATH, ARK_BIN, cmd_line, DLL_PATH, wait_exit=wait_exit, resume=True)
    print(f"[LAUNCH] ShooterGame.exe PID {pid} running with ARK TurboSlim VFS.")
    return pid


def cmd_verify(full: bool = False, progress_cb=None) -> bool:
    """Verify integrity of all active .arkpak containers (sample or full block-by-block)."""
    def log(msg: str):
        print(msg, flush=True)
        if progress_cb:
            progress_cb(msg)

    if not MANIFEST_JSON.exists():
        log("No manifest found. Run optimize first.")
        return False
    m = json.loads(MANIFEST_JSON.read_text(encoding="utf-8"))
    active = [(k, Path(v["pak"])) for k, v in sorted(m.get("modules", {}).items()) if v.get("active") and v.get("pak")]
    if not active:
        log("[WARN] No hay paquetes activos en el manifiesto.")
        return False

    mode_lbl = "COMPLETA (bloque por bloque)" if full else "RAPIDA (muestreo)"
    log(f"[VERIFY] Verificacion {mode_lbl} de {len(active)} paquetes activos...")
    ok_all = True
    for name, pak in active:
        if not pak.exists():
            log(f"  [FAIL] {name}: no existe {pak}")
            ok_all = False
            continue
        try:
            if full:
                res = verify_arkpak_full(pak)
                log(f"  [OK] {pak.name:28s} | {res['files']:6,d} files | {res['blocks']:6,d} blocks | {res['raw_bytes']/1024**3:5.2f} GB in {res['elapsed_s']:.1f}s")
            else:
                assert verify_arkpak_sample(pak, 30)
                log(f"  [OK] {pak.name:28s} | sample verified")
        except Exception as ex:
            log(f"  [FAIL] {pak.name}: {ex}")
            ok_all = False
    log("[VERIFY] TODOS LOS PAQUETES OK." if ok_all else "[VERIFY] SE DETECTARON ERRORES EN ALGUN PAQUETE.")
    return ok_all


def cmd_repack_hot(
    zstd_level: int = 9,
    seekfree_level: int = 12,
    split_cold_dlc: bool = False,
    progress_cb=None,
):
    """Repack active .arkpak containers in Hot-First order using turbo/vfs_accessed.txt + higher Zstd level.
    Optionally splits never-opened DLC files from core_dlc_shared into toggleable vault module dlc_cold_assets."""
    def log(msg: str):
        print(msg, flush=True)
        if progress_cb:
            progress_cb(msg)

    if not MANIFEST_JSON.exists():
        log("No manifest found. Run optimize first.")
        return False
    if not ACCESS_LOG_PATH.exists():
        log(f"[ERR] No existe {ACCESS_LOG_PATH}. Ejecuta primero una partida en The Island para generar el mapa de accesos reales.")
        return False

    prio = load_profiler_priority()
    if len(prio) < 1000:
        log(f"[WARN] {ACCESS_LOG_PATH.name} solo tiene {len(prio)} archivos (parece solo del menu principal). Entra primero en The Island antes de ejecutar repack-hot.")
        return False

    manifest = json.loads(MANIFEST_JSON.read_text(encoding="utf-8"))
    mods = manifest.get("modules", {})
    vault_root = Path(manifest.get("vault_root", str(VAULT_ROOT)))
    vault_mods = vault_root / "modules"
    vault_mods.mkdir(parents=True, exist_ok=True)
    pak_dir = Path(manifest.get("pak_dir", str(DEFAULT_PAK_DIR)))

    before_bytes = sum(Path(v["pak"]).stat().st_size for v in mods.values() if v.get("active") and v.get("pak") and Path(v["pak"]).exists())
    log(f"[REPACK] Iniciando Hot-First repack (zstd={zstd_level}, seekfree={seekfree_level}, split_cold_dlc={split_cold_dlc})...")
    log(f"         Tamano actual de paks activos: {before_bytes / 1024**3:.2f} GB | Archivos calientes en traza: {len(prio):,}")

    t0 = time.perf_counter()
    for name, entry in list(sorted(mods.items())):
        if not entry.get("active") or not entry.get("pak"):
            continue
        pak = Path(entry["pak"])
        if not pak.exists():
            continue

        if name == "core_dlc_shared" and split_cold_dlc:
            cold_pak = vault_mods / "dlc_cold_assets.arkpak"
            log(f"[REPACK] Separando assets DLC frios (nunca abiertos) -> {cold_pak.name}...")
            cold_info = repack_arkpak(
                pak,
                cold_pak,
                zstd_level=zstd_level,
                priority_order=None,
                include_predicate=lambda rel, p=prio: rel not in p,
            )
            if cold_info:
                mods["dlc_cold_assets"] = {
                    "type": "dlc_extra",
                    "active": False,
                    "pak": str(cold_pak),
                    **cold_info,
                }
                log(f"[REPACK] Reempaquetando {pak.name} (solo archivos calientes, lvl={zstd_level})...")
                hot_info = repack_arkpak(
                    pak,
                    pak,
                    zstd_level=zstd_level,
                    priority_order=prio,
                    include_predicate=lambda rel, p=prio: rel in p,
                )
                if hot_info:
                    entry.update(hot_info)
                continue

        lvl = seekfree_level if name == "core_seekfree" else zstd_level
        log(f"[REPACK] Reordenando Hot-First {pak.name} (lvl={lvl})...")
        pred = None
        if name == "core_seekfree" and split_cold_dlc:
            pred = lambda rel, p=prio: (rel in p) or (not rel.startswith("shootergame/seekfreecontent/mods/"))
        info = repack_arkpak(pak, pak, zstd_level=lvl, priority_order=prio, include_predicate=pred)
        if info:
            entry.update(info)

    active_paks = [Path(v["pak"]) for v in mods.values() if v.get("active") and v.get("pak")]
    hook_rvas = [tuple(x) for x in manifest.get("hook_rvas", [])]
    cache_mb = int(manifest.get("cache_mb", 256))
    raw_sig = manifest.get("exe_sig")
    exe_sig = (int(raw_sig[0]), int(raw_sig[1])) if raw_sig and len(raw_sig) == 2 else get_exe_signature()
    manifest["zstd_level"] = zstd_level
    write_turbo_cfg(active_paks, hook_rvas, cache_mb=cache_mb, exe_sig=exe_sig)
    MANIFEST_JSON.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    after_bytes = sum(p.stat().st_size for p in active_paks if p.exists())
    saved = before_bytes - after_bytes
    log(f"\n=== REPACK-HOT COMPLETADO en {time.perf_counter()-t0:.1f}s ===")
    log(f"  Paks activos ANTES : {before_bytes / 1024**3:.2f} GB")
    log(f"  Paks activos AHORA : {after_bytes / 1024**3:.2f} GB (ahorrados {saved / 1024**3:.2f} GB)")
    return True


def cmd_unpack(out_dir: Path | None = None, progress_cb=None) -> bool:
    """Unpack all active .arkpak containers back to loose files (into ARK_ROOT by default)."""
    def log(msg: str):
        print(msg, flush=True)
        if progress_cb:
            progress_cb(msg)

    if not MANIFEST_JSON.exists():
        log("No manifest found. Run optimize first.")
        return False
    m = json.loads(MANIFEST_JSON.read_text(encoding="utf-8"))
    target_root = out_dir if out_dir is not None else ARK_ROOT
    active = [(k, Path(v["pak"])) for k, v in sorted(m.get("modules", {}).items()) if v.get("active") and v.get("pak")]
    if not active:
        log("[WARN] No hay paquetes activos para desempaquetar.")
        return False

    log(f"[UNPACK] Desempaquetando {len(active)} paquetes activos hacia {target_root}...")
    tot_files = 0
    tot_bytes = 0
    for name, pak in active:
        if not pak.exists():
            log(f"  [SKIP] {name}: falta {pak}")
            continue
        res = unpack_arkpak(pak, target_root, overwrite=True)
        tot_files += res["files"]
        tot_bytes += res["bytes"]
        log(f"  [UNPACKED] {pak.name:28s} | {res['files']:6,d} files | {res['bytes']/1024**3:5.2f} GB in {res['elapsed_s']:.1f}s")
    log(f"[UNPACK] Completado: {tot_files:,} archivos ({tot_bytes/1024**3:.2f} GB) en {target_root}.")
    return True


def cmd_purge_vault(keep_modules: bool = True, progress_cb=None):
    """Delete raw_backup & junk (and optionally modules) from VAULT_ROOT to reclaim disk space."""
    def log(msg: str):
        print(msg, flush=True)
        if progress_cb:
            progress_cb(msg)

    for sub in ("raw_backup", "junk"):
        p = VAULT_ROOT / sub
        if p.exists():
            sz = get_dir_size(p)
            shutil.rmtree(p, ignore_errors=True)
            log(f"[PURGE] Deleted {p} ({sz / 1024**3:.2f} GB freed).")
    if not keep_modules:
        for msub in ("modules", "modules_raw"):
            p = VAULT_ROOT / msub
            if p.exists():
                sz = get_dir_size(p)
                shutil.rmtree(p, ignore_errors=True)
                log(f"[PURGE] Deleted {p} ({sz / 1024**3:.2f} GB freed).")


def cmd_restore(force: bool = False, from_paks: bool = False, progress_cb=None):
    """Restore raw files from VAULT_ROOT (or unpack active .arkpak files if from_paks=True) back to vanilla."""
    def log(msg: str):
        print(msg, flush=True)
        if progress_cb:
            progress_cb(msg)

    raw_backup = VAULT_ROOT / "raw_backup"
    if not raw_backup.exists() and not force and not from_paks:
        msg = (f"[WARN] No existe {raw_backup} (probablemente ejecutaste 'purge-vault' o '--no-backup'). "
               "Usa '--from-paks' para reconstruir los archivos sueltos desde los .arkpak activos, "
               "Steam -> 'Verificar integridad' para recuperar tambien junk/Movies, o '--force' para devolver solo los modulos del Vault.")
        log(msg)
        return False

    restore_ini()
    if from_paks and not raw_backup.exists():
        cmd_unpack(ARK_ROOT, progress_cb=progress_cb)

    restore_roots = [raw_backup, VAULT_ROOT / "junk"]
    mod_raw = VAULT_ROOT / "modules_raw"
    if mod_raw.exists():
        restore_roots.extend(d for d in mod_raw.iterdir() if d.is_dir())
    for base in restore_roots:
        if not base.exists():
            continue
        for fp in base.rglob("*"):
            if fp.is_file():
                rel = fp.relative_to(base)
                dst = ARK_ROOT / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(fp), str(dst))
    pdb_bak = VAULT_ROOT / "dev" / "ShooterGame.pdb"
    if pdb_bak.exists():
        shutil.move(str(pdb_bak), str(PDB_PATH))
    log("[RESTORE] Vanilla files restored.")
    return True


def cmd_status():
    hw = detect_hardware_profile()
    pak_dir = DEFAULT_PAK_DIR
    m = None
    if MANIFEST_JSON.exists():
        m = json.loads(MANIFEST_JSON.read_text(encoding="utf-8"))
        pak_dir = Path(m.get("pak_dir", str(DEFAULT_PAK_DIR)))
    ark_sz = get_dir_size(ARK_ROOT, exclude=pak_dir if is_subpath(pak_dir, ARK_ROOT) else None)
    pak_sz = get_dir_size(pak_dir)
    vault_sz = get_dir_size(VAULT_ROOT)
    print(f"Hardware             : {hw['gpu_name']} ({hw['vram_gb']:.1f} GB VRAM) | {hw['ram_gb']:.1f} GB RAM | {hw['cpu_threads']} threads")
    print(f"ARK Dir ({ARK_ROOT}) : {ark_sz / 1024**3:.2f} GB")
    print(f"Pak Dir ({pak_dir}) : {pak_sz / 1024**3:.2f} GB")
    print(f"Total Activo         : {(ark_sz + pak_sz) / 1024**3:.2f} GB")
    print(f"Vault   ({VAULT_ROOT}) : {vault_sz / 1024**3:.2f} GB")
    if m:
        print("\nModules:")
        for k, v in sorted(m.get("modules", {}).items()):
            print(f"  [{'ON ' if v['active'] else 'OFF'}] {k:28s} | {v.get('pak_bytes', 0)/1048576:8.1f} MB | {v['type']}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="ARK TurboSlim Modular Optimizer & Launcher")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_opt = sub.add_parser("optimize", help="Optimize & pack ARK into modular Zstd .arkpak containers")
    p_opt.add_argument("--pak-dir", default=str(DEFAULT_PAK_DIR), help="Target directory for active .arkpak files (default: <ARK_ROOT>\\_TurboPaks on the same drive)")
    p_opt.add_argument("--zstd-level", type=int, default=6)
    p_opt.add_argument("--cache-mb", type=int, default=None, help="VFS block cache in MB (default: auto 384MB >=12GB RAM, else 256MB)")
    p_opt.add_argument("--no-backup", action="store_true", help="Do not move raw files to raw_backup (deletes packed raw files after verify)")
    p_opt.add_argument("--compress-vault", action="store_true", help="Also Zstd-compress inactive maps/DLCs into Vault .arkpak files")

    p_launch = sub.add_parser("launch", help="Launch ARK with TurboSlim VFS (-NoBattlEye)")
    p_launch.add_argument("--no-wait", action="store_true")
    p_launch.add_argument("--lowmemory", dest="low_memory", action="store_true", default=None, help="Force -lowmemory")
    p_launch.add_argument("--no-lowmemory", dest="low_memory", action="store_false", help="Disable auto -lowmemory")
    p_launch.add_argument("--nomansky", dest="no_sky", action="store_true", default=None, help="Force -nomansky")
    p_launch.add_argument("--with-sky", dest="no_sky", action="store_false", help="Keep volumetric sky (disable auto -nomansky)")
    p_launch.add_argument("--profile-cpu", action="store_true", help="Enable millisecond UE4 CPU/IO micro-profiler hooks")
    p_launch.add_argument("--sample-cpu", action="store_true", help="Enable 1 kHz zero-hook GameThread CPU sampler (turbo/cpu_samples.bin)")
    p_launch.add_argument("--extra", nargs=argparse.REMAINDER, default=[])

    p_en = sub.add_parser("enable", help="Enable a modular map/mod/DLC pak")
    p_en.add_argument("module")
    p_dis = sub.add_parser("disable", help="Disable a modular map/mod/DLC pak")
    p_dis.add_argument("module")

    p_ver = sub.add_parser("verify", help="Verify integrity of active .arkpak files")
    p_ver.add_argument("--full", action="store_true", help="Decompress and check every single block (recommended before purge-vault)")

    p_unp = sub.add_parser("unpack", help="Extract active .arkpak files back to loose files")
    p_unp.add_argument("--out", default=None, help="Output directory (defaults to ARK_ROOT)")

    p_tune = sub.add_parser("tune", help="Apply verified UE4.5 graphics/FPS profile (Scalability.ini + Engine.ini)")
    p_tune.add_argument("--profile", choices=GFX_PROFILES, default="balanced", help="balanced | quality | performance")

    p_rep = sub.add_parser("repack-hot", help="Reorder active .arkpak files Hot-First using vfs_accessed.txt + tighter Zstd")
    p_rep.add_argument("--zstd-level", type=int, default=9)
    p_rep.add_argument("--seekfree-level", type=int, default=12)
    p_rep.add_argument("--split-cold-dlc", action="store_true", help="Move never-opened DLC files from core_dlc_shared into toggleable module dlc_cold_assets")

    p_purge = sub.add_parser("purge-vault", help="Delete raw_backup and junk in Vault to free GB")
    p_purge.add_argument("--all", action="store_true", help="Also delete disabled map/mod .arkpak modules")

    p_rest = sub.add_parser("restore", help="Restore ARK back to vanilla loose files")
    p_rest.add_argument("--force", action="store_true", help="Force partial restore even if raw_backup was purged")
    p_rest.add_argument("--from-paks", action="store_true", help="Rebuild loose files from active .arkpak containers if raw_backup was purged")
    sub.add_parser("status", help="Show disk footprint and module status")

    args = ap.parse_args()
    if args.cmd == "optimize":
        cmd_optimize(Path(args.pak_dir), zstd_level=args.zstd_level, keep_raw_backup=not args.no_backup, compress_vault=args.compress_vault, cache_mb=args.cache_mb)
    elif args.cmd == "launch":
        cmd_launch(args.extra, wait_exit=not args.no_wait, low_memory=args.low_memory, no_sky=args.no_sky, profile_cpu=args.profile_cpu, sample_cpu=args.sample_cpu)
    elif args.cmd == "enable":
        cmd_toggle_module(args.module, True)
    elif args.cmd == "disable":
        cmd_toggle_module(args.module, False)
    elif args.cmd == "verify":
        ok = cmd_verify(full=args.full)
        if not ok:
            sys.exit(1)
    elif args.cmd == "unpack":
        cmd_unpack(Path(args.out) if args.out else None)
    elif args.cmd == "tune":
        apply_turbo_ini(profile=args.profile)
    elif args.cmd == "repack-hot":
        cmd_repack_hot(zstd_level=args.zstd_level, seekfree_level=args.seekfree_level, split_cold_dlc=args.split_cold_dlc)
    elif args.cmd == "purge-vault":
        cmd_purge_vault(keep_modules=not args.all)
    elif args.cmd == "restore":
        cmd_restore(force=args.force, from_paks=args.from_paks)
    elif args.cmd == "status":
        cmd_status()
