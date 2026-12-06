import os
import sys
import json
import time
import shutil
import ctypes
import ctypes.wintypes as wt
import argparse
from pathlib import Path
from collections import defaultdict

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

TURBO_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TURBO_DIR))
from arkpak import build_arkpak, verify_arkpak_sample
from ini_tuner import apply_turbo_ini, restore_ini

ARK_ROOT = Path(os.environ.get("ARK_ROOT", r"D:\SteamLibrary\steamapps\common\ARK"))
ARK_SG = ARK_ROOT / "ShooterGame"
ARK_BIN = ARK_SG / "Binaries" / "Win64"
EXE_PATH = ARK_BIN / "ShooterGame.exe"
PDB_PATH = ARK_BIN / "ShooterGame.pdb"
DLL_PATH = TURBO_DIR / "ark_turbo.dll"
CLOSURE_JSON = TURBO_DIR / "theisland_closure.json"
MANIFEST_JSON = TURBO_DIR / "turbo_manifest.json"
CFG_PATH = TURBO_DIR / "ark_turbo.cfg"
VAULT_ROOT = Path(os.environ.get("ARK_VAULT", r"D:\ARK_Vault"))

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


class SYMBOL_INFO(ctypes.Structure):
    _fields_ = [
        ("SizeOfStruct", wt.ULONG), ("TypeIndex", wt.ULONG),
        ("Reserved", ctypes.c_uint64 * 2), ("Index", wt.ULONG),
        ("Size", wt.ULONG), ("ModBase", ctypes.c_uint64),
        ("Flags", wt.ULONG), ("Value", ctypes.c_uint64),
        ("Address", ctypes.c_uint64),
        ("Register", wt.ULONG), ("Scope", wt.ULONG), ("Tag", wt.ULONG),
        ("NameLen", wt.ULONG), ("MaxNameLen", wt.ULONG),
        ("Name", ctypes.c_char * 512),
    ]


def resolve_ue4_hook_rvas() -> list[tuple[str, int, int]]:
    """Resolve PlayMovie, WaitMovie, LoadMap RVAs from ShooterGame.pdb (or Vault copy)."""
    pdb_dir = ARK_BIN if PDB_PATH.exists() else (VAULT_ROOT / "dev")
    if not (pdb_dir / "ShooterGame.pdb").exists():
        if MANIFEST_JSON.exists():
            m = json.loads(MANIFEST_JSON.read_text(encoding="utf-8"))
            if "hook_rvas" in m:
                return [tuple(x) for x in m["hook_rvas"]]
        return []

    pe = pefile.PE(str(EXE_PATH), fast_load=True)
    raw = EXE_PATH.read_bytes()
    dbghelp = ctypes.WinDLL("dbghelp.dll", use_last_error=True)
    dbghelp.SymLoadModuleExW.argtypes = [wt.HANDLE, wt.HANDLE, wt.LPCWSTR, wt.LPCWSTR, ctypes.c_uint64, wt.DWORD, ctypes.c_void_p, wt.DWORD]
    dbghelp.SymLoadModuleExW.restype = ctypes.c_uint64
    dbghelp.SymFromName.argtypes = [wt.HANDLE, wt.LPCSTR, ctypes.POINTER(SYMBOL_INFO)]
    dbghelp.SymFromName.restype = wt.BOOL

    hProc = wt.HANDLE(0x8888)
    dbghelp.SymSetOptions(0x00000002 | 0x00000004)
    dbghelp.SymInitializeW(hProc, str(pdb_dir), False)
    base = dbghelp.SymLoadModuleExW(hProc, None, str(EXE_PATH), None, 0x140000000, pe.OPTIONAL_HEADER.SizeOfImage, None, 0)
    md = Cs(CS_ARCH_X86, CS_MODE_64)

    targets = [
        ("LoadMap", b"UEngine::LoadMap"),
    ]
    out = []
    for key, sym in targets:
        si = SYMBOL_INFO()
        si.SizeOfStruct = 88
        si.MaxNameLen = 512
        if dbghelp.SymFromName(hProc, sym, ctypes.byref(si)):
            rva = si.Address - base
            off = pe.get_offset_from_rva(rva)
            cum = 0
            safe = True
            for ins in md.disasm(raw[off:off + 36], 0x140000000 + rva):
                if "rip" in ins.op_str.lower() or ins.mnemonic in ("call", "jmp") or ins.mnemonic.startswith("j"):
                    if cum < 14:
                        safe = False
                        break
                cum += ins.size
                if cum >= 14:
                    break
            if safe and 14 <= cum <= 32:
                out.append((key, int(rva), int(cum)))

    # Resolve GObjLoaded + TArray::AddUniqueImpl + TArray::Add via PDB & RIP-relative calls
    si = SYMBOL_INFO(); si.SizeOfStruct = 88; si.MaxNameLen = 512
    if dbghelp.SymFromName(hProc, b"GObjLoaded", ctypes.byref(si)):
        gobj_rva = int(si.Address - base)
        out.append(("GObjLoaded", gobj_rva, 0))

        def _find_gobj_call(fn_sym: bytes) -> tuple[int, int] | None:
            s2 = SYMBOL_INFO(); s2.SizeOfStruct = 88; s2.MaxNameLen = 512
            if not dbghelp.SymFromName(hProc, fn_sym, ctypes.byref(s2)):
                return None
            fn_rva = s2.Address - base
            fn_off = pe.get_offset_from_rva(fn_rva)
            insns = list(md.disasm(raw[fn_off:fn_off + min(max(s2.Size, 512), 4096)], fn_rva))
            for idx_i, ins in enumerate(insns):
                if ins.mnemonic == "lea" and "rip" in ins.op_str.lower():
                    # Compute target RVA from disp
                    if len(ins.bytes) >= 7 and ins.bytes[0] in (0x48, 0x4C) and ins.bytes[1] == 0x8D:
                        import struct
                        disp32 = struct.unpack_from("<i", ins.bytes, len(ins.bytes) - 4)[0]
                        if ins.address + ins.size + disp32 == gobj_rva:
                            for nxt in insns[idx_i + 1:idx_i + 4]:
                                if nxt.mnemonic == "call" and nxt.op_str.startswith("0x"):
                                    tgt_rva = int(nxt.op_str, 16)
                                    tgt_off = pe.get_offset_from_rva(tgt_rva)
                                    cum = 0
                                    safe2 = True
                                    for ti in md.disasm(raw[tgt_off:tgt_off + 36], 0x140000000 + tgt_rva):
                                        if "rip" in ti.op_str.lower() or ti.mnemonic in ("call", "jmp") or ti.mnemonic.startswith("j"):
                                            if cum < 14:
                                                safe2 = False
                                                break
                                        cum += ti.size
                                        if cum >= 14:
                                            break
                                    return (tgt_rva, cum if safe2 and 14 <= cum <= 32 else 0)
            return None

        tadd = _find_gobj_call(b"ULinkerLoad::Preload")
        if tadd:
            out.append(("TArrayAdd", tadd[0], 0))
        addu = _find_gobj_call(b"ULinkerLoad::CreateExport")
        if addu and addu[1] >= 14:
            out.append(("AddUnique", addu[0], addu[1]))

    dbghelp.SymCleanup(hProc)
    return out


def load_profiler_priority() -> dict[str, int]:
    """Read profiler trace so hot startup files are packed sequentially in load order."""
    prio = {}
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


def get_dir_size(p: Path) -> int:
    if not p.exists():
        return 0
    tot = 0
    for r, _, files in os.walk(p):
        for fn in files:
            try:
                tot += os.path.getsize(os.path.join(r, fn))
            except OSError:
                pass
    return tot


def write_turbo_cfg(active_paks: list[Path], hook_rvas: list[tuple[str, int, int]], skip_movies: bool = False, cache_mb: int = 128):
    lines = [
        f"ARK_ROOT={ARK_ROOT}",
        f"LOG_PATH={TURBO_DIR / 'ark_turbo.log'}",
        f"VFS_STRICT=1",
        f"SKIP_MOVIES={1 if skip_movies else 0}",
        f"CACHE_MB={cache_mb}",
    ]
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

    log("[1/6] Resolviendo simbolos PDB y orden de carga del profiler...")
    hook_rvas = resolve_ue4_hook_rvas()
    prio = load_profiler_priority()

    # Load DLC dependency closure if available
    keep_dlc_set = set()
    drop_dlc_map = {}
    if CLOSURE_JSON.exists():
        cl = json.loads(CLOSURE_JSON.read_text(encoding="utf-8"))
        keep_dlc_set = {str(Path(p)).lower() for p in cl.get("keep_dlc_paths", [])}
        drop_dlc_map = cl.get("drop_dlc_paths", {})
        log(f"      Grafo de dependencias cargado: {len(keep_dlc_set):,} archivos DLC necesarios para TheIsland.")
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
                    shutil.move(str(p), str(dev_dir / name))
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

    # Step 3: Modular Official Map Mods & Workshop Mods
    modules_manifest = {}
    if archive_inactive_mods:
        log("[3/6] Modularizando mapas oficiales adicionales y mods de Workshop...")
        mods_dir = ARK_SG / "Content" / "Mods"
        if mods_dir.exists():
            for d in sorted(mods_dir.iterdir()):
                if not d.is_dir():
                    continue
                mod_files = [p for p in d.rglob("*") if p.is_file() and not p.name.lower().endswith(".sm4")]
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

    # Step 4: Dependency-safe pruning of unreferenced DLC environment assets into modular packs
    if prune_dlc_unused and drop_dlc_map:
        log("[4/6] Separando assets de DLC no referenciados por TheIsland...")
        for dlc_name, str_paths in drop_dlc_map.items():
            files = [Path(p) for p in str_paths if Path(p).exists() and not p.lower().endswith(".sm4")]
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

    # Step 5: Pack active Core + TheIsland + Shared DLC Closure into active Zstd .arkpak containers!
    log("[5/6] Comprimiendo nucleo activo + TheIsland + dependencias compartidas en .arkpak Zstd...")
    buckets = {
        "core_seekfree": [],
        "map_theisland": [],
        "core_primalearth": [],
        "core_dlc_shared": [],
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
    for d in sorted(ct_dir.iterdir()):
        if not d.is_dir():
            continue
        dl = d.name.lower()
        if dl in ("movies", "mods"):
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
                    if str(fp).lower() in keep_dlc_set:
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

    # Step 6: Write config, manifest, and tune INIs
    log("[6/6] Generando ark_turbo.cfg y ajustando Engine.ini/GameUserSettings.ini...")
    write_turbo_cfg(active_paks, hook_rvas, skip_movies=False, cache_mb=128)
    apply_turbo_ini(vram_gb=4, reduce_stutters=True)

    manifest = {
        "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "pak_dir": str(pak_dir),
        "vault_root": str(VAULT_ROOT),
        "hook_rvas": hook_rvas,
        "modules": modules_manifest,
    }
    MANIFEST_JSON.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    active_ark_sz = get_dir_size(ARK_ROOT)
    active_pak_sz = sum(p.stat().st_size for p in active_paks if p.exists())
    dt = time.perf_counter() - t0
    log(f"\n=== OPTIMIZACION COMPLETADA en {dt:.1f}s ===")
    log(f"  Carpeta ARK (binarios/config/saved): {active_ark_sz / 1024**3:.2f} GB")
    log(f"  Paquetes activos ({pak_dir})       : {active_pak_sz / 1024**3:.2f} GB")
    log(f"  TOTAL ACTIVO PARA JUGAR THEISLAND  : {(active_ark_sz + active_pak_sz) / 1024**3:.2f} GB")
    if keep_raw_backup:
        log(f"  Nota: Backup temporal guardado en {VAULT_ROOT}. Usa 'purge-vault' o el boton de la GUI tras probar el juego para liberar esos GB en D:\\.")


def cmd_toggle_module(mod_name: str, enable: bool):
    if not MANIFEST_JSON.exists():
        print("No manifest found. Run optimize first.")
        return
    manifest = json.loads(MANIFEST_JSON.read_text(encoding="utf-8"))
    mods = manifest.get("modules", {})
    if mod_name not in mods:
        print(f"Module '{mod_name}' not found. Available:")
        for k, v in sorted(mods.items()):
            print(f"  {k:28s} | active={v['active']} | {v.get('pak_bytes', 0)/1048576:7.1f} MB | {v['type']}")
        return

    entry = mods[mod_name]
    pak_dir = Path(manifest["pak_dir"])
    cur_pak = Path(entry["pak"])
    vault_mods = VAULT_ROOT / "modules"
    if enable and not entry["active"]:
        if not entry.get("pak") and entry.get("raw_dir") and Path(entry["raw_dir"]).exists():
            # Pack on-demand from modules_raw!
            raw_dir = Path(entry["raw_dir"])
            files = [p for p in raw_dir.rglob("*") if p.is_file()]
            dst = pak_dir / f"{mod_name}.arkpak"
            info = build_arkpak(files, raw_dir, dst, zstd_level=6)
            assert verify_arkpak_sample(dst, 15)
            entry.update(info or {})
        else:
            dst = pak_dir / cur_pak.name
            if cur_pak.exists() and cur_pak != dst:
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(cur_pak), str(dst))
        entry["pak"] = str(dst)
        entry["active"] = True
        print(f"[ON] Enabled module {mod_name} -> {dst}")
    elif not enable and entry["active"]:
        if entry["type"] == "core_active":
            print("[WARN] Cannot disable core_active module.")
            return
        dst = vault_mods / cur_pak.name
        if cur_pak.exists() and cur_pak != dst:
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(cur_pak), str(dst))
        entry["pak"] = str(dst)
        entry["active"] = False
        print(f"[OFF] Disabled module {mod_name} -> {dst}")

    active_paks = [Path(v["pak"]) for v in mods.values() if v["active"]]
    hook_rvas = [tuple(x) for x in manifest.get("hook_rvas", [])]
    write_turbo_cfg(active_paks, hook_rvas)
    MANIFEST_JSON.write_text(json.dumps(manifest, indent=2), encoding="utf-8")


def cmd_launch(extra_args: list[str], wait_exit: bool = True):
    if not DLL_PATH.exists():
        raise FileNotFoundError(f"Missing {DLL_PATH}")
    if not CFG_PATH.exists():
        raise FileNotFoundError(f"Missing {CFG_PATH}. Run optimize first.")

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

    # Always disable BattlEye and apply real verified performance flags
    base_args = ["-NoBattlEye", "-nomansky", "-useallavailablecores", "-lowmemory"]
    cmd_args = [a for a in base_args if a.lower() not in [x.lower() for x in extra_args]] + extra_args
    cmd_line = f'"{EXE_PATH}" ' + " ".join(cmd_args)
    os.environ["ARK_TURBO_CFG"] = str(CFG_PATH)
    print(f"[LAUNCH] {cmd_line}")

    k32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)
    k32.CreateProcessW.argtypes = [
        wt.LPCWSTR, wt.LPWSTR, ctypes.c_void_p, ctypes.c_void_p,
        wt.BOOL, wt.DWORD, ctypes.c_void_p, wt.LPCWSTR,
        ctypes.POINTER(STARTUPINFOW), ctypes.POINTER(PROCESS_INFORMATION),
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
    cmd_buf = ctypes.create_unicode_buffer(cmd_line)
    if not k32.CreateProcessW(str(EXE_PATH), cmd_buf, None, None, False, 0x00000004, None, str(ARK_BIN), ctypes.byref(si), ctypes.byref(pi)):
        raise RuntimeError(f"CreateProcessW failed: {ctypes.get_last_error()}")

    dll_bytes = (str(DLL_PATH) + "\0").encode("utf-16-le")
    rmem = k32.VirtualAllocEx(pi.hProcess, None, len(dll_bytes), 0x3000, 0x04)
    written = ctypes.c_size_t(0)
    k32.WriteProcessMemory(pi.hProcess, rmem, dll_bytes, len(dll_bytes), ctypes.byref(written))
    p_ll = k32.GetProcAddress(k32.GetModuleHandleW("kernel32.dll"), b"LoadLibraryW")
    ht = k32.CreateRemoteThread(pi.hProcess, None, 0, p_ll, rmem, 0, None)
    k32.WaitForSingleObject(ht, 15000)
    k32.CloseHandle(ht)
    k32.ResumeThread(pi.hThread)
    print(f"[LAUNCH] ShooterGame.exe PID {pi.dwProcessId} running with ARK TurboSlim VFS.")

    if wait_exit:
        k32.WaitForSingleObject(pi.hProcess, 0xFFFFFFFF)
    k32.CloseHandle(pi.hThread)
    k32.CloseHandle(pi.hProcess)
    return pi.dwProcessId


def cmd_purge_vault(keep_modules: bool = True):
    """Delete raw_backup & junk (and optionally modules) from D:\\ARK_Vault to reclaim disk space."""
    for sub in ("raw_backup", "junk"):
        p = VAULT_ROOT / sub
        if p.exists():
            sz = get_dir_size(p)
            shutil.rmtree(p, ignore_errors=True)
            print(f"[PURGE] Deleted {p} ({sz / 1024**3:.2f} GB freed).")
    if not keep_modules:
        for msub in ("modules", "modules_raw"):
            p = VAULT_ROOT / msub
            if p.exists():
                sz = get_dir_size(p)
                shutil.rmtree(p, ignore_errors=True)
                print(f"[PURGE] Deleted {p} ({sz / 1024**3:.2f} GB freed).")


def cmd_restore():
    """Restore raw files from D:\\ARK_Vault\\raw_backup + junk + modules_raw + dev PDB + INIs back to vanilla."""
    restore_ini()
    restore_roots = [VAULT_ROOT / "raw_backup", VAULT_ROOT / "junk"]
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
    print("[RESTORE] Vanilla files restored.")


def cmd_status():
    ark_sz = get_dir_size(ARK_ROOT)
    vault_sz = get_dir_size(VAULT_ROOT)
    print(f"ARK Dir ({ARK_ROOT}) : {ark_sz / 1024**3:.2f} GB")
    print(f"Vault   ({VAULT_ROOT}) : {vault_sz / 1024**3:.2f} GB")
    if MANIFEST_JSON.exists():
        m = json.loads(MANIFEST_JSON.read_text(encoding="utf-8"))
        pak_dir = Path(m["pak_dir"])
        print(f"Pak Dir ({pak_dir}) : {get_dir_size(pak_dir) / 1024**3:.2f} GB")
        print("\nModules:")
        for k, v in sorted(m.get("modules", {}).items()):
            print(f"  [{'ON ' if v['active'] else 'OFF'}] {k:28s} | {v.get('pak_bytes', 0)/1048576:8.1f} MB | {v['type']}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="ARK TurboSlim Modular Optimizer & Launcher")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_opt = sub.add_parser("optimize", help="Optimize & pack ARK into modular Zstd .arkpak containers")
    p_opt.add_argument("--pak-dir", default=os.environ.get("ARK_PAK_DIR", r"C:\ARK_TurboPaks"), help="Target directory for active .arkpak files (default SSD C:\\ARK_TurboPaks)")
    p_opt.add_argument("--zstd-level", type=int, default=6)
    p_opt.add_argument("--no-backup", action="store_true", help="Do not move raw files to raw_backup (deletes packed raw files after verify)")
    p_opt.add_argument("--compress-vault", action="store_true", help="Also Zstd-compress inactive maps/DLCs into Vault .arkpak files")

    p_launch = sub.add_parser("launch", help="Launch ARK with TurboSlim VFS (-NoBattlEye)")
    p_launch.add_argument("--no-wait", action="store_true")
    p_launch.add_argument("--extra", nargs=argparse.REMAINDER, default=[])

    p_en = sub.add_parser("enable", help="Enable a modular map/mod/DLC pak")
    p_en.add_argument("module")
    p_dis = sub.add_parser("disable", help="Disable a modular map/mod/DLC pak")
    p_dis.add_argument("module")

    p_purge = sub.add_parser("purge-vault", help="Delete raw_backup and junk in Vault to free GB")
    p_purge.add_argument("--all", action="store_true", help="Also delete disabled map/mod .arkpak modules")

    sub.add_parser("restore", help="Restore ARK back to vanilla loose files")
    sub.add_parser("status", help="Show disk footprint and module status")

    args = ap.parse_args()
    if args.cmd == "optimize":
        cmd_optimize(Path(args.pak_dir), zstd_level=args.zstd_level, keep_raw_backup=not args.no_backup, compress_vault=args.compress_vault)
    elif args.cmd == "launch":
        cmd_launch(args.extra, wait_exit=not args.no_wait)
    elif args.cmd == "enable":
        cmd_toggle_module(args.module, True)
    elif args.cmd == "disable":
        cmd_toggle_module(args.module, False)
    elif args.cmd == "purge-vault":
        cmd_purge_vault(keep_modules=not args.all)
    elif args.cmd == "restore":
        cmd_restore()
    elif args.cmd == "status":
        cmd_status()
