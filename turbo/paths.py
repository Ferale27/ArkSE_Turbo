import os
import re
import json
import string
from pathlib import Path

TURBO_DIR = Path(__file__).resolve().parent
MANIFEST_JSON = TURBO_DIR / "turbo_manifest.json"


def _load_manifest_safe() -> dict:
    if not MANIFEST_JSON.exists():
        return {}
    try:
        return json.loads(MANIFEST_JSON.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _is_valid_ark_root(p: Path) -> bool:
    return (p / "ShooterGame" / "Binaries" / "Win64" / "ShooterGame.exe").is_file()


def _steam_library_roots() -> list[Path]:
    roots: list[Path] = []
    steam_dirs: list[Path] = []
    try:
        import winreg
        for hive, sub in (
            (winreg.HKEY_CURRENT_USER, r"Software\Valve\Steam"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Valve\Steam"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Valve\Steam"),
        ):
            try:
                with winreg.OpenKey(hive, sub) as k:
                    for val_name in ("SteamPath", "InstallPath"):
                        try:
                            val, _ = winreg.QueryValueEx(k, val_name)
                            if val:
                                steam_dirs.append(Path(val))
                        except OSError:
                            pass
            except OSError:
                pass
    except Exception:
        pass

    steam_dirs.append(Path(r"C:\Program Files (x86)\Steam"))
    seen: set[str] = set()
    for sd in steam_dirs:
        if not sd.exists():
            continue
        k = str(sd).lower()
        if k not in seen:
            seen.add(k)
            roots.append(sd)
        vdf = sd / "steamapps" / "libraryfolders.vdf"
        if vdf.is_file():
            try:
                txt = vdf.read_text(encoding="utf-8", errors="ignore")
                for m in re.finditer(r'"path"\s+"([^"]+)"', txt):
                    lp = Path(m.group(1).replace("\\\\", "\\"))
                    lk = str(lp).lower()
                    if lk not in seen:
                        seen.add(lk)
                        roots.append(lp)
            except Exception:
                pass
    return roots


def detect_ark_root() -> Path:
    env = os.environ.get("ARK_ROOT", "").strip()
    if env:
        return Path(env)

    manifest = _load_manifest_safe()
    m_root = manifest.get("ark_root")
    if m_root and _is_valid_ark_root(Path(m_root)):
        return Path(m_root)

    for lib in _steam_library_roots():
        cand = lib / "steamapps" / "common" / "ARK"
        if _is_valid_ark_root(cand):
            return cand

    for drv in string.ascii_uppercase:
        for rel in (
            r"SteamLibrary\steamapps\common\ARK",
            r"Program Files (x86)\Steam\steamapps\common\ARK",
            r"Steam\steamapps\common\ARK",
        ):
            cand = Path(f"{drv}:\\{rel}")
            if _is_valid_ark_root(cand):
                return cand

    return Path(r"C:\Program Files (x86)\Steam\steamapps\common\ARK")


def get_default_vault_root(ark_root: Path) -> Path:
    env = os.environ.get("ARK_VAULT", "").strip()
    if env:
        return Path(env)
    manifest = _load_manifest_safe()
    if manifest.get("vault_root"):
        return Path(manifest["vault_root"])
    return ark_root.parent / "ARK_Vault"


def get_default_pak_dir(ark_root: Path) -> Path:
    env = os.environ.get("ARK_PAK_DIR", "").strip()
    if env:
        return Path(env)
    manifest = _load_manifest_safe()
    if manifest.get("pak_dir"):
        return Path(manifest["pak_dir"])
    return ark_root / "_TurboPaks"


def is_subpath(child: Path, parent: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def get_unique_drives(*paths: Path) -> list[str]:
    drives: list[str] = []
    seen: set[str] = set()
    for p in paths:
        anchor = p.anchor
        if not anchor:
            try:
                anchor = p.resolve().anchor
            except Exception:
                continue
        if anchor:
            norm = anchor.upper()
            if norm not in seen and Path(norm).exists():
                seen.add(norm)
                drives.append(norm)
    return drives
