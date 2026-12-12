import sys
import shutil
from pathlib import Path

TURBO_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TURBO_DIR))
from paths import detect_ark_root, get_default_vault_root
from win32_utils import detect_hardware_profile

ARK_ROOT = detect_ark_root()
CFG_DIR = ARK_ROOT / "ShooterGame" / "Saved" / "Config" / "WindowsNoEditor"
BACKUP_DIR = get_default_vault_root(ARK_ROOT) / "backup_configs"


def backup_configs():
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    for name in ("Engine.ini", "GameUserSettings.ini", "Scalability.ini"):
        src = CFG_DIR / name
        dst = BACKUP_DIR / name
        if src.exists() and not dst.exists():
            shutil.copy2(src, dst)


def upsert_ini_section(path: Path, section: str, kv: dict[str, str]):
    text = path.read_text(encoding="utf-8", errors="ignore") if path.exists() else ""
    lines = text.splitlines()
    out = []
    in_sec = False
    found_sec = False
    seen_keys = set()

    for line in lines:
        s = line.strip()
        if s.startswith("[") and s.endswith("]"):
            if in_sec:
                for k, v in kv.items():
                    if k not in seen_keys:
                        out.append(f"{k}={v}")
                in_sec = False
            if s.lower() == section.lower():
                in_sec = True
                found_sec = True
                seen_keys.clear()
            out.append(line)
        elif in_sec and "=" in s and not s.startswith(";"):
            k = s.split("=", 1)[0].strip()
            if k in kv:
                out.append(f"{k}={kv[k]}")
                seen_keys.add(k)
            else:
                out.append(line)
        else:
            out.append(line)

    if in_sec:
        for k, v in kv.items():
            if k not in seen_keys:
                out.append(f"{k}={v}")
    elif not found_sec:
        if out and out[-1].strip():
            out.append("")
        out.append(section)
        for k, v in kv.items():
            out.append(f"{k}={v}")

    path.write_text("\n".join(out) + "\n", encoding="utf-8")


def apply_turbo_ini(vram_gb: float | None = None, reduce_stutters: bool | None = None):
    """Apply hardware-calibrated INI optimizations for faster loading & fewer freezes."""
    hw = detect_hardware_profile()
    if vram_gb is None:
        vram_gb = float(hw["vram_gb"])
    if reduce_stutters is None:
        reduce_stutters = (vram_gb <= 6.0)

    backup_configs()
    engine_ini = CFG_DIR / "Engine.ini"
    gus_ini = CFG_DIR / "GameUserSettings.ini"

    if vram_gb <= 4.5:
        pool_mb = 2400
    elif vram_gb <= 6.5:
        pool_mb = 3600
    elif vram_gb <= 8.5:
        pool_mb = 4800
    else:
        pool_mb = 6144

    upsert_ini_section(engine_ini, "[/Script/Engine.Engine]", {
        "AsyncLoadingTimeLimit": "18.000000",
        "bAsyncLoadingUseFullTimeLimit": "False",
        "PriorityAsyncLoadingExtraTime": "10.000000",
        "TimeBetweenPurgingPendingKillObjects": "60",
        "LevelStreamingActorsUpdateTimeLimit": "15.0",
    })
    upsert_ini_section(engine_ini, "[TextureStreaming]", {
        "PoolSize": str(pool_mb),
        "AllowStreamingLightmaps": "True",
        "UseDynamicStreaming": "True",
    })
    upsert_ini_section(engine_ini, "[SystemSettings]", {
        "r.Streaming.PoolSize": str(pool_mb),
        "r.Streaming.LimitPoolSizeToVRAM": "1",
        "r.Streaming.HLODStrategy": "2",
        "r.Streaming.UseFixedPoolSize": "1",
        "r.FinishCurrentFrame": "0",
        "r.OneFrameThreadLag": "1",
    })

    if reduce_stutters and gus_ini.exists():
        upsert_ini_section(gus_ini, "[/Script/ShooterGame.ShooterGameUserSettings]", {
            "ActiveLingeringWorldTiles": "1",
            "bDistanceFieldShadowing": "False",
            "bUseDistanceFieldAmbientOcclusion": "False",
            "TrueSkyQuality": "0.000000",
        })
    print(
        f"[INI] Applied TurboSlim Engine/Streaming tuning "
        f"(GPU={hw['gpu_name']}, VRAM={vram_gb:.1f}GB -> PoolSize={pool_mb}MB, "
        f"AsyncLoadingTimeLimit=18ms, reduce_stutters={reduce_stutters})."
    )


def restore_ini():
    for name in ("Engine.ini", "GameUserSettings.ini", "Scalability.ini"):
        bak = BACKUP_DIR / name
        if bak.exists():
            shutil.copy2(bak, CFG_DIR / name)
    print("[INI] Restored original INI backups.")


if __name__ == "__main__":
    apply_turbo_ini()
