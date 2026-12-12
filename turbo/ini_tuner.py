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
SCALABILITY_MARKER = "; ARK_TURBOSLIM_MANAGED_SCALABILITY"

PROFILES = ("balanced", "quality", "performance")


def backup_configs():
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    for name in ("Engine.ini", "GameUserSettings.ini", "Scalability.ini"):
        src = CFG_DIR / name
        dst = BACKUP_DIR / name
        if src.exists() and not dst.exists():
            if name == "Scalability.ini":
                txt = src.read_text(encoding="utf-8", errors="ignore")
                if SCALABILITY_MARKER in txt:
                    continue
            shutil.copy2(src, dst)


def upsert_ini_section(path: Path, section: str, kv: dict[str, str], remove_keys: tuple[str, ...] = ()):
    text = path.read_text(encoding="utf-8", errors="ignore") if path.exists() else ""
    lines = text.splitlines()
    out = []
    in_sec = False
    found_sec = False
    seen_keys = set()
    remove_low = {k.lower() for k in remove_keys}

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
            if k.lower() in remove_low:
                continue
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

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(out) + "\n", encoding="utf-8")


def _pool_mb_for_vram(vram_gb: float, profile: str) -> int:
    if vram_gb <= 4.5:
        return 2200 if profile == "performance" else 2800
    if vram_gb <= 6.5:
        return 3200 if profile == "performance" else 3800
    if vram_gb <= 8.5:
        return 4200 if profile == "performance" else 5000
    return 6144


def _build_scalability_ini(profile: str, vram_gb: float, pool_mb: int) -> str:
    """Build UE4.5 Scalability.ini using ONLY CVars verified present in ShooterGame.exe."""
    aniso = 16 if profile in ("balanced", "quality") else 8
    if profile == "quality":
        aa_q, taa_samples, taa_sharp = 4, 8, 0.55
        vd_med = 0.85
        trans_dim, trans_blur = 48, 0
        ssr_q, sss_scale, sss_set, refr_q = 2, 0.85, 1, 2
        bloom_q, ao32, ssr_pp = 3, 0, 1
        sh_cascades, sh_res, sh_dist, sh_rad = 3, 1536, 0.8, 0.04
        df_sh, df_ao = 0, 0
    elif profile == "performance":
        aa_q, taa_samples, taa_sharp = 3, 4, 0.65
        vd_med = 0.55
        trans_dim, trans_blur = 24, 0
        ssr_q, sss_scale, sss_set, refr_q = 0, 0.0, 0, 0
        bloom_q, ao32, ssr_pp = 1, 0, 0
        sh_cascades, sh_res, sh_dist, sh_rad = 1, 768, 0.35, 0.06
        df_sh, df_ao = 0, 0
    else:  # balanced (crisp TAA + sharp distant LODs/aniso + strong FPS boost)
        aa_q, taa_samples, taa_sharp = 3, 8, 0.6
        vd_med = 0.72
        trans_dim, trans_blur = 32, 0
        ssr_q, sss_scale, sss_set, refr_q = 1, 0.5, 0, 1
        bloom_q, ao32, ssr_pp = 2, 0, 0
        sh_cascades, sh_res, sh_dist, sh_rad = 2, 1024, 0.55, 0.05
        df_sh, df_ao = 0, 0

    lines = [
        SCALABILITY_MARKER,
        f"; Profile={profile} | VRAM={vram_gb:.1f}GB | PoolSize={pool_mb}MB",
        "; Every CVar below is verified inside ShooterGame.exe (UE 4.5 / ARK v361.8).",
        "",
        "[TextureQuality@2]",
        "r.Streaming.MipBias=0",
        f"r.MaxAnisotropy={aniso}",
        f"r.Streaming.PoolSize={pool_mb}",
        "",
        "[TextureQuality@3]",
        "r.Streaming.MipBias=0",
        f"r.MaxAnisotropy={aniso}",
        f"r.Streaming.PoolSize={pool_mb}",
        "",
        "[AntiAliasingQuality@2]",
        f"r.PostProcessAAQuality={aa_q}",
        "r.MSAA.CompositingSampleCount=1",
        f"r.TemporalAASamples={taa_samples}",
        f"r.TemporalAASharpness={taa_sharp}",
        "",
        "[AntiAliasingQuality@3]",
        f"r.PostProcessAAQuality={aa_q}",
        "r.MSAA.CompositingSampleCount=1",
        f"r.TemporalAASamples={taa_samples}",
        f"r.TemporalAASharpness={taa_sharp}",
        "",
        "[ViewDistanceQuality@1]",
        "r.SkeletalMeshLODBias=0",
        f"r.ViewDistanceScale={vd_med}",
        "",
        "[ShadowQuality@0]",
        "r.LightFunctionQuality=0",
        "r.ShadowQuality=2",
        "r.Shadow.CSM.MaxCascades=0",
        "r.Shadow.CSM.MaxFarCascades=0",
        "r.Shadow.AllowForegroundShadows=0",
        "r.Shadow.MaxResolution=512",
        "r.Shadow.RadiusThreshold=0.06",
        "r.Shadow.DistanceScale=0.3",
        "r.Shadow.CSM.TransitionScale=0",
        "r.DistanceFieldShadowing=0",
        "r.DistanceFieldAO=0",
        "",
        "[ShadowQuality@1]",
        "r.LightFunctionQuality=1",
        "r.ShadowQuality=2",
        f"r.Shadow.CSM.MaxCascades={min(sh_cascades, 2)}",
        f"r.Shadow.MaxResolution={min(sh_res, 1024)}",
        f"r.Shadow.RadiusThreshold={sh_rad}",
        f"r.Shadow.DistanceScale={sh_dist}",
        f"r.DistanceFieldShadowing={df_sh}",
        f"r.DistanceFieldAO={df_ao}",
        "",
        "[ShadowQuality@2]",
        "r.LightFunctionQuality=1",
        "r.ShadowQuality=2",
        f"r.Shadow.CSM.MaxCascades={sh_cascades}",
        f"r.Shadow.MaxResolution={sh_res}",
        f"r.Shadow.RadiusThreshold={sh_rad}",
        f"r.Shadow.DistanceScale={sh_dist}",
        f"r.DistanceFieldShadowing={df_sh}",
        f"r.DistanceFieldAO={df_ao}",
        "",
        "[ShadowQuality@3]",
        "r.LightFunctionQuality=1",
        "r.ShadowQuality=3",
        f"r.Shadow.CSM.MaxCascades={sh_cascades}",
        f"r.Shadow.MaxResolution={sh_res}",
        f"r.Shadow.RadiusThreshold={sh_rad}",
        f"r.Shadow.DistanceScale={sh_dist}",
        f"r.DistanceFieldShadowing={df_sh}",
        f"r.DistanceFieldAO={df_ao}",
        "",
    ]

    for lvl in (0, 1, 2, 3):
        lines.extend([
            f"[PostProcessQuality@{lvl}]",
            "r.OneFrameThreadLag=1",
            "r.MotionBlurQuality=0",
            "r.DepthOfFieldQuality=0",
            "r.SceneColorFringeQuality=0",
            "r.LensFlareQuality=0",
            "r.LightShaftQuality=0",
            f"r.BloomQuality={bloom_q if lvl > 0 else min(bloom_q, 1)}",
            "r.AmbientOcclusionLevels=1",
            "r.AmbientOcclusion32BitPrecision=1",
            "r.EyeAdaptationQuality=1",
            f"r.ScreenSpaceReflections={ssr_pp if lvl >= 2 else 0}",
            "",
        ])

    for lvl in (2, 3):
        lines.extend([
            f"[EffectsQuality@{lvl}]",
            f"r.TranslucencyLightingVolumeDim={trans_dim}",
            f"r.TranslucencyVolumeBlur={trans_blur}",
            f"r.RefractionQuality={refr_q}",
            f"r.SSR.Quality={ssr_q}",
            "r.DetailMode=1",
            f"r.SSS.Scale={sss_scale}",
            f"r.SSS.SampleSet={sss_set}",
            "",
        ])

    return "\n".join(lines)


def apply_turbo_ini(
    vram_gb: float | None = None,
    reduce_stutters: bool | None = None,
    profile: str = "balanced",
):
    """Apply verified UE4.5 Engine.ini + Scalability.ini optimizations for faster loading & higher FPS."""
    if profile not in PROFILES:
        raise ValueError(f"Unknown profile '{profile}'. Expected one of: {', '.join(PROFILES)}")

    hw = detect_hardware_profile()
    if vram_gb is None:
        vram_gb = float(hw["vram_gb"])
    if reduce_stutters is None:
        reduce_stutters = (profile == "performance") or (profile == "balanced" and vram_gb <= 6.0)

    backup_configs()
    engine_ini = CFG_DIR / "Engine.ini"
    gus_ini = CFG_DIR / "GameUserSettings.ini"
    scalability_ini = CFG_DIR / "Scalability.ini"

    pool_mb = _pool_mb_for_vram(vram_gb, profile)
    foliage_lod = "1.0" if profile in ("balanced", "quality") else "0.65"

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
    # Apply only safe, UE 4.5-verified CVars (avoid r.CreateShadersOnLoad=1 / r.HZBOcclusion=1 which crash UE 4.5 async shader loading)
    upsert_ini_section(
        engine_ini,
        "[SystemSettings]",
        {
            "r.Streaming.PoolSize": str(pool_mb),
            "r.Streaming.MipBias": "0",
            "r.EarlyZPass": "2",
            "r.FinishCurrentFrame": "0",
            "r.OneFrameThreadLag": "1",
            "foliage.LODDistanceScale": foliage_lod,
        },
        remove_keys=(
            "r.Streaming.HLODStrategy",
            "r.Streaming.LimitPoolSizeToVRAM",
            "r.Streaming.UseFixedPoolSize",
            "r.CreateShadersOnLoad",
            "r.HZBOcclusion",
        ),
    )

    scalability_ini.parent.mkdir(parents=True, exist_ok=True)
    scalability_ini.write_text(_build_scalability_ini(profile, vram_gb, pool_mb), encoding="utf-8")

    if reduce_stutters and gus_ini.exists():
        upsert_ini_section(gus_ini, "[/Script/ShooterGame.ShooterGameUserSettings]", {
            "ActiveLingeringWorldTiles": "1",
            "bDistanceFieldShadowing": "False",
            "bUseDistanceFieldAmbientOcclusion": "False",
            "TrueSkyQuality": "0.000000",
        })
    print(
        f"[INI] Applied TurboSlim profile='{profile}' "
        f"(GPU={hw['gpu_name']}, VRAM={vram_gb:.1f}GB -> PoolSize={pool_mb}MB, "
        f"AsyncLoadingTimeLimit=18ms, Scalability.ini updated)."
    )


def restore_ini():
    for name in ("Engine.ini", "GameUserSettings.ini", "Scalability.ini"):
        bak = BACKUP_DIR / name
        dst = CFG_DIR / name
        if bak.exists():
            shutil.copy2(bak, dst)
        elif name == "Scalability.ini" and dst.exists():
            txt = dst.read_text(encoding="utf-8", errors="ignore")
            if SCALABILITY_MARKER in txt:
                dst.unlink()
    print("[INI] Restored original INI backups.")


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="Apply verified ARK TurboSlim INI & Scalability graphics profiles")
    ap.add_argument("--profile", choices=PROFILES, default="balanced")
    ap.add_argument("--vram-gb", type=float, default=None)
    args = ap.parse_args()
    apply_turbo_ini(vram_gb=args.vram_gb, profile=args.profile)
