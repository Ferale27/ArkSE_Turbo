import os
import pathlib
import pefile
from compression import zstd

exe = r"D:\SteamLibrary\steamapps\common\ARK\ShooterGame\Binaries\Win64\ShooterGame.exe"
pe = pefile.PE(exe, fast_load=True)
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
print("=== KERNEL32 FILE / MEMORY / THREAD IMPORTS ===")
for entry in pe.DIRECTORY_ENTRY_IMPORT:
    if entry.dll.decode().lower() == "kernel32.dll":
        fns = [imp.name.decode(errors="ignore") for imp in entry.imports if imp.name]
        for fn in sorted(fns):
            if any(k in fn.lower() for k in ["file", "read", "write", "find", "map", "view", "handle", "attr", "dir", "path", "size", "seek", "pointer", "volume", "library", "proc"]):
                print(" ", fn)

ark = pathlib.Path(r"D:\SteamLibrary\steamapps\common\ARK\ShooterGame")
print("\n=== ZSTD-6 ESTIMATED SIZES PER FOLDER (sampled) ===")
targets = [
    ("SeekFree/TheIsland", ark / "SeekFreeContent/Maps/TheIslandSubMaps", ".umap"),
    ("SeekFree/PrimalEarth", ark / "SeekFreeContent/PrimalEarth", ".uasset"),
    ("Content/PrimalEarth", ark / "Content/PrimalEarth", ".uasset"),
    ("Content/Genesis2", ark / "Content/Genesis2", ".uasset"),
    ("Content/Genesis", ark / "Content/Genesis", ".uasset"),
    ("Content/Abyss", ark / "Content/Abyss", ".uasset"),
    ("Content/Extinction", ark / "Content/Extinction", ".uasset"),
    ("Content/Aberration", ark / "Content/Aberration", ".uasset"),
    ("Content/ScorchedEarth", ark / "Content/ScorchedEarth", ".uasset"),
    ("Content/Reflection", ark / "Content/ReflectionCaptures", ".uasset"),
]
for label, root, ext in targets:
    total_b = 0
    samp_raw = 0
    samp_cmp = 0
    cnt = 0
    for r, _, files in os.walk(root):
        for fn in files:
            if fn.lower().endswith(ext):
                p = os.path.join(r, fn)
                sz = os.path.getsize(p)
                total_b += sz
                cnt += 1
                if samp_raw < 24 * 1024 * 1024 and sz > 0:
                    with open(p, "rb") as f:
                        d = f.read(min(sz, 4 * 1024 * 1024))
                    samp_raw += len(d)
                    samp_cmp += len(zstd.compress(d, level=6))
    ratio = samp_cmp / samp_raw if samp_raw else 1.0
    est_gb = (total_b * ratio) / (1024**3)
    print(f"  {label:22s} | raw={total_b/1024**3:6.2f} GB ({cnt:6,d}) | zstd6_ratio={ratio:.3f} | est={est_gb:5.2f} GB")
