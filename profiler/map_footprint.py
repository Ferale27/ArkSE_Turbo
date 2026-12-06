import os
import pathlib

ark = pathlib.Path(r"D:\SteamLibrary\steamapps\common\ARK")

gus = (ark / r"ShooterGame\Saved\Config\WindowsNoEditor\GameUserSettings.ini").read_text(errors="ignore")
for line in gus.splitlines():
    if any(k in line.lower() for k in ["activemod", "lastmap", "server", "dlc", "map", "pool"]):
        print("GUS:", line)

print("\n=== MAP / LEVEL FILES PER CONTENT SUBDIR ===")
ct = ark / "ShooterGame" / "Content"
for d in sorted(ct.iterdir()):
    if not d.is_dir():
        continue
    umap_sz = umap_cnt = 0
    mapdir_sz = mapdir_cnt = 0
    total_sz = total_cnt = 0
    sm4_sz = 0
    for r, dirs, files in os.walk(d):
        rp = pathlib.Path(r)
        rel_parts = [p.lower() for p in rp.relative_to(ct).parts]
        is_map_sub = any(p in ("maps", "submaps", "theislandsubmaps", "reflectioncaptures", "hlod", "foliage", "builtdata") for p in rel_parts)
        for fn in files:
            fp = rp / fn
            sz = fp.stat().st_size
            total_sz += sz
            total_cnt += 1
            if fn.lower().endswith(".umap"):
                umap_sz += sz
                umap_cnt += 1
            if fn.lower().endswith(".sm4"):
                sm4_sz += sz
            if is_map_sub:
                mapdir_sz += sz
                mapdir_cnt += 1
    if total_sz > 50 * 1024**2:
        print(f"  {d.name:20s} | total={total_sz/1024**3:6.2f}GB ({total_cnt:6,d}) | .umap={umap_sz/1024**3:5.2f}GB ({umap_cnt:3d}) | map_dirs={mapdir_sz/1024**3:5.2f}GB ({mapdir_cnt:5,d}) | .sm4={sm4_sz/1024**3:5.2f}GB")

print("\n=== SeekFreeContent/Maps BREAKDOWN ===")
sfm = ark / r"ShooterGame\SeekFreeContent\Maps"
for d in sorted(sfm.iterdir()):
    if d.is_dir():
        u = sum(f.stat().st_size for f in d.rglob("*.umap"))
        sm4 = sum(f.stat().st_size for f in d.rglob("*.SM4"))
        tot = sum(f.stat().st_size for f in d.rglob("*") if f.is_file())
        print(f"  {d.name:22s} | total={tot/1024**3:6.2f}GB | .umap={u/1024**3:5.2f}GB | .SM4={sm4/1024**3:5.2f}GB")

print("\n=== TheIslandSubMaps: Content vs SeekFreeContent ===")
c_ti = ct / "Maps" / "TheIslandSubMaps"
s_ti = sfm / "TheIslandSubMaps"
c_files = {p.name: p.stat().st_size for p in c_ti.rglob("*") if p.is_file()}
s_files = {p.name: p.stat().st_size for p in s_ti.rglob("*") if p.is_file()}
overlap = set(c_files) & set(s_files)
print(f"  Content/Maps/TheIslandSubMaps        : {len(c_files)} files, {sum(c_files.values())/1024**3:.2f} GB")
print(f"  SeekFreeContent/Maps/TheIslandSubMaps: {len(s_files)} files, {sum(s_files.values())/1024**3:.2f} GB")
print(f"  Same-name overlap                    : {len(overlap)} files")
for k in sorted(overlap)[:8]:
    print(f"    {k:35s} Content={c_files[k]/1048576:6.2f}MB | SeekFree={s_files[k]/1048576:6.2f}MB")
