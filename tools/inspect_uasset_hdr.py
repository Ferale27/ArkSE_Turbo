import json
import struct
from pathlib import Path

# 1. Check trace hits
trace = Path(r"C:\Users\Ferale\Documents\antigravity\ARK\profiler\runs\20261206_172617\ark_trace.jsonl")
sf_hits = ct_hits = sm4_hits = 0
theisland_files = set()
dlc_hits = {}
for l in trace.read_text(encoding="utf-8", errors="replace").splitlines():
    if not l.strip():
        continue
    e = json.loads(l)
    n = e.get("n", "").replace("\\", "/")
    if ".sm4" in n.lower():
        sm4_hits += 1
    if "theislandsubmaps" in n.lower():
        theisland_files.add(n)
    if "/seekfreecontent/" in n.lower():
        sf_hits += 1
    elif "/content/" in n.lower():
        ct_hits += 1
        parts = n.lower().split("/content/")
        if len(parts) > 1:
            top = parts[1].split("/")[0]
            dlc_hits[top] = dlc_hits.get(top, 0) + 1

print(f"Trace hits: SeekFreeContent={sf_hits}, Content={ct_hits}, .SM4={sm4_hits}")
print("TheIslandSubMaps accessed:", sorted(theisland_files)[:10], "total:", len(theisland_files))
print("Content top dirs accessed during TheIsland load:", sorted(dlc_hits.items(), key=lambda x: -x[1]))

# 2. Inspect FPackageFileSummary of a sample Content .uasset and SeekFree .uasset
ark = Path(r"D:\SteamLibrary\steamapps\common\ARK\ShooterGame")
samples = [
    ark / r"Content\PrimalEarth\Dinos\Carno\Carno_Character_BP.uasset",
    ark / r"Content\Maps\TheIslandSubMaps\TheIsland.umap",
    ark / r"SeekFreeContent\PrimalEarth\CoreBlueprints\PrimalGameData_BP.uasset",
    ark / r"SeekFreeContent\Maps\TheIslandSubMaps\A1_Near.umap",
]
for p in samples:
    if not p.exists():
        print("MISSING:", p)
        continue
    b = p.read_bytes()[:256]
    tag, legacy_ver = struct.unpack("<Ii", b[:8])
    print(f"\n=== {p.name} ({p.stat().st_size:,} B) ===")
    print(f"  Tag=0x{tag:08X} LegacyVer={legacy_ver}")
    # Dump first 96 bytes as int32s to verify ARK custom header fields
    ints = struct.unpack("<24i", b[:96])
    print("  int32[0..15]:", ints[:16])
    # Check FString FolderName offset by finding ASCII /Game or None
    for off in range(16, 120):
        slen = struct.unpack("<i", b[off:off+4])[0]
        if 2 <= slen <= 64 and off + 4 + slen <= 180:
            sub = b[off+4:off+4+slen]
            if sub.endswith(b"\x00") and all(32 <= c < 127 for c in sub[:-1]):
                print(f"  FString @+0x{off:02x}: {sub[:-1].decode()}")
