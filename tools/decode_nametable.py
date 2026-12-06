import struct
from pathlib import Path

ark = Path(r"D:\SteamLibrary\steamapps\common\ARK\ShooterGame")
for p in [
    ark / r"Content\PrimalEarth\Dinos\Carno\Carno_Character_BP.uasset",
    ark / r"Content\Maps\TheIslandSubMaps\TheIsland.umap",
    ark / r"SeekFreeContent\PrimalEarth\CoreBlueprints\PrimalGameData_BP.uasset",
]:
    b = p.read_bytes()[:131072]
    print(f"=== {p.name} ===")
    # Scan for /Game/ ASCII strings in the first 128KB to find NameTable start and NameCount/NameOffset
    pos = 0
    hits = []
    while len(hits) < 10:
        idx = b.find(b"/Game/", pos)
        if idx == -1:
            break
        slen = struct.unpack("<i", b[idx-4:idx])[0] if idx >= 4 else 0
        if 6 <= slen <= 260:
            hits.append((idx - 4, b[idx:idx+slen-1].decode(errors="ignore")))
        pos = idx + 1
    print("  Sample /Game/ names:", hits[:5])
    # Also dump header bytes 0x18..0x68 as uint32
    u32s = struct.unpack("<20I", b[0x18:0x68])
    for i, v in enumerate(u32s):
        print(f"  +0x{0x18 + i*4:02x}: {v:10d} (0x{v:08x})")
