import sys
import struct
from pathlib import Path
from compression import zstd

TURBO_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TURBO_DIR))
from paths import detect_ark_root, get_default_pak_dir

pak_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else get_default_pak_dir(detect_ark_root())
for p in sorted(pak_dir.glob("*.arkpak")):
    with open(p, "rb") as f:
        magic, ver, blk, flg, nf, nb, foff, boff, soff, scsz, srsz = struct.unpack("<4sIIIQQQQQQQ", f.read(72))
        f.seek(soff)
        spool = zstd.decompress(f.read(scsz)).decode("utf-8", errors="ignore").split("\x00")
        print(f"=== {p.name}: {nf} files ===")
        for s in spool[:6]:
            print(" ", s)
        # Check if TheIsland.umap is here
        ti = [s for s in spool if "theisland.umap" in s]
        if ti:
            print("  FOUND THEISLAND:", ti)
