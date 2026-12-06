import struct
from pathlib import Path
from compression import zstd

# 1. Verify ScoutDamageStageEntry.uasset and ProjTekShoulderCannon_Base.uasset inside core_dlc_shared.arkpak vs raw_backup!
pak = Path(r"C:\ARK_TurboPaks\core_dlc_shared.arkpak")
targets = {
    "shootergame/content/extinction/dinos/scout/scoutdamagestageentry.uasset",
    "shootergame/content/genesis/weapons/shouldercannon/projtekshouldercannon_base.uasset",
    "shootergame/content/extinction/dinos/scout/scout_character_bp.uasset",
    "shootergame/content/extinction/dinos/scout/dinoattackstateranged_scout.uasset",
}

def extract_from_pak(pak_path: Path, want: set[str]):
    out = {}
    with open(pak_path, "rb") as f:
        magic, ver, blk_sz, flg, nf, nb, foff, boff, soff, scsz, srsz = struct.unpack("<4sIIIQQQQQQQ", f.read(72))
        f.seek(foff); ftab = f.read(nf * 32)
        f.seek(boff); btab = f.read(nb * 24)
        f.seek(soff); spool = zstd.decompress(f.read(scsz))
        for i in range(nf):
            h64, rsz, poff, fblk, off_blk, _ = struct.unpack("<QQIIII", ftab[i*32:(i+1)*32])
            end = spool.index(0, poff)
            rp = spool[poff:end].decode("utf-8")
            if rp in want:
                buf = bytearray()
                rem = rsz
                cur_blk = fblk
                in_off = off_blk
                while rem > 0:
                    coff, csz, brsz, bflg, _ = struct.unpack("<QIIII", btab[cur_blk*24:(cur_blk+1)*24])
                    f.seek(coff)
                    raw_blk = zstd.decompress(f.read(csz)) if bflg == 1 else f.read(csz)
                    take = min(rem, brsz - in_off)
                    buf.extend(raw_blk[in_off:in_off+take])
                    rem -= take
                    cur_blk += 1
                    in_off = 0
                out[rp] = bytes(buf)
    return out

ext = extract_from_pak(pak, targets)
for rp, data in ext.items():
    bak = Path(r"D:\ARK_Vault\raw_backup") / rp
    orig = bak.read_bytes()
    print(f"MATCH={data == orig} len_pak={len(data)} len_orig={len(orig)} | {rp}")

# 2. Check why s_flamethrower_burning_5 / Buff_Frozen were missed in raw_backup!
for needle in [b"s_flamethrower_burning_5", b"Buff_Frozen", b"EdgeOfWorldIceCrystal", b"MIC_Geyser_Lit_1"]:
    found_in = []
    for p in Path(r"D:\ARK_Vault\raw_backup\ShooterGame\SeekFreeContent\PrimalEarth\CoreBlueprints").glob("*.uasset"):
        with open(p, "rb") as f:
            pos = 0
            while True:
                chunk = f.read(16 * 1024 * 1024)
                if not chunk:
                    break
                idx = chunk.find(needle)
                if idx != -1:
                    found_in.append((p.name, pos + idx))
                    break
                pos += len(chunk) - 64
                f.seek(pos)
                if len(chunk) < 16 * 1024 * 1024:
                    break
    print(f"Needle {needle.decode():26s} -> {found_in}")
