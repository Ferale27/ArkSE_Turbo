import os
import sys
import struct
import time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

try:
    from compression import zstd as _stdlib_zstd

    def zstd_compress(data: bytes, level: int = 6) -> bytes:
        return _stdlib_zstd.compress(data, level=level)

    def zstd_decompress(data: bytes) -> bytes:
        return _stdlib_zstd.decompress(data)
except ImportError:
    import zstandard as _zstandard

    def zstd_compress(data: bytes, level: int = 6) -> bytes:
        return _zstandard.ZstdCompressor(level=level).compress(data)

    def zstd_decompress(data: bytes) -> bytes:
        return _zstandard.ZstdDecompressor().decompress(data)

ARKP_MAGIC = b"ARKP"
ARKP_VERSION = 1
DEFAULT_BLOCK_SIZE = 256 * 1024  # 256 KB uncompressed block size


def fnv1a_64(data: bytes) -> int:
    h = 0xCBF29CE484222325
    for b in data:
        h ^= b
        h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


def normalize_rel_path(path: Path, ark_root: Path) -> str:
    rel = path.relative_to(ark_root).as_posix().lower()
    return rel


def _compress_block(args):
    idx, raw_bytes, level = args
    comp = zstd_compress(raw_bytes, level=level)
    if len(comp) < len(raw_bytes):
        return idx, comp, len(raw_bytes), 1
    return idx, raw_bytes, len(raw_bytes), 0


def build_arkpak_pairs(
    pairs: list[tuple[Path, str]],
    out_pak: Path,
    zstd_level: int = 6,
    block_size: int = DEFAULT_BLOCK_SIZE,
    priority_order: dict[str, int] | None = None,
    workers: int = 8,
):
    """Pack (source_path, normalized_rel_path) pairs into a modular .arkpak v1 Zstd container."""
    t0 = time.perf_counter()
    out_pak.parent.mkdir(parents=True, exist_ok=True)

    # Deduplicate by normalized relative path (last entry wins), then sort:
    # profiler hot-order first if provided, then directory/name so related assets cluster!
    dedup: dict[str, tuple[int, Path, int]] = {}
    for fp, rel in pairs:
        if not fp.is_file():
            continue
        rel_l = rel.replace("\\", "/").lower().lstrip("/")
        if not rel_l:
            continue
        sz = fp.stat().st_size
        prio = priority_order.get(rel_l, 999999999) if priority_order else 999999999
        dedup[rel_l] = (prio, fp, sz)
    items = [(prio, rel_l, fp, sz) for rel_l, (prio, fp, sz) in dedup.items()]
    items.sort(key=lambda x: (x[0], x[1]))

    if not items:
        print(f"[SKIP] No files to pack for {out_pak.name}")
        return None

    # Plan blocks: batch small (< block_size) files sequentially into solid blocks;
    # large (>= block_size) files get dedicated aligned blocks.
    raw_blocks = []  # list of (block_idx, bytes) -> streamed in batches to compressor
    file_records = []  # (rel_bytes, hash64, raw_size, first_block, off_in_block)

    cur_buf = bytearray()
    cur_block_idx = 0

    # We write data blocks directly while compressing in chunks of 32 blocks to keep RAM bounded!
    HEADER_FMT = "<4sIIIQQQQQQQ"
    HEADER_SIZE = struct.calcsize(HEADER_FMT)  # 72 bytes
    BLOCK_FMT = "<QIIII"  # comp_offset, comp_size, raw_size, flags, reserved (24 bytes)
    FILE_FMT = "<QQIIII"  # hash64, raw_size, path_off, first_block, off_in_block, reserved (32 bytes)

    tmp_pak = out_pak.with_suffix(".arkpak.tmp")
    block_records = []  # (comp_offset, comp_size, raw_size, flags)
    pending_compress = []
    total_raw = 0
    total_comp = 0

    def flush_pending(fout, pool):
        nonlocal total_comp
        if not pending_compress:
            return
        for idx, payload, rsz, flags in pool.map(_compress_block, pending_compress):
            off = fout.tell()
            fout.write(payload)
            block_records.append((off, len(payload), rsz, flags))
            total_comp += len(payload)
        pending_compress.clear()

    with open(tmp_pak, "wb") as fout, ThreadPoolExecutor(max_workers=workers) as pool:
        fout.write(b"\x00" * HEADER_SIZE)

        def queue_block(bdata: bytes):
            nonlocal cur_block_idx
            pending_compress.append((cur_block_idx, bdata, zstd_level))
            cur_block_idx += 1
            if len(pending_compress) >= 64:
                flush_pending(fout, pool)

        for _, rel, fp, sz in items:
            rel_b = rel.encode("utf-8")
            h64 = fnv1a_64(rel_b)

            if sz == 0:
                file_records.append((rel_b, h64, 0, 0, 0))
                continue

            if sz < block_size:
                raw_data = fp.read_bytes()
                actual_sz = len(raw_data)
                if actual_sz == 0:
                    file_records.append((rel_b, h64, 0, 0, 0))
                    continue
                total_raw += actual_sz
                if actual_sz < block_size:
                    if len(cur_buf) + actual_sz > block_size:
                        queue_block(bytes(cur_buf))
                        cur_buf.clear()
                    off_in_blk = len(cur_buf)
                    first_blk = cur_block_idx
                    cur_buf.extend(raw_data)
                    file_records.append((rel_b, h64, actual_sz, first_blk, off_in_blk))
                else:
                    if cur_buf:
                        queue_block(bytes(cur_buf))
                        cur_buf.clear()
                    first_blk = cur_block_idx
                    for pos in range(0, actual_sz, block_size):
                        queue_block(raw_data[pos:pos + block_size])
                    file_records.append((rel_b, h64, actual_sz, first_blk, 0))
            else:
                if cur_buf:
                    queue_block(bytes(cur_buf))
                    cur_buf.clear()
                first_blk = cur_block_idx
                actual_sz = 0
                with open(fp, "rb") as fin:
                    while True:
                        chunk = fin.read(block_size)
                        if not chunk:
                            break
                        actual_sz += len(chunk)
                        queue_block(chunk)
                total_raw += actual_sz
                file_records.append((rel_b, h64, actual_sz, first_blk if actual_sz > 0 else 0, 0))

        if cur_buf:
            queue_block(bytes(cur_buf))
            cur_buf.clear()
        flush_pending(fout, pool)

        # Build string pool
        str_pool = bytearray()
        file_table_bytes = bytearray()
        for rel_b, h64, rsz, fblk, off_blk in file_records:
            p_off = len(str_pool)
            str_pool.extend(rel_b)
            str_pool.append(0)
            file_table_bytes.extend(struct.pack(FILE_FMT, h64, rsz, p_off, fblk, off_blk, 0))

        block_table_bytes = bytearray()
        for coff, csz, rsz, flg in block_records:
            block_table_bytes.extend(struct.pack(BLOCK_FMT, coff, csz, rsz, flg, 0))

        files_offset = fout.tell()
        fout.write(file_table_bytes)
        blocks_offset = fout.tell()
        fout.write(block_table_bytes)
        strings_offset = fout.tell()
        strings_comp = zstd_compress(bytes(str_pool), level=zstd_level)
        fout.write(strings_comp)

        fout.seek(0)
        fout.write(struct.pack(
            HEADER_FMT,
            ARKP_MAGIC,
            ARKP_VERSION,
            block_size,
            0,
            len(file_records),
            len(block_records),
            files_offset,
            blocks_offset,
            strings_offset,
            len(strings_comp),
            len(str_pool),
        ))

    if out_pak.exists():
        out_pak.unlink()
    tmp_pak.rename(out_pak)
    final_sz = out_pak.stat().st_size
    dt = time.perf_counter() - t0
    ratio = final_sz / total_raw if total_raw else 1.0
    print(f"[PACKED] {out_pak.name:28s} | {len(file_records):6,d} files | {total_raw/1048576:8.1f} MB -> {final_sz/1048576:7.1f} MB (ratio={ratio:.3f}) in {dt:.1f}s")
    return {
        "pak": str(out_pak),
        "files": len(file_records),
        "blocks": len(block_records),
        "raw_bytes": total_raw,
        "pak_bytes": final_sz,
    }


def build_arkpak(
    files: list[Path],
    ark_root: Path,
    out_pak: Path,
    zstd_level: int = 6,
    block_size: int = DEFAULT_BLOCK_SIZE,
    priority_order: dict[str, int] | None = None,
    workers: int = 8,
):
    """Pack a list of files under ark_root into a modular .arkpak v1 Zstd-compressed container."""
    pairs = [(fp, normalize_rel_path(fp, ark_root)) for fp in files if fp.is_file()]
    return build_arkpak_pairs(
        pairs,
        out_pak,
        zstd_level=zstd_level,
        block_size=block_size,
        priority_order=priority_order,
        workers=workers,
    )


def verify_arkpak_sample(pak_path: Path, sample_count: int = 20) -> bool:
    """Read back header, index, and random sample files to verify integrity."""
    with open(pak_path, "rb") as f:
        hdr = f.read(72)
        magic, ver, blk_sz, flags, nfiles, nblocks, f_off, b_off, s_off, s_csz, s_rsz = struct.unpack("<4sIIIQQQQQQQ", hdr)
        assert magic == ARKP_MAGIC and ver == ARKP_VERSION, f"Bad header in {pak_path}"
        f.seek(f_off)
        ftab = f.read(nfiles * 32)
        f.seek(b_off)
        btab = f.read(nblocks * 24)
        f.seek(s_off)
        spool = zstd_decompress(f.read(s_csz))
        assert len(spool) == s_rsz

        step = max(1, nfiles // sample_count)
        for i in range(0, nfiles, step):
            h64, rsz, p_off, fblk, off_blk, _ = struct.unpack("<QQIIII", ftab[i*32:(i+1)*32])
            end = spool.index(0, p_off)
            path_b = spool[p_off:end]
            assert fnv1a_64(path_b) == h64
            if rsz > 0:
                coff, csz, brsz, bflg, _ = struct.unpack("<QIIII", btab[fblk*24:(fblk+1)*24])
                f.seek(coff)
                cdata = f.read(csz)
                raw = zstd_decompress(cdata) if bflg == 1 else cdata
                assert len(raw) == brsz
                assert off_blk < brsz
    return True


def verify_arkpak_full(pak_path: Path, workers: int = 8) -> dict:
    """Exhaustively verify EVERY file record and EVERY compressed block in an .arkpak container."""
    t0 = time.perf_counter()
    with open(pak_path, "rb") as f:
        hdr = f.read(72)
        if len(hdr) != 72:
            raise AssertionError(f"Truncated header in {pak_path}")
        magic, ver, blk_sz, flags, nfiles, nblocks, f_off, b_off, s_off, s_csz, s_rsz = struct.unpack("<4sIIIQQQQQQQ", hdr)
        if magic != ARKP_MAGIC or ver != ARKP_VERSION or blk_sz == 0:
            raise AssertionError(f"Bad header in {pak_path}")

        f.seek(f_off)
        ftab = f.read(nfiles * 32)
        if len(ftab) != nfiles * 32:
            raise AssertionError(f"Truncated file table in {pak_path}")
        f.seek(b_off)
        btab = f.read(nblocks * 24)
        if len(btab) != nblocks * 24:
            raise AssertionError(f"Truncated block table in {pak_path}")
        f.seek(s_off)
        spool = zstd_decompress(f.read(s_csz))
        if len(spool) != s_rsz:
            raise AssertionError(f"Corrupt string pool in {pak_path}")

        blocks = [struct.unpack_from("<QIIII", btab, i * 24) for i in range(nblocks)]

        # 1. Verify every file record's path hash and block bounds
        for i in range(nfiles):
            h64, rsz, p_off, fblk, off_blk, _ = struct.unpack_from("<QQIIII", ftab, i * 32)
            end = spool.index(0, p_off)
            path_b = spool[p_off:end]
            if fnv1a_64(path_b) != h64:
                raise AssertionError(f"Hash mismatch for {path_b!r} in {pak_path}")
            if rsz > 0:
                if fblk >= nblocks or off_blk >= blocks[fblk][2]:
                    raise AssertionError(f"Invalid block range for {path_b!r} in {pak_path}")
                last_blk = fblk + (off_blk + rsz - 1) // blk_sz
                if last_blk >= nblocks:
                    raise AssertionError(f"File overflows block table: {path_b!r} in {pak_path}")

        # 2. Decompress and verify every single block in parallel batches
        def _check_block(item):
            bidx, cdata, expected_rsz, bflg = item
            raw = zstd_decompress(cdata) if bflg == 1 else cdata
            if len(raw) != expected_rsz:
                raise AssertionError(f"Block {bidx} size mismatch ({len(raw)} != {expected_rsz}) in {pak_path}")
            return expected_rsz

        total_raw = 0
        with ThreadPoolExecutor(max_workers=workers) as pool:
            batch = []
            for bidx, (coff, csz, brsz, bflg, _) in enumerate(blocks):
                f.seek(coff)
                cdata = f.read(csz)
                if len(cdata) != csz:
                    raise AssertionError(f"Truncated block {bidx} in {pak_path}")
                batch.append((bidx, cdata, brsz, bflg))
                if len(batch) >= 64:
                    total_raw += sum(pool.map(_check_block, batch))
                    batch.clear()
            if batch:
                total_raw += sum(pool.map(_check_block, batch))

    dt = time.perf_counter() - t0
    return {
        "pak": str(pak_path),
        "files": nfiles,
        "blocks": nblocks,
        "raw_bytes": total_raw,
        "elapsed_s": round(dt, 2),
    }


def unpack_arkpak(pak_path: Path, out_root: Path, overwrite: bool = True) -> dict:
    """Extract all files from an .arkpak v1 container back to loose files under out_root."""
    t0 = time.perf_counter()
    out_root.mkdir(parents=True, exist_ok=True)
    extracted_files = 0
    extracted_bytes = 0

    with open(pak_path, "rb") as f:
        hdr = f.read(72)
        magic, ver, blk_sz, flags, nfiles, nblocks, f_off, b_off, s_off, s_csz, s_rsz = struct.unpack("<4sIIIQQQQQQQ", hdr)
        if magic != ARKP_MAGIC or ver != ARKP_VERSION or blk_sz == 0:
            raise AssertionError(f"Bad header in {pak_path}")
        f.seek(f_off)
        ftab = f.read(nfiles * 32)
        f.seek(b_off)
        btab = f.read(nblocks * 24)
        f.seek(s_off)
        spool = zstd_decompress(f.read(s_csz))

        blocks = [struct.unpack_from("<QIIII", btab, i * 24) for i in range(nblocks)]
        cached_bidx = -1
        cached_raw = b""

        def get_block(bidx: int) -> bytes:
            nonlocal cached_bidx, cached_raw
            if bidx == cached_bidx:
                return cached_raw
            coff, csz, brsz, bflg, _ = blocks[bidx]
            f.seek(coff)
            cdata = f.read(csz)
            raw = zstd_decompress(cdata) if bflg == 1 else cdata
            if len(raw) != brsz:
                raise AssertionError(f"Corrupt block {bidx} in {pak_path}")
            cached_bidx = bidx
            cached_raw = raw
            return raw

        for i in range(nfiles):
            _, rsz, p_off, fblk, off_blk, _ = struct.unpack_from("<QQIIII", ftab, i * 32)
            end = spool.index(0, p_off)
            rel_path = spool[p_off:end].decode("utf-8")
            dst = out_root / Path(rel_path)
            if not overwrite and dst.exists():
                continue
            dst.parent.mkdir(parents=True, exist_ok=True)
            if rsz == 0:
                dst.write_bytes(b"")
            else:
                with open(dst, "wb") as fout:
                    written = 0
                    while written < rsz:
                        abs_off = off_blk + written
                        bidx = fblk + (abs_off // blk_sz)
                        in_blk = abs_off % blk_sz
                        braw = get_block(bidx)
                        chunk = braw[in_blk:in_blk + (rsz - written)]
                        fout.write(chunk)
                        written += len(chunk)
            extracted_files += 1
            extracted_bytes += rsz

    return {
        "pak": str(pak_path),
        "files": extracted_files,
        "bytes": extracted_bytes,
        "elapsed_s": round(time.perf_counter() - t0, 2),
    }


def repack_arkpak(
    src_pak: Path,
    out_pak: Path,
    zstd_level: int = 9,
    block_size: int = DEFAULT_BLOCK_SIZE,
    priority_order: dict[str, int] | None = None,
    include_predicate=None,
    workers: int = 8,
):
    """Stream-repack an existing .arkpak directly into a new (or same) .arkpak with new ordering,
    Zstd level, and optional include_predicate(rel_path) filter — no loose files needed on disk!"""
    t0 = time.perf_counter()
    out_pak.parent.mkdir(parents=True, exist_ok=True)

    HEADER_FMT = "<4sIIIQQQQQQQ"
    HEADER_SIZE = struct.calcsize(HEADER_FMT)
    BLOCK_FMT = "<QIIII"
    FILE_FMT = "<QQIIII"

    with open(src_pak, "rb") as fin:
        hdr = fin.read(HEADER_SIZE)
        magic, ver, src_blk_sz, _, nfiles, nblocks, f_off, b_off, s_off, s_csz, s_rsz = struct.unpack(HEADER_FMT, hdr)
        if magic != ARKP_MAGIC or ver != ARKP_VERSION or src_blk_sz == 0:
            raise AssertionError(f"Bad header in {src_pak}")
        fin.seek(f_off)
        ftab = fin.read(nfiles * 32)
        fin.seek(b_off)
        btab = fin.read(nblocks * 24)
        fin.seek(s_off)
        spool = zstd_decompress(fin.read(s_csz))

        src_blocks = [struct.unpack_from(BLOCK_FMT, btab, i * 24) for i in range(nblocks)]

        selected = []
        for i in range(nfiles):
            _, rsz, p_off, fblk, off_blk, _ = struct.unpack_from(FILE_FMT, ftab, i * 32)
            end = spool.index(0, p_off)
            rel = spool[p_off:end].decode("utf-8").lower()
            if include_predicate is not None and not include_predicate(rel):
                continue
            prio = priority_order.get(rel, 999999999) if priority_order else 999999999
            selected.append((prio, rel, rsz, fblk, off_blk))

        if not selected:
            print(f"[SKIP] No matching files to repack into {out_pak.name}")
            return None

        selected.sort(key=lambda x: (x[0], x[1]))

        # Small LRU cache of decompressed source blocks (16 blocks = 4 MB) to speed up reordering
        src_cache: dict[int, bytes] = {}
        src_cache_order: list[int] = []

        def get_src_block(bidx: int) -> bytes:
            b = src_cache.get(bidx)
            if b is not None:
                return b
            coff, csz, brsz, bflg, _ = src_blocks[bidx]
            fin.seek(coff)
            cdata = fin.read(csz)
            raw = zstd_decompress(cdata) if bflg == 1 else cdata
            if len(raw) != brsz:
                raise AssertionError(f"Corrupt source block {bidx} in {src_pak}")
            src_cache[bidx] = raw
            src_cache_order.append(bidx)
            if len(src_cache_order) > 32:
                evict = src_cache_order.pop(0)
                src_cache.pop(evict, None)
            return raw

        def iter_file_chunks(rsz: int, fblk: int, off_blk: int, chunk_sz: int):
            rem = rsz
            pos = 0
            buf = bytearray()
            while rem > 0:
                abs_off = off_blk + pos
                bidx = fblk + (abs_off // src_blk_sz)
                in_b = abs_off % src_blk_sz
                braw = get_src_block(bidx)
                take = min(rem, len(braw) - in_b)
                buf.extend(braw[in_b:in_b + take])
                pos += take
                rem -= take
                while len(buf) >= chunk_sz:
                    yield bytes(buf[:chunk_sz])
                    del buf[:chunk_sz]
            if buf:
                yield bytes(buf)

        tmp_pak = out_pak.with_suffix(".arkpak.repack.tmp")
        file_records = []
        block_records = []
        pending_compress = []
        cur_buf = bytearray()
        cur_block_idx = 0
        total_raw = 0

        def flush_pending(fout, pool):
            if not pending_compress:
                return
            for _, payload, rsz_b, flags_b in pool.map(_compress_block, pending_compress):
                off = fout.tell()
                fout.write(payload)
                block_records.append((off, len(payload), rsz_b, flags_b))
            pending_compress.clear()

        with open(tmp_pak, "wb") as fout, ThreadPoolExecutor(max_workers=workers) as pool:
            fout.write(b"\x00" * HEADER_SIZE)

            def queue_block(bdata: bytes):
                nonlocal cur_block_idx
                pending_compress.append((cur_block_idx, bdata, zstd_level))
                cur_block_idx += 1
                if len(pending_compress) >= 64:
                    flush_pending(fout, pool)

            for _, rel, rsz, fblk, off_blk in selected:
                rel_b = rel.encode("utf-8")
                h64 = fnv1a_64(rel_b)
                total_raw += rsz
                if rsz == 0:
                    file_records.append((rel_b, h64, 0, 0, 0))
                    continue

                if rsz < block_size:
                    raw_data = b"".join(iter_file_chunks(rsz, fblk, off_blk, block_size))
                    if len(cur_buf) + len(raw_data) > block_size:
                        queue_block(bytes(cur_buf))
                        cur_buf.clear()
                    off_in_blk = len(cur_buf)
                    first_blk = cur_block_idx
                    cur_buf.extend(raw_data)
                    file_records.append((rel_b, h64, len(raw_data), first_blk, off_in_blk))
                else:
                    if cur_buf:
                        queue_block(bytes(cur_buf))
                        cur_buf.clear()
                    first_blk = cur_block_idx
                    for chunk in iter_file_chunks(rsz, fblk, off_blk, block_size):
                        queue_block(chunk)
                    file_records.append((rel_b, h64, rsz, first_blk, 0))

            if cur_buf:
                queue_block(bytes(cur_buf))
                cur_buf.clear()
            flush_pending(fout, pool)

            str_pool = bytearray()
            file_table_bytes = bytearray()
            for rel_b, h64, rsz_f, fblk_f, off_blk_f in file_records:
                p_off_f = len(str_pool)
                str_pool.extend(rel_b)
                str_pool.append(0)
                file_table_bytes.extend(struct.pack(FILE_FMT, h64, rsz_f, p_off_f, fblk_f, off_blk_f, 0))

            block_table_bytes = bytearray()
            for coff, csz, rsz_b, flg in block_records:
                block_table_bytes.extend(struct.pack(BLOCK_FMT, coff, csz, rsz_b, flg, 0))

            files_offset = fout.tell()
            fout.write(file_table_bytes)
            blocks_offset = fout.tell()
            fout.write(block_table_bytes)
            strings_offset = fout.tell()
            strings_comp = zstd_compress(bytes(str_pool), level=zstd_level)
            fout.write(strings_comp)

            fout.seek(0)
            fout.write(struct.pack(
                HEADER_FMT,
                ARKP_MAGIC,
                ARKP_VERSION,
                block_size,
                0,
                len(file_records),
                len(block_records),
                files_offset,
                blocks_offset,
                strings_offset,
                len(strings_comp),
                len(str_pool),
            ))

    # Release src_pak handle before atomic replace (in case src_pak == out_pak!)
    assert verify_arkpak_sample(tmp_pak, 25), f"Verification failed for repacked {out_pak}"
    os.replace(tmp_pak, out_pak)
    final_sz = out_pak.stat().st_size
    dt = time.perf_counter() - t0
    ratio = final_sz / total_raw if total_raw else 1.0
    print(f"[REPACKED] {out_pak.name:28s} | {len(file_records):6,d} files | {total_raw/1048576:8.1f} MB -> {final_sz/1048576:7.1f} MB (lvl={zstd_level}, ratio={ratio:.3f}) in {dt:.1f}s")
    return {
        "pak": str(out_pak),
        "files": len(file_records),
        "blocks": len(block_records),
        "raw_bytes": total_raw,
        "pak_bytes": final_sz,
    }
