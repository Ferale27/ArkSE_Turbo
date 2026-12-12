import os
import sys
import shutil
import subprocess
import tempfile
from pathlib import Path

from arkpak import build_arkpak, verify_arkpak_sample, verify_arkpak_full, unpack_arkpak, repack_arkpak


def run_vfs_test():
    tmp = Path(tempfile.mkdtemp(prefix="ark_vfs_test_"))
    try:
        root = tmp / "ARK"
        sibling = tmp / "ARK_Vault"
        content = root / "ShooterGame" / "Content" / "PrimalEarth" / "Dinos"
        content.mkdir(parents=True)
        sibling.mkdir(parents=True)

        # Sibling file outside ARK_ROOT with misleading prefix (ARK_Vault vs ARK)
        sib_file = sibling / "Outside.txt"
        sib_file.write_bytes(b"OUTSIDE_PREFIX_OK")

        # Base pak files
        f_small1 = content / "Small1.uasset"
        f_small2 = content / "Small2.uasset"
        f_large = content / "LargeBundle.uasset"
        f_empty = content / "Empty.uasset"
        d_small1_v1 = b"UE4_SMALL_1_OLD_" + os.urandom(1024) + b"TAIL_OLD"
        d_small1_v2 = b"UE4_SMALL_1_NEW_" + os.urandom(1536) + b"TAIL_NEW"
        d_small2 = b"REPEATED_PATTERN_" * 3000
        # 20 MB (~80 blocks of 256 KB) to force real CLOCK evictions & hash deletions under CACHE_MB=16 (64 slots)!
        d_large = ((b"CHUNK_HEADER_XYZ_" * 15000) + os.urandom(64 * 1024)) * 64 + (b"END_PATTERN_" * 4096)

        f_small1.write_bytes(d_small1_v1)
        f_small2.write_bytes(d_small2)
        f_large.write_bytes(d_large)
        f_empty.write_bytes(b"")

        pak_base = tmp / "base.arkpak"
        build_arkpak([f_small1, f_small2, f_large, f_empty], root, pak_base, zstd_level=6, workers=2)
        assert verify_arkpak_sample(pak_base, sample_count=10)
        full_info = verify_arkpak_full(pak_base, workers=2)
        assert full_info["files"] == 4 and full_info["blocks"] >= 70

        # Round-trip unpack verification (byte-for-byte on solid, multi-block, and 0-byte files!)
        unpack_dir = tmp / "unpacked"
        unp_info = unpack_arkpak(pak_base, unpack_dir)
        assert unp_info["files"] == 4
        assert (unpack_dir / "shootergame/content/primalearth/dinos/small1.uasset").read_bytes() == d_small1_v1
        assert (unpack_dir / "shootergame/content/primalearth/dinos/small2.uasset").read_bytes() == d_small2
        assert (unpack_dir / "shootergame/content/primalearth/dinos/largebundle.uasset").read_bytes() == d_large
        assert (unpack_dir / "shootergame/content/primalearth/dinos/empty.uasset").read_bytes() == b""

        # Test pak-to-pak repack_arkpak (Hot-First reorder + predicate filter + higher Zstd level)
        repack_hot_pak = tmp / "repacked_hot.arkpak"
        prio = {"shootergame/content/primalearth/dinos/largebundle.uasset": 0, "shootergame/content/primalearth/dinos/small2.uasset": 1}
        rp_info = repack_arkpak(
            pak_base,
            repack_hot_pak,
            zstd_level=9,
            priority_order=prio,
            include_predicate=lambda rel: rel in prio,
            workers=2,
        )
        assert rp_info["files"] == 2
        verify_arkpak_full(repack_hot_pak, workers=2)
        rp_unp = tmp / "repacked_unp"
        unpack_arkpak(repack_hot_pak, rp_unp)
        assert (rp_unp / "shootergame/content/primalearth/dinos/small2.uasset").read_bytes() == d_small2
        assert (rp_unp / "shootergame/content/primalearth/dinos/largebundle.uasset").read_bytes() == d_large

        # Override pak (last-pak-wins): replaces Small1.uasset
        f_small1.write_bytes(d_small1_v2)
        pak_patch = tmp / "patch.arkpak"
        build_arkpak([f_small1], root, pak_patch, zstd_level=4, workers=2)
        assert verify_arkpak_sample(pak_patch, sample_count=5)

        expected_a = tmp / "exp_small1.bin"
        expected_b = tmp / "exp_small2.bin"
        expected_c = tmp / "exp_large.bin"
        expected_a.write_bytes(d_small1_v2)
        expected_b.write_bytes(d_small2)
        expected_c.write_bytes(d_large)

        # Leave 2 physical files in Dinos (including one colliding with virtual Small2.uasset!)
        # to verify FindFirstFile/FindNextFile deduplicates ALL real files, not just the first!
        shutil.rmtree(root / "ShooterGame" / "Content")
        content.mkdir(parents=True)
        (content / "AAA_Physical.uasset").write_bytes(b"PHYS_A")
        (content / "Small2.uasset").write_bytes(b"PHYS_DUP_NAME")
        (root / "ShooterGame" / "Binaries" / "Win64").mkdir(parents=True)

        test_c = tmp / "vfs_probe.c"
        test_exe = tmp / "vfs_probe.exe"
        test_c.write_text(r'''
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int verify_full(const wchar_t* vpath, const wchar_t* exp_path, int use_ansi) {
    HANDLE he = CreateFileW(exp_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (he == INVALID_HANDLE_VALUE) return 1;
    LARGE_INTEGER esz;
    GetFileSizeEx(he, &esz);
    uint8_t* eb = (uint8_t*)malloc((size_t)esz.QuadPart);
    DWORD nr1 = 0;
    ReadFile(he, eb, (DWORD)esz.QuadPart, &nr1, NULL);
    CloseHandle(he);

    HANDLE hv = INVALID_HANDLE_VALUE;
    if (use_ansi) {
        char apath[MAX_PATH];
        WideCharToMultiByte(CP_ACP, 0, vpath, -1, apath, MAX_PATH, NULL, NULL);
        hv = CreateFileA(apath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    } else {
        hv = CreateFileW(vpath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    }
    if (hv == INVALID_HANDLE_VALUE) return 2;
    LARGE_INTEGER vsz;
    GetFileSizeEx(hv, &vsz);
    if (vsz.QuadPart != esz.QuadPart) return 3;
    uint8_t* vb = (uint8_t*)malloc((size_t)vsz.QuadPart);
    // Read in odd 65537-byte chunks across block boundaries!
    DWORD total = 0;
    while (total < (DWORD)vsz.QuadPart) {
        DWORD nr2 = 0;
        if (!ReadFile(hv, vb + total, 65537, &nr2, NULL)) return 4;
        if (nr2 == 0) break;
        total += nr2;
    }
    // Seek to middle and read 100 bytes
    LARGE_INTEGER mid; mid.QuadPart = vsz.QuadPart / 2;
    SetFilePointerEx(hv, mid, NULL, FILE_BEGIN);
    uint8_t midbuf[100]; DWORD nmid = 0;
    ReadFile(hv, midbuf, 100, &nmid, NULL);

    // Test OVERLAPPED read at offset 7 without moving file pointer
    OVERLAPPED ov; ZeroMemory(&ov, sizeof(ov));
    ov.Offset = 7;
    uint8_t ovbuf[32]; DWORD nov = 0;
    if (!ReadFile(hv, ovbuf, 32, &nov, &ov) || nov != 32) return 8;
    if (memcmp(eb + 7, ovbuf, 32) != 0) return 9;
    CloseHandle(hv);

    if (total != (DWORD)esz.QuadPart) return 5;
    if (memcmp(eb, vb, (size_t)esz.QuadPart) != 0) return 6;
    if (nmid != 100 || memcmp(eb + mid.QuadPart, midbuf, 100) != 0) return 7;
    free(eb); free(vb);
    return 0;
}

typedef struct {
    const wchar_t* vpath;
    const uint8_t* exp;
    size_t         exp_len;
    uint32_t       seed;
    volatile LONG* failures;
} StressCtx;

static DWORD WINAPI stress_worker(LPVOID arg) {
    StressCtx* ctx = (StressCtx*)arg;
    HANDLE hv = CreateFileW(ctx->vpath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (hv == INVALID_HANDLE_VALUE) { InterlockedIncrement(ctx->failures); return 1; }

    uint8_t buf[8192];
    uint32_t s = ctx->seed;
    for (int iter = 0; iter < 120; iter++) {
        s = s * 1664525u + 1013904223u;
        size_t len = 257 + (s % 4096);
        s = s * 1664525u + 1013904223u;
        size_t off = (size_t)(s % (uint32_t)(ctx->exp_len - len));
        OVERLAPPED ov; ZeroMemory(&ov, sizeof(ov));
        ov.Offset = (DWORD)(off & 0xFFFFFFFFULL);
        ov.OffsetHigh = (DWORD)(off >> 32);
        DWORD nr = 0;
        if (!ReadFile(hv, buf, (DWORD)len, &nr, &ov) || nr != (DWORD)len ||
            memcmp(buf, ctx->exp + off, len) != 0) {
            InterlockedIncrement(ctx->failures);
            break;
        }
    }
    CloseHandle(hv);
    return 0;
}

int wmain(int argc, wchar_t** argv) {
    if (argc < 7) return 2;
    if (!LoadLibraryW(argv[1])) return 3;
    const wchar_t* root = argv[2];
    const wchar_t* sib  = argv[6];

    wchar_t p1[MAX_PATH], p2[MAX_PATH], p3[MAX_PATH], p_empty[MAX_PATH], p_miss[MAX_PATH], dir_pat[MAX_PATH], p_rt[MAX_PATH];
    swprintf(p1, MAX_PATH, L"%s\\ShooterGame\\Content\\PrimalEarth\\Dinos\\Small1.uasset", root);
    swprintf(p2, MAX_PATH, L"%s\\ShooterGame\\Content\\PrimalEarth\\Dinos\\Small2.uasset", root);
    swprintf(p3, MAX_PATH, L"%s\\ShooterGame\\Content\\PrimalEarth\\Dinos\\LargeBundle.uasset", root);
    swprintf(p_empty, MAX_PATH, L"%s\\ShooterGame\\Content\\PrimalEarth\\Dinos\\Empty.uasset", root);
    swprintf(p_miss, MAX_PATH, L"%s\\ShooterGame\\Content\\PrimalEarth\\Dinos\\DoesNotExist.uasset", root);
    swprintf(dir_pat, MAX_PATH, L"%s\\ShooterGame\\Content\\PrimalEarth\\Dinos\\*.uasset", root);
    swprintf(p_rt, MAX_PATH, L"%s\\ShooterGame\\Content\\PrimalEarth\\Dinos\\RuntimeNew.uasset", root);

    // 1. Strict miss
    if (GetFileAttributesW(p_miss) != INVALID_FILE_ATTRIBUTES) return 10;

    // 2. Sibling prefix boundary (ARK_Vault must NOT be treated as inside ARK)
    if (GetFileAttributesW(sib) == INVALID_FILE_ATTRIBUTES) return 20;

    // 3. Last-pak-wins override (p1 must match v2!), CreateFileA, large multi-block + OVERLAPPED
    if (verify_full(p1, argv[3], 0) != 0) return 11;
    if (verify_full(p2, argv[4], 1) != 0) return 12;
    if (verify_full(p3, argv[5], 0) != 0) return 13;

    // 4. Zero-byte virtual file
    HANDLE hz = CreateFileW(p_empty, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (hz == INVALID_HANDLE_VALUE) return 21;
    LARGE_INTEGER zsz; GetFileSizeEx(hz, &zsz);
    uint8_t zbuf[8]; DWORD znr = 99;
    if (zsz.QuadPart != 0 || !ReadFile(hz, zbuf, 8, &znr, NULL) || znr != 0) return 22;
    CloseHandle(hz);

    // 5. FindFirstFile / FindNextFile full deduplication across multiple physical + virtual files
    // Expected unique *.uasset entries: AAA_Physical, Small2 (physical), Empty, LargeBundle, Small1 -> exactly 5!
    WIN32_FIND_DATAW fd;
    HANDLE hf = FindFirstFileW(dir_pat, &fd);
    if (hf == INVALID_HANDLE_VALUE) return 14;
    int found = 0;
    int small2_hits = 0;
    do {
        found++;
        if (_wcsicmp(fd.cFileName, L"Small2.uasset") == 0) small2_hits++;
    } while (FindNextFileW(hf, &fd));
    FindClose(hf);
    if (found != 5) { printf("BAD_FIND_COUNT=%d\n", found); return 15; }
    if (small2_hits != 1) { printf("DUP_SMALL2=%d\n", small2_hits); return 16; }

    // 6. Runtime physical file creation under VFS_STRICT=1 must become visible afterwards
    HANDLE hw = CreateFileW(p_rt, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hw == INVALID_HANDLE_VALUE) return 23;
    DWORD nw = 0;
    WriteFile(hw, "RT_OK", 5, &nw, NULL);
    CloseHandle(hw);
    if (GetFileAttributesW(p_rt) == INVALID_FILE_ATTRIBUTES) return 24;

    // 7. 5,000 concurrent VFS handles stress test (crosses 4,096 chunk boundary + tests O(1) freelist reuse!)
    const int NHANDLES = 5000;
    HANDLE* hlist = (HANDLE*)malloc((size_t)NHANDLES * sizeof(HANDLE));
    for (int round = 0; round < 2; round++) {
        for (int i = 0; i < NHANDLES; i++) {
            hlist[i] = CreateFileW(p1, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            if (hlist[i] == INVALID_HANDLE_VALUE) { printf("HALLOC_FAIL round=%d i=%d\n", round, i); return 25; }
        }
        uint8_t hb[16]; DWORD hnr = 0;
        if (!ReadFile(hlist[NHANDLES - 1], hb, 16, &hnr, NULL) || hnr != 16 || memcmp(hb, "UE4_SMALL_1_NEW_", 16) != 0) {
            return 26;
        }
        for (int i = 0; i < NHANDLES; i++) CloseHandle(hlist[i]);
    }
    free(hlist);

    // 8. 8-thread concurrent random-slice stress test across 80+ blocks (forces CLOCK eviction + TLS ZSTD_DCtx!)
    HANDLE he3 = CreateFileW(argv[5], GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    LARGE_INTEGER esz3; GetFileSizeEx(he3, &esz3);
    uint8_t* eb3 = (uint8_t*)malloc((size_t)esz3.QuadPart);
    DWORD nr3 = 0; ReadFile(he3, eb3, (DWORD)esz3.QuadPart, &nr3, NULL);
    CloseHandle(he3);

    volatile LONG stress_fail = 0;
    HANDLE threads[8];
    StressCtx ctxs[8];
    for (int t = 0; t < 8; t++) {
        ctxs[t].vpath = p3;
        ctxs[t].exp = eb3;
        ctxs[t].exp_len = (size_t)esz3.QuadPart;
        ctxs[t].seed = 0x12345678u + (uint32_t)t * 7919u;
        ctxs[t].failures = &stress_fail;
        threads[t] = CreateThread(NULL, 0, stress_worker, &ctxs[t], 0, NULL);
    }
    WaitForMultipleObjects(8, threads, TRUE, 30000);
    for (int t = 0; t < 8; t++) CloseHandle(threads[t]);
    free(eb3);
    if (stress_fail != 0) { printf("MT_STRESS_FAIL=%ld\n", stress_fail); return 27; }

    printf("BYTE_FOR_BYTE_VFS_VERIFIED found=%d small2_hits=%d mt_threads=8 handles=%d\n", found, small2_hits, NHANDLES);
    return 0;
}
''', encoding="utf-8")

        cc_res = subprocess.run([
            sys.executable, "-m", "ziglang", "cc", "-municode", "-O2",
            "-target", "x86_64-windows-gnu", str(test_c), "-o", str(test_exe), "-lkernel32"
        ], capture_output=True, text=True)
        assert cc_res.returncode == 0, cc_res.stderr

        log_file = tmp / "turbo.log"
        acc_file = tmp / "vfs_accessed.txt"
        cfg = tmp / "ark_turbo.cfg"
        # Include an intentionally mismatched EXE_SIG + bogus HOOK to verify PE signature guard disables hooks safely!
        cfg.write_text(
            f"ARK_ROOT={root}\n"
            f"PAK={pak_base}\n"
            f"PAK={pak_patch}\n"
            f"VFS_STRICT=1\n"
            f"PREFETCH=1\n"
            f"CACHE_MB=16\n"
            f"EXE_SIG=0x11111111|0x22222222\n"
            f"HOOK=LoadMap|0x1234|15\n"
            f"LOG_PATH={log_file}\n"
            f"ACCESS_LOG={acc_file}\n",
            encoding="utf-8",
        )
        env = os.environ.copy()
        env["ARK_TURBO_CFG"] = str(cfg)
        dll_path = Path(__file__).resolve().parent / "ark_turbo.dll"
        res = subprocess.run(
            [str(test_exe), str(dll_path), str(root), str(expected_a), str(expected_b), str(expected_c), str(sib_file)],
            env=env, capture_output=True, text=True,
        )
        print(res.stdout.strip())
        if res.returncode != 0:
            if log_file.exists():
                print("=== turbo.log ===\n" + log_file.read_text(encoding="utf-8", errors="ignore"))
            raise AssertionError(f"vfs_probe failed rc={res.returncode} stderr={res.stderr}")

        log_txt = log_file.read_text(encoding="utf-8", errors="ignore")
        assert "EXE_SIG mismatch" in log_txt, f"Expected EXE_SIG mismatch warning in log:\n{log_txt}"
        assert "Layer overrides applied (last-pak-wins): 1 files" in log_txt, f"Expected layer override log:\n{log_txt}"
        assert acc_file.exists(), "Expected vfs_accessed.txt to be dumped on ExitProcess!"
        acc_lines = [l for l in acc_file.read_text(encoding="utf-8").splitlines() if l and not l.startswith("#")]
        assert len(acc_lines) == 4, f"Expected 4 accessed files in access log, got {len(acc_lines)}: {acc_lines}"
        assert "small1.uasset" in acc_lines[0] and "largebundle.uasset" in acc_lines[2]
        assert "prefetch=" in log_txt, f"Expected prefetch stat in log:\n{log_txt}"
        print("[OK] PE signature guard + last-pak-wins + dedup + access tracker + prefetcher all verified!")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    run_vfs_test()
