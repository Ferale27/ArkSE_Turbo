import os
import sys
import shutil
import subprocess
import tempfile
from pathlib import Path

from arkpak import build_arkpak, verify_arkpak_sample


def run_vfs_test():
    tmp = Path(tempfile.mkdtemp(prefix="ark_vfs_test_"))
    try:
        root = tmp / "ARK"
        content = root / "ShooterGame" / "Content" / "PrimalEarth" / "Dinos"
        content.mkdir(parents=True)

        f_small1 = content / "Small1.uasset"
        f_small2 = content / "Small2.uasset"
        f_large = content / "LargeBundle.uasset"
        d_small1 = b"UE4_SMALL_1_" + os.urandom(1024) + b"TAIL1"
        d_small2 = b"REPEATED_PATTERN_" * 3000
        d_large = (b"CHUNK_HEADER_XYZ_" * 30000) + os.urandom(50000) + (b"END_PATTERN_" * 10000)

        f_small1.write_bytes(d_small1)
        f_small2.write_bytes(d_small2)
        f_large.write_bytes(d_large)

        expected_a = tmp / "exp_small1.bin"
        expected_b = tmp / "exp_small2.bin"
        expected_c = tmp / "exp_large.bin"
        expected_a.write_bytes(d_small1)
        expected_b.write_bytes(d_small2)
        expected_c.write_bytes(d_large)

        pak_path = tmp / "test.arkpak"
        build_arkpak([f_small1, f_small2, f_large], root, pak_path, zstd_level=6, workers=2)
        assert verify_arkpak_sample(pak_path, sample_count=10)

        shutil.rmtree(root / "ShooterGame" / "Content")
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
    // Also test seek to middle and read 100 bytes
    LARGE_INTEGER mid; mid.QuadPart = vsz.QuadPart / 2;
    SetFilePointerEx(hv, mid, NULL, FILE_BEGIN);
    uint8_t midbuf[100]; DWORD nmid = 0;
    ReadFile(hv, midbuf, 100, &nmid, NULL);
    CloseHandle(hv);

    if (total != (DWORD)esz.QuadPart) return 5;
    if (memcmp(eb, vb, (size_t)esz.QuadPart) != 0) return 6;
    if (nmid != 100 || memcmp(eb + mid.QuadPart, midbuf, 100) != 0) return 7;
    free(eb); free(vb);
    return 0;
}

int wmain(int argc, wchar_t** argv) {
    if (argc < 3) return 2;
    if (!LoadLibraryW(argv[1])) return 3;
    const wchar_t* root = argv[2];

    wchar_t p1[MAX_PATH], p2[MAX_PATH], p3[MAX_PATH], p_miss[MAX_PATH], dir_pat[MAX_PATH];
    swprintf(p1, MAX_PATH, L"%s\\ShooterGame\\Content\\PrimalEarth\\Dinos\\Small1.uasset", root);
    swprintf(p2, MAX_PATH, L"%s\\ShooterGame\\Content\\PrimalEarth\\Dinos\\Small2.uasset", root);
    swprintf(p3, MAX_PATH, L"%s\\ShooterGame\\Content\\PrimalEarth\\Dinos\\LargeBundle.uasset", root);
    swprintf(p_miss, MAX_PATH, L"%s\\ShooterGame\\Content\\PrimalEarth\\Dinos\\DoesNotExist.uasset", root);
    swprintf(dir_pat, MAX_PATH, L"%s\\ShooterGame\\Content\\PrimalEarth\\Dinos\\*", root);

    if (GetFileAttributesW(p_miss) != INVALID_FILE_ATTRIBUTES) return 10;
    if (verify_full(p1, argv[3], 0) != 0) return 11;
    if (verify_full(p2, argv[4], 1) != 0) return 12; // tests CreateFileA too!
    if (verify_full(p3, argv[5], 0) != 0) return 13;

    WIN32_FIND_DATAW fd;
    HANDLE hf = FindFirstFileW(dir_pat, &fd);
    if (hf == INVALID_HANDLE_VALUE) return 14;
    int found = 0;
    do { found++; } while (FindNextFileW(hf, &fd));
    FindClose(hf);
    if (found < 3) return 15;

    printf("BYTE_FOR_BYTE_VFS_VERIFIED found=%d\n", found);
    return 0;
}
''', encoding="utf-8")

        cc_res = subprocess.run([
            sys.executable, "-m", "ziglang", "cc", "-municode", "-O2",
            "-target", "x86_64-windows-gnu", str(test_c), "-o", str(test_exe), "-lkernel32"
        ], capture_output=True, text=True)
        assert cc_res.returncode == 0, cc_res.stderr

        cfg = tmp / "ark_turbo.cfg"
        cfg.write_text(f"ARK_ROOT={root}\nPAK={pak_path}\nVFS_STRICT=1\nLOG_PATH={tmp / 'turbo.log'}\n", encoding="utf-8")
        env = os.environ.copy()
        env["ARK_TURBO_CFG"] = str(cfg)
        dll_path = Path(__file__).resolve().parent / "ark_turbo.dll"
        res = subprocess.run([str(test_exe), str(dll_path), str(root), str(expected_a), str(expected_b), str(expected_c)],
                             env=env, capture_output=True, text=True)
        print(res.stdout)
        if res.returncode != 0:
            raise AssertionError(f"vfs_probe failed rc={res.returncode} stderr={res.stderr}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    run_vfs_test()
