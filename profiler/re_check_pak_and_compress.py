import ctypes
import ctypes.wintypes as wt
import time
import zlib
import pefile
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

try:
    from compression import zstd
    HAS_ZSTD = True
except ImportError:
    HAS_ZSTD = False

EXE = Path(r"D:\SteamLibrary\steamapps\common\ARK\ShooterGame\Binaries\Win64\ShooterGame.exe")
ARK = Path(r"D:\SteamLibrary\steamapps\common\ARK")


class SYMBOL_INFO(ctypes.Structure):
    _fields_ = [
        ("SizeOfStruct", wt.ULONG), ("TypeIndex", wt.ULONG),
        ("Reserved", ctypes.c_uint64 * 2), ("Index", wt.ULONG),
        ("Size", wt.ULONG), ("ModBase", ctypes.c_uint64),
        ("Flags", wt.ULONG), ("Value", ctypes.c_uint64),
        ("Address", ctypes.c_uint64), ("Register", wt.ULONG),
        ("Scope", wt.ULONG), ("Tag", wt.ULONG),
        ("NameLen", wt.ULONG), ("MaxNameLen", wt.ULONG),
        ("Name", ctypes.c_char * 512),
    ]


def disasm_symbols():
    pe = pefile.PE(str(EXE), fast_load=True)
    raw = EXE.read_bytes()
    dbghelp = ctypes.WinDLL("dbghelp.dll")
    dbghelp.SymLoadModuleExW.argtypes = [wt.HANDLE, wt.HANDLE, wt.LPCWSTR, wt.LPCWSTR, ctypes.c_uint64, wt.DWORD, ctypes.c_void_p, wt.DWORD]
    dbghelp.SymLoadModuleExW.restype = ctypes.c_uint64
    dbghelp.SymFromName.argtypes = [wt.HANDLE, wt.LPCSTR, ctypes.POINTER(SYMBOL_INFO)]
    dbghelp.SymFromName.restype = wt.BOOL

    hProc = wt.HANDLE(0x8181)
    dbghelp.SymSetOptions(0x00000002 | 0x00000004)
    dbghelp.SymInitializeW(hProc, str(EXE.parent), False)
    base = dbghelp.SymLoadModuleExW(hProc, None, str(EXE), None, 0x140000000, pe.OPTIONAL_HEADER.SizeOfImage, None, 0)

    md = Cs(CS_ARCH_X86, CS_MODE_64)
    for name in [b"FPakPlatformFile::ShouldBeUsed", b"FCompression::UncompressMemory"]:
        si = SYMBOL_INFO()
        si.SizeOfStruct = 88
        si.MaxNameLen = 512
        if dbghelp.SymFromName(hProc, name, ctypes.byref(si)):
            rva = si.Address - base
            off = pe.get_offset_from_rva(rva)
            print(f"\n=== {name.decode()} RVA=0x{rva:08x} ({si.Size}B) ===")
            for ins in md.disasm(raw[off:off + min(si.Size, 160)], 0x140000000 + rva):
                print(f"  0x{ins.address:09x}: {ins.mnemonic:8s} {ins.op_str}")
    dbghelp.SymCleanup(hProc)


def bench_compression():
    print(f"\n=== COMPRESSION BENCHMARK (HAS_ZSTD={HAS_ZSTD}) ===")
    # Gather ~32 MB of real .uasset + 32 MB chunk of MESHBUNDLE.uasset
    sample_chunks = []
    mesh_bundle = ARK / r"ShooterGame\SeekFreeContent\PrimalEarth\CoreBlueprints\MESHBUNDLE.uasset"
    if mesh_bundle.exists():
        with open(mesh_bundle, "rb") as f:
            sample_chunks.append(("MESHBUNDLE_32MB", f.read(32 * 1024 * 1024)))

    small_buf = bytearray()
    for p in (ARK / r"ShooterGame\Content\PrimalEarth\Dinos").rglob("*.uasset"):
        small_buf.extend(p.read_bytes())
        if len(small_buf) >= 32 * 1024 * 1024:
            break
    sample_chunks.append(("PrimalEarth_Dinos_32MB", bytes(small_buf)))

    for label, data in sample_chunks:
        raw_mb = len(data) / 1048576
        t0 = time.perf_counter()
        z_c = zlib.compress(data, level=1)
        t1 = time.perf_counter()
        _ = zlib.decompress(z_c)
        t2 = time.perf_counter()
        print(f"[{label}] raw={raw_mb:.1f}MB | zlib-1: ratio={len(z_c)/len(data):.3f} ({len(z_c)/1048576:.1f}MB) comp={raw_mb/(t1-t0):.0f}MB/s decomp={raw_mb/(t2-t1):.0f}MB/s")

        if HAS_ZSTD:
            for lvl in (1, 3, 9):
                t0 = time.perf_counter()
                zs = zstd.compress(data, level=lvl)
                t1 = time.perf_counter()
                _ = zstd.decompress(zs)
                t2 = time.perf_counter()
                print(f"[{label}] raw={raw_mb:.1f}MB | zstd-{lvl}: ratio={len(zs)/len(data):.3f} ({len(zs)/1048576:.1f}MB) comp={raw_mb/(t1-t0):.0f}MB/s decomp={raw_mb/(t2-t1):.0f}MB/s")


def check_seekfree_vs_content():
    print("\n=== CHECKING SeekFreeContent vs Content OVERLAP ===")
    sf = ARK / "ShooterGame" / "SeekFreeContent"
    ct = ARK / "ShooterGame" / "Content"
    sf_files = [p for p in sf.rglob("*") if p.is_file()]
    dup_bytes = 0
    dup_cnt = 0
    for p in sf_files:
        rel = p.relative_to(sf)
        if (ct / rel).exists():
            dup_cnt += 1
            dup_bytes += p.stat().st_size
    print(f"SeekFreeContent files: {len(sf_files)}, matching relative path in Content: {dup_cnt} ({dup_bytes/1024**3:.2f} GB)")


if __name__ == "__main__":
    disasm_symbols()
    bench_compression()
    check_seekfree_vs_content()
