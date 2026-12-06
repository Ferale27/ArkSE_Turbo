import os
import ctypes
import ctypes.wintypes as wt
import re
import pefile
from pathlib import Path

ARK_BIN = Path(os.environ.get("ARK_ROOT", r"D:\SteamLibrary\steamapps\common\ARK")) / "ShooterGame" / "Binaries" / "Win64"
EXE_PATH = ARK_BIN / "ShooterGame.exe"


class SYMBOL_INFO(ctypes.Structure):
    _fields_ = [
        ("SizeOfStruct", wt.ULONG),
        ("TypeIndex", wt.ULONG),
        ("Reserved", ctypes.c_uint64 * 2),
        ("Index", wt.ULONG),
        ("Size", wt.ULONG),
        ("ModBase", ctypes.c_uint64),
        ("Flags", wt.ULONG),
        ("Value", ctypes.c_uint64),
        ("Address", ctypes.c_uint64),
        ("Register", wt.ULONG),
        ("Scope", wt.ULONG),
        ("Tag", wt.ULONG),
        ("NameLen", wt.ULONG),
        ("MaxNameLen", wt.ULONG),
        ("Name", ctypes.c_char * 512),
    ]


ENUM_CB = ctypes.WINFUNCTYPE(wt.BOOL, ctypes.POINTER(SYMBOL_INFO), wt.ULONG, ctypes.c_void_p)


def main():
    pe = pefile.PE(str(EXE_PATH), fast_load=True)
    img_size = pe.OPTIONAL_HEADER.SizeOfImage
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])

    print("=== PE IMPORTS (DLLs) ===")
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode(errors="ignore")
            print(f"  {dll} ({len(entry.imports)} imports)")

    # Scan UTF-16LE and ASCII strings for CLI switches
    raw = EXE_PATH.read_bytes()
    switches = set()
    for m in re.finditer(rb"(?:-[a-zA-Z0-9_]{3,32}\x00)", raw):
        pass
    # UTF-16LE switches like -nomansky, -lowmemory, -useallavailablecores, -pak, -seekfree
    u16_pat = re.compile(r"(?:^|[\s\"'])(-[A-Za-z][A-Za-z0-9_]{2,32})".encode("utf-16-le"))
    # Simpler byte scan for '-' + ASCII letters in UTF-16LE
    for m in re.finditer(rb"-\x00(?:[A-Za-z0-9_]\x00){3,32}", raw):
        s = m.group(0).decode("utf-16-le", errors="ignore")
        switches.add(s)

    interesting = [
        s for s in sorted(switches, key=str.lower)
        if any(k in s.lower() for k in [
            "pak", "seek", "log", "bat", "sky", "mem", "core", "thread", "movie",
            "splash", "eos", "steam", "sm4", "d3d", "dx", "rh", "shader", "cook",
            "async", "gc", "mod", "map", "server", "cache", "phys", "sound", "audio",
            "vram", "texture", "precache", "hibernat", "crash", "nosound", "null"
        ])
    ]
    print(f"\n=== RELEVANT CLI SWITCHES FOUND IN BINARY ({len(interesting)}) ===")
    for s in interesting:
        print(f"  {s}")

    # Load PDB via dbghelp
    dbghelp = ctypes.WinDLL("dbghelp.dll", use_last_error=True)
    dbghelp.SymLoadModuleExW.argtypes = [wt.HANDLE, wt.HANDLE, wt.LPCWSTR, wt.LPCWSTR, ctypes.c_uint64, wt.DWORD, ctypes.c_void_p, wt.DWORD]
    dbghelp.SymLoadModuleExW.restype = ctypes.c_uint64
    dbghelp.SymFromName.argtypes = [wt.HANDLE, wt.LPCSTR, ctypes.POINTER(SYMBOL_INFO)]
    dbghelp.SymFromName.restype = wt.BOOL
    dbghelp.SymEnumSymbols.argtypes = [wt.HANDLE, ctypes.c_uint64, wt.LPCSTR, ENUM_CB, ctypes.c_void_p]
    dbghelp.SymEnumSymbols.restype = wt.BOOL

    hProc = wt.HANDLE(0x5678)
    dbghelp.SymSetOptions(0x00000002 | 0x00000004)
    dbghelp.SymInitializeW(hProc, str(ARK_BIN), False)
    base = dbghelp.SymLoadModuleExW(hProc, None, str(EXE_PATH), None, 0x140000000, img_size, None, 0)

    patterns = [
        b"FWindowsPlatformFile::*",
        b"UEngine::LoadMap*",
        b"UWorld::*",
        b"FShaderCodeLibrary::*",
        b"CompileGlobalShaderMap*",
        b"BeginLoad*",
        b"EndLoad*",
        b"LoadPackage*",
        b"FUntypedBulkData::LoadDataIntoMemory*",
        b"FTexturePlatformData::TryLoadMips*",
        b"FPrimal*Data*",
        b"UShooterGameInstance::*",
        b"AShooterGameMode::*",
        b"*EOS*",
        b"*OnlineSubsystemSteam*",
    ]

    print("\n=== KEY PDB SYMBOLS FOR PROFILING & RE ===")
    for pat in patterns:
        hits = []
        @ENUM_CB
        def cb(sym_ptr, sym_size, ctx):
            name = sym_ptr.contents.Name.decode("utf-8", errors="replace")
            hits.append((sym_ptr.contents.Address - base, sym_size, name))
            return len(hits) < 20
        dbghelp.SymEnumSymbols(hProc, base, pat, cb, None)
        print(f"\n[{pat.decode()}] ({len(hits)})")
        for rva, sz, n in hits[:15]:
            print(f"  0x{rva:08x} ({sz:5d}B) {n}")

    # Inspect prologue bytes of FOutputDevice::Logf__VA to verify logging isn't stubbed out
    for sname in [b"FOutputDevice::Logf__VA", b"FOutputDevice::CategorizedLogf__VA"]:
        si = SYMBOL_INFO()
        si.SizeOfStruct = 88
        si.MaxNameLen = 512
        if dbghelp.SymFromName(hProc, sname, ctypes.byref(si)):
            rva = si.Address - base
            off = pe.get_offset_from_rva(rva)
            prologue = raw[off:off+24].hex(" ")
            print(f"\nPROLOGUE {sname.decode()} @ RVA 0x{rva:08x}: {prologue}")

    dbghelp.SymCleanup(hProc)


if __name__ == "__main__":
    main()
