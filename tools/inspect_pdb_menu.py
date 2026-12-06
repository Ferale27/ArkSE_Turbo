import ctypes
import ctypes.wintypes as wt
import pefile
from pathlib import Path

EXE = Path(r"D:\SteamLibrary\steamapps\common\ARK\ShooterGame\Binaries\Win64\ShooterGame.exe")
PDB_DIR = Path(r"D:\ARK_Vault\dev")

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
ENUM_CB = ctypes.WINFUNCTYPE(wt.BOOL, ctypes.POINTER(SYMBOL_INFO), wt.ULONG, ctypes.c_void_p)

pe = pefile.PE(str(EXE), fast_load=True)
dbghelp = ctypes.WinDLL("dbghelp.dll")
dbghelp.SymLoadModuleExW.argtypes = [wt.HANDLE, wt.HANDLE, wt.LPCWSTR, wt.LPCWSTR, ctypes.c_uint64, wt.DWORD, ctypes.c_void_p, wt.DWORD]
dbghelp.SymLoadModuleExW.restype = ctypes.c_uint64
dbghelp.SymEnumSymbols.argtypes = [wt.HANDLE, ctypes.c_uint64, wt.LPCSTR, ENUM_CB, ctypes.c_void_p]
dbghelp.SymEnumSymbols.restype = wt.BOOL

hProc = wt.HANDLE(0x5555)
dbghelp.SymSetOptions(0x00000002 | 0x00000004)
dbghelp.SymInitializeW(hProc, str(PDB_DIR), False)
base = dbghelp.SymLoadModuleExW(hProc, None, str(EXE), None, 0x140000000, pe.OPTIONAL_HEADER.SizeOfImage, None, 0)

for pat in [b"UShooterGameInstance::*Host*", b"UShooterGameInstance::*Start*", b"*UI_HostSession*"]:
    hits = []
    @ENUM_CB
    def cb(sp, sz, ctx):
        hits.append((sp.contents.Address - base, sp.contents.Name.decode(errors="replace")))
        return len(hits) < 25
    dbghelp.SymEnumSymbols(hProc, base, pat, cb, None)
    print(f"=== {pat.decode()} ===")
    for rva, n in hits:
        print(f"  0x{rva:08x} {n}")
dbghelp.SymCleanup(hProc)
