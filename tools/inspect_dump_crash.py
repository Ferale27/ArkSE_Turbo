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

pe = pefile.PE(str(EXE), fast_load=True)
dbghelp = ctypes.WinDLL("dbghelp.dll")
dbghelp.SymLoadModuleExW.argtypes = [wt.HANDLE, wt.HANDLE, wt.LPCWSTR, wt.LPCWSTR, ctypes.c_uint64, wt.DWORD, ctypes.c_void_p, wt.DWORD]
dbghelp.SymLoadModuleExW.restype = ctypes.c_uint64
dbghelp.SymFromName.argtypes = [wt.HANDLE, wt.LPCSTR, ctypes.POINTER(SYMBOL_INFO)]
dbghelp.SymFromName.restype = wt.BOOL

hProc = wt.HANDLE(0x9292)
dbghelp.SymSetOptions(0x00000002 | 0x00000004)
dbghelp.SymInitializeW(hProc, str(PDB_DIR), False)
base = dbghelp.SymLoadModuleExW(hProc, None, str(EXE), None, 0x140000000, pe.OPTIONAL_HEADER.SizeOfImage, None, 0)

for sym in [b"ULinkerLoad::Preload", b"ULinkerLoad::CreateExport", b"FDebug::AssertFailed", b"FAsyncPackage::CreateExports"]:
    si = SYMBOL_INFO(); si.SizeOfStruct = 88; si.MaxNameLen = 512
    if dbghelp.SymFromName(hProc, sym, ctypes.byref(si)):
        print(f"{sym.decode():30s} RVA=0x{si.Address-base:08x} Size={si.Size}")

# Also inspect Dump819732096.dmp Unicode strings to see if any asset path is right on the stack!
dmp = Path(r"D:\SteamLibrary\steamapps\common\ARK\ShooterGame\Saved\Logs\Dump819732096.dmp").read_bytes()
import re
u16s = [m.group(0).decode("utf-16-le", errors="ignore") for m in re.finditer(rb"(?:[\x20-\x7e]\x00){12,120}", dmp)]
print("\n=== DUMP UTF-16 STRINGS (/Game/ or ShooterGame) ===")
for s in u16s:
    if any(k in s for k in ["/Game/", "ShooterGame", "Content", ".uasset", "LinkerLoad"]):
        print(" ", s)
dbghelp.SymCleanup(hProc)
