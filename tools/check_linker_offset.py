import ctypes
import ctypes.wintypes as wt
import pefile
from pathlib import Path

EXE = Path(r"D:\SteamLibrary\steamapps\common\ARK\ShooterGame\Binaries\Win64\ShooterGame.exe")
PDB_DIR = Path(r"D:\ARK_Vault\dev")

class SI(ctypes.Structure):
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
dbg = ctypes.WinDLL("dbghelp.dll")
dbg.SymLoadModuleExW.argtypes = [wt.HANDLE, wt.HANDLE, wt.LPCWSTR, wt.LPCWSTR, ctypes.c_uint64, wt.DWORD, ctypes.c_void_p, wt.DWORD]
dbg.SymLoadModuleExW.restype = ctypes.c_uint64
dbg.SymGetTypeFromName.argtypes = [wt.HANDLE, ctypes.c_uint64, wt.LPCSTR, ctypes.POINTER(SI)]
dbg.SymGetTypeFromName.restype = wt.BOOL
dbg.SymGetTypeInfo.argtypes = [wt.HANDLE, ctypes.c_uint64, wt.ULONG, wt.DWORD, ctypes.c_void_p]
dbg.SymGetTypeInfo.restype = wt.BOOL

h = wt.HANDLE(0x1111)
dbg.SymSetOptions(6)
dbg.SymInitializeW(h, str(PDB_DIR), False)
b = dbg.SymLoadModuleExW(h, None, str(EXE), None, 0x140000000, pe.OPTIONAL_HEADER.SizeOfImage, None, 0)

for tname in [b"FLinker", b"ULinkerLoad"]:
    si = SI(); si.SizeOfStruct = 88; si.MaxNameLen = 512
    ok = dbg.SymGetTypeFromName(h, b, tname, ctypes.byref(si))
    print(f"=== {tname.decode()} ok={ok} ti={si.TypeIndex} ===")
    if ok:
        cnt = wt.DWORD(0)
        dbg.SymGetTypeInfo(h, b, si.TypeIndex, 13, ctypes.byref(cnt))
        arr = (wt.ULONG * cnt.value)()
        dbg.SymGetTypeInfo(h, b, si.TypeIndex, 14, arr)
        for c in arr:
            nm = wt.LPWSTR()
            off = wt.DWORD(0)
            dbg.SymGetTypeInfo(h, b, c, 1, ctypes.byref(nm))
            dbg.SymGetTypeInfo(h, b, c, 4, ctypes.byref(off))
            if nm.value:
                print(f"  +0x{off.value:03x} {nm.value}")

dbg.SymCleanup(h)
