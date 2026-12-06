import ctypes
import ctypes.wintypes as wt
import pefile
from pathlib import Path

EXE = Path(r"D:\SteamLibrary\steamapps\common\ARK\ShooterGame\Binaries\Win64\ShooterGame.exe")
PDB_DIR = Path(r"D:\ARK_Vault\dev")

# Also check Saved\Logs and ark_turbo.log
logs_dir = Path(r"D:\SteamLibrary\steamapps\common\ARK\ShooterGame\Saved\Logs")
print("=== SAVED LOGS ===")
for p in sorted(logs_dir.iterdir(), key=lambda x: -x.stat().st_mtime)[:6]:
    print(f"  {p.name} ({p.stat().st_size:,} B)")
    if p.suffix == ".crashstack":
        txt = p.read_bytes().decode("utf-16-le", errors="ignore")
        print(txt[:1500])

tlog = Path(r"c:\Users\Ferale\Documents\antigravity\ARK\turbo\ark_turbo.log")
print("=== ark_turbo.log exists:", tlog.exists(), tlog.stat().st_size if tlog.exists() else 0)
if tlog.exists():
    print(tlog.read_text(encoding="utf-8", errors="ignore")[-1500:])

# Resolve crashstack addresses using ShooterGame.pdb
# Notice from user stack:
#   0x00007ff74a26c4e1 -> __tmainCRTStartup / WinMainCRTStartup
#   0x00007ff7464de009 -> WinMain
#   0x00007ff7464ddeba -> GuardedMainWrapper
#   0x00007ff7464d719c -> GuardedMain
# Remember earlier: GuardedMain RVA = 0x116e90, WinMain RVA = 0x11dee0!
# Let's compute exact base: 0x00007ff7464d719c - 0x116e90 (~0x00007ff7463c0000!)
pe = pefile.PE(str(EXE), fast_load=True)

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

dbghelp = ctypes.WinDLL("dbghelp.dll")
dbghelp.SymLoadModuleExW.argtypes = [wt.HANDLE, wt.HANDLE, wt.LPCWSTR, wt.LPCWSTR, ctypes.c_uint64, wt.DWORD, ctypes.c_void_p, wt.DWORD]
dbghelp.SymLoadModuleExW.restype = ctypes.c_uint64
dbghelp.SymFromName.argtypes = [wt.HANDLE, wt.LPCSTR, ctypes.POINTER(SYMBOL_INFO)]
dbghelp.SymFromName.restype = wt.BOOL
dbghelp.SymFromAddr.argtypes = [wt.HANDLE, ctypes.c_uint64, ctypes.POINTER(ctypes.c_uint64), ctypes.POINTER(SYMBOL_INFO)]
dbghelp.SymFromAddr.restype = wt.BOOL

hProc = wt.HANDLE(0x9191)
dbghelp.SymSetOptions(0x00000002 | 0x00000004)
dbghelp.SymInitializeW(hProc, str(PDB_DIR), False)
base = dbghelp.SymLoadModuleExW(hProc, None, str(EXE), None, 0x140000000, pe.OPTIONAL_HEADER.SizeOfImage, None, 0)

# Find exact base by matching WinMain (RVA 0x11dee0) vs 0x7ff7464de009 -> image base = 0x7ff7463c0000
si = SYMBOL_INFO(); si.SizeOfStruct = 88; si.MaxNameLen = 512
dbghelp.SymFromName(hProc, b"WinMain", ctypes.byref(si))
winmain_rva = si.Address - base
# In WinMain, call to GuardedMainWrapper or return address is 0x7ff7464de009 (a bit past 0x11dee0)
est_base = (0x00007ff7464de009 - winmain_rva) & ~0xFFFF
print(f"\nEstimated runtime ImageBase: 0x{est_base:x}")

addrs = [
    0x00007ff74862df1a,
    0x00007ff74862e38d,
    0x00007ff7486c9ea0,
    0x00007ff7486fe65c,
    0x00007ff7486f1ab5,
    0x00007ff7486aae22,
    0x00007ff7486b41c0,
    0x00007ff7486b4ad5,
    0x00007ff7486ca165,
    0x00007ff7486cad1e,
    0x00007ff7486a4794,
    0x00007ff7486a2fd2,
    0x00007ff7486a5d50,
    0x00007ff748714cd9,
    0x00007ff748e7bf69,
    0x00007ff7464dc989,
    0x00007ff7464d719c,
    0x00007ff7464ddeba,
    0x00007ff7464de009,
    0x00007ff74a26c4e1,
]
print("\n=== RESOLVED CRASHSTACK ===")
for a in addrs:
    rva = a - est_base
    disp = ctypes.c_uint64(0)
    si = SYMBOL_INFO(); si.SizeOfStruct = 88; si.MaxNameLen = 512
    ok = dbghelp.SymFromAddr(hProc, base + rva, ctypes.byref(disp), ctypes.byref(si))
    name = si.Name.decode(errors="replace") if ok else "Unknown"
    print(f"  0x{rva:08x} : {name} + 0x{disp.value:x}")

dbghelp.SymCleanup(hProc)
