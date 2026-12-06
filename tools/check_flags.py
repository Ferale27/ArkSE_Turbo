raw = open(r"D:\SteamLibrary\steamapps\common\ARK\ShooterGame\Binaries\Win64\ShooterGame.exe", "rb").read()
low_raw = raw.lower()
for flag in ["nomansky", "useallavailablecores", "lowmemory", "nothreadtimeout", "nobattleye", "nosound", "sm4", "d3d10", "novsync", "nointro", "nomovies", "noasync"]:
    u16 = flag.encode("utf-16-le")
    u8 = flag.encode("ascii")
    print(f"{flag:22s}: utf16={low_raw.count(u16)} ascii={low_raw.count(u8)}")

be = open(r"D:\SteamLibrary\steamapps\common\ARK\Engine\Config\BaseEngine.ini", errors="ignore").read()
print("\n=== BaseEngine.ini Streaming / Async / GC ===")
for line in be.splitlines():
    l = line.lower()
    if any(k in l for k in ["asyncloading", "poolsize", "timebetweenpurging", "streaming", "truesky"]):
        print(" ", line[:110])
