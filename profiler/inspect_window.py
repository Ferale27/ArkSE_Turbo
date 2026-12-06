import json
import sys
from pathlib import Path
from collections import Counter, defaultdict

run_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else sorted((Path(__file__).resolve().parent / "runs").iterdir())[-1]
trace = run_dir / "ark_trace.jsonl"
events = [json.loads(l) for l in trace.read_text(encoding="utf-8", errors="replace").splitlines() if l.strip()]

print(f"Total trace events: {len(events):,}")
print("Event counts:", dict(Counter(e["ev"] for e in events)))

win = [e for e in events if 28000 <= e["t"] <= 76000]
print("\nEvents in 28s..76s:", dict(Counter(e["ev"] for e in win)))
for e in win[:40]:
    print(f"  t={e['t']/1000:6.2f}s d={e['d']:8.2f}ms {e['ev']:16s} a={e['a']} {e['n'][:90]}")

print("\nFirst 10 and Last 15 LoadPackage events:")
lps = [e for e in events if e["ev"] == "LoadPackage"]
for e in lps[:10]:
    print(f"  [FIRST] t={e['t']/1000:6.2f}s d={e['d']:8.1f}ms {e['n']}")
for e in lps[-15:]:
    print(f"  [LAST]  t={e['t']/1000:6.2f}s d={e['d']:8.1f}ms {e['n']}")

# Group ReadSlow by top-level directory
rs_by_dir = defaultdict(lambda: [0.0, 0, 0])
for e in events:
    if e["ev"] == "ReadSlow":
        parts = e["n"].replace("\\\\?\\", "").split("\\")
        grp = "/".join(parts[4:7]) if len(parts) >= 7 else e["n"]
        rs_by_dir[grp][0] += e["d"]
        rs_by_dir[grp][1] += e["a"]
        rs_by_dir[grp][2] += 1

print("\nReadSlow (>=5ms) grouped by directory:")
for grp, (ms, bytes_, cnt) in sorted(rs_by_dir.items(), key=lambda x: -x[1][0])[:20]:
    print(f"  {ms/1000:7.2f}s | {bytes_/1048576:7.1f} MB | {cnt:5d} ops | {grp}")
