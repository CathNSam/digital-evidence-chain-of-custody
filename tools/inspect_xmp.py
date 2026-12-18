import sys, re
from pathlib import Path

pdf = Path(sys.argv[1]).read_bytes()
m = re.search(rb"<\?xpacket begin=.*?<\?xpacket end=\"w\"\?>", pdf, re.DOTALL)
if not m:
    print("No XMP packet found — metadata embedding did not run.")
    sys.exit(1)
xmp = m.group(0).decode("utf-8", errors="replace")
print(xmp)
print(f"\n[XMP packet size: {len(m.group(0)):,} bytes]")