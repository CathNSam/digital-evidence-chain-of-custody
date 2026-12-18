import sys
from pypdf import PdfReader

pdf = PdfReader(sys.argv[1])
print("── Document Info dict ──")
for k, v in (pdf.metadata or {}).items():
    print(f"  {k:20} {v}")
print(f"\n── XMP metadata present: {pdf.xmp_metadata is not None} ──")