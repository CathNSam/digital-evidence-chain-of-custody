import sys
import logging

# pyHanko logs the full PathBuildingError traceback at ERROR level whenever a
# chain can't be built to a trusted root — which is the *expected* case with the
# bundled demo CA (Trusted: False). The validator handles it internally and
# still returns a correct status, so we silence pyHanko's own logging here to
# keep this tool's output to the three verdicts it is meant to print.
logging.getLogger("pyhanko").setLevel(logging.CRITICAL)
logging.getLogger("pyhanko_certvalidator").setLevel(logging.CRITICAL)

from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.validation import (
    validate_pdf_signature,
    validate_pdf_timestamp,
)

with open(sys.argv[1], "rb") as f:
    reader = PdfFileReader(f)
    sigs = reader.embedded_signatures
    if not sigs:
        print("No signatures found in PDF.")
        sys.exit(1)

    for i, sig in enumerate(sigs, 1):
        print(f"\n── Signature {i}: {sig.field_name} ──")
        # Pick the right validator based on the signature object's /Type
        sig_type = sig.sig_object.get("/Type")
        try:
            if str(sig_type) == "/DocTimeStamp":
                status = validate_pdf_timestamp(sig)
                print(f"  Kind                              : Document Timestamp (PAdES-LTA)")
            else:
                status = validate_pdf_signature(sig)
                print(f"  Kind                              : Signer signature")
            print(f"  Intact (bytes covered unchanged) : {status.intact}")
            print(f"  Valid (signature math checks out): {status.valid}")
            print(f"  Trusted (chain validates)        : {status.trusted}")
            print(f"  Summary                          : {status.summary()}")
        except Exception as exc:
            print(f"  ERROR: {type(exc).__name__}: {exc}")