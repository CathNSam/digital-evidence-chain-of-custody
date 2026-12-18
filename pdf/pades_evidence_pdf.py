"""
pades_evidence_pdf.py — Thin orchestrator for PAdES-signed evidence PDFs
========================================================================

This module is the public-facing entry point used by ``evidence_logger.py``.
It coordinates three independent worker modules that each own one concern:

    1. ``evidence_report_pdf``  — pure ReportLab rendering, no pyHanko.
                                  Produces the visual evidence report bytes.

    2. ``evidence_pdf_metadata`` — Info dict + XMP (incl. ``evd:`` namespace)
                                   stamping on a pyHanko writer.

    3. ``evidence_pades_sign``   — async PAdES B/B-T/B-LTA signing pipeline
                                   with graceful fallback and TSA probing.

The orchestrator's job, in order, is:

    a. Resolve the output path.
    b. Resolve signing credentials (demo CA, caller-supplied, or ephemeral).
    c. Load attachments (JSON log, TXT report, evidence file, TSA token).
    d. Compute extra hashes for the manifest.
    e. Build the artifact manifest.
    f. Probe the TSA to decide the *target* PAdES level claimed in the report.
    g. Render the unsigned PDF body via ``evidence_report_pdf``.
    h. Open the rendered bytes in an incremental writer, embed attachments,
       stamp metadata via ``evidence_pdf_metadata`` — all on the SAME revision
       so the PAdES signature covers them.
    i. Sign via ``evidence_pades_sign`` with target-level fallback.
    j. Write the signed bytes to disk.

The public surface (``generate_pades_pdf``) is API-compatible with the
pre-refactor monolithic module so ``evidence_logger.py`` keeps working
unchanged. The module also re-exports the constants and the lower-level
helpers some downstream callers may have imported directly.

§ Section index
    1.  Imports & constants
    2.  Backwards-compat re-exports
    3.  Attachment embedding helper
    4.  MIME guess helper
    5.  ``generate_pades_pdf`` — the orchestrator
    6.  CLI entry point
"""

from __future__ import annotations

# ══════════════════════════════════════════════════════════════════════════════
# § 1  IMPORTS & CONSTANTS
# ══════════════════════════════════════════════════════════════════════════════

import asyncio
import base64
import hashlib
import io
import json
import sys
import textwrap
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.sign import fields as pdf_fields  # noqa: F401  (kept for back-compat imports)
from pyhanko.pdf_utils import embed

# ── Worker modules (siblings inside the `pdf` package) ───────────────────────
from .evidence_report_pdf import (
    build_evidence_report_pdf,
    file_hashes  as _file_hashes,
    bytes_hashes as _bytes_hashes,
    now_iso      as _now_iso,
    fmt_size     as _fmt_size,
)
from .evidence_pdf_metadata import (
    apply_pdf_metadata,
    build_info_dict_entries,
    EVD_XMP_NAMESPACE,
    EVD_XMP_PREFIX,
    PDF_PRODUCER,
    PDF_CREATOR_TOOL,
)
from .evidence_pades_sign import (
    sign_pdf_pades,
    build_signing_chain    as _build_signing_chain,
    generate_ephemeral_cert as _generate_ephemeral_cert,
    probe_tsa              as _probe_tsa,
    DEFAULT_TSA_URL,
    PKI_AVAILABLE,
)


# ══════════════════════════════════════════════════════════════════════════════
# § 2  BACKWARDS-COMPATIBILITY RE-EXPORTS
# ══════════════════════════════════════════════════════════════════════════════
#
# Some external scripts (and the test suite) imported lower-level helpers from
# the old monolithic pades_evidence_pdf module. Re-export the names they used
# under their original spellings so those imports keep resolving.

_apply_pdf_metadata = apply_pdf_metadata             # noqa: F841
_build_pdf_content  = build_evidence_report_pdf      # noqa: F841
_sign_pades_lta     = sign_pdf_pades                 # noqa: F841


# ══════════════════════════════════════════════════════════════════════════════
# § 3  ATTACHMENT EMBEDDING HELPER
# ══════════════════════════════════════════════════════════════════════════════
#
# Lives in the orchestrator (rather than its own module) because it only ever
# threads two pieces of state — a writer and a list of dicts — and is bound
# tightly to the pipeline's step ordering. Splitting it out would be more
# ceremony than value.

def _embed_attachments(
    writer: IncrementalPdfFileWriter,
    attachments: list[dict],
) -> None:
    """
    Embed each attachment dict into the PDF.

    Each dict has the shape: ``{filename, data (bytes), mime_type, description}``.
    Attachments with empty/missing ``data`` are silently skipped — that keeps
    the call-site loop readable when an upstream file is genuinely absent
    (e.g. an evidence file > 50 MB that we deliberately did not load).
    """
    for att in attachments:
        if not att.get("data"):
            continue
        file_obj = embed.EmbeddedFileObject.from_file_data(
            writer,
            data=att["data"],
            compress=True,
            mime_type=att.get("mime_type", "application/octet-stream"),
            params=embed.EmbeddedFileParams(),
        )
        spec = embed.FileSpec(
            file_spec_string=att["filename"],
            file_name=att["filename"],
            embedded_data=file_obj,
            description=att.get("description", att["filename"]),
        )
        embed.embed_file(writer, spec)


# ══════════════════════════════════════════════════════════════════════════════
# § 4  MIME GUESS HELPER
# ══════════════════════════════════════════════════════════════════════════════

def _guess_mime(filename: str) -> str:
    """Conservative MIME guess for the small set of types we actually accept."""
    ext = Path(filename).suffix.lower()
    return {
        ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
        ".png": "image/png",  ".wav":  "audio/wav",
        ".json": "application/json", ".txt": "text/plain",
    }.get(ext, "application/octet-stream")


# ══════════════════════════════════════════════════════════════════════════════
# § 5  ORCHESTRATOR — generate_pades_pdf
# ══════════════════════════════════════════════════════════════════════════════

def generate_pades_pdf(
    record: dict,
    json_log_path:     Optional[str | Path] = None,
    txt_report_path:   Optional[str | Path] = None,
    evidence_file_path: Optional[str | Path] = None,
    signing_key_pem:   Optional[bytes]       = None,
    signing_cert_pem:  Optional[bytes]       = None,
    output_path:       Optional[str | Path]  = None,
    *,
    signer_name: str  = "Digital Evidence System",
    location:    str  = "Forensic Lab",
    reason:      str  = "Forensic Evidence — Chain of Custody",
    # ── LTA upgrade parameters ───────────────────────────────────────────────
    intermediate_cert_pem: Optional[bytes] = None,
    root_cert_pem:         Optional[bytes] = None,
    extra_crls_pem:        Optional[list[bytes]] = None,
    tsa_url:               Optional[str]  = DEFAULT_TSA_URL,
    ca_dir:                Optional[str | Path] = None,
    use_demo_ca:           bool = True,
) -> Path:
    """
    Generate a court-ready PAdES-signed evidence PDF.

    Attempts the highest PAdES level achievable at signing time and falls
    back gracefully: **B-LTA** → **B-T** → **B**. The achieved level is
    logged and recorded in the signed PDF's signature dictionary.

    Parameters
    ----------
    record
        The full JSON evidence record dict produced by ``evidence_logger.py``.
    json_log_path
        Path to the ``.json`` log file — embedded as an attachment.
    txt_report_path
        Path to the ``.txt`` report — embedded as an attachment.
    evidence_file_path
        Path to the original evidence file — embedded if the file is
        ≤ 50 MB (adjust ``MAX_EMBED_BYTES`` to change). Larger files are
        hash-recorded only.
    signing_key_pem
        PEM bytes of the LEAF private key. If ``None``, the demo CA (see
        ``use_demo_ca``) issues one; otherwise a single self-signed cert is
        generated as a last resort.
    signing_cert_pem
        PEM bytes of the LEAF certificate.
    output_path
        Destination PDF path. Defaults to ``<json_log_path stem>_pades.pdf``
        in the same directory.
    signer_name
        Name embedded in the PAdES signature metadata AND used as the leaf
        cert Common Name when the demo CA issues one.
    location
        Location embedded in PAdES metadata; also used as the Organisation
        name for the leaf cert if the demo CA is used.
    reason
        Reason embedded in PAdES signature metadata.

    PKI / LTV parameters
    --------------------
    intermediate_cert_pem, root_cert_pem
        PEM bytes for the intermediate and root CA certificates in the leaf's
        chain. Required to reach B-LT or B-LTA. If omitted AND ``use_demo_ca``
        is ``True``, the demo CA supplies them.
    extra_crls_pem
        Optional list of PEM-encoded CRLs to pre-embed in the DSS. Useful for
        self-signed chains (our demo CA) where there is no public OCSP/CRL
        endpoint to fetch from.
    tsa_url
        RFC 3161 TSA endpoint for signature-time timestamping. Defaults to
        DigiCert's free public TSA (``http://timestamp.digicert.com``). Pass
        ``None`` to suppress timestamping entirely (produces PAdES-B only).
    ca_dir
        Directory the demo CA persists to. Default: ``keys/ca`` under CWD.
    use_demo_ca
        If ``True`` (default) and no signing credentials are passed, call
        ``evidence_pki`` to issue a fresh leaf signed by a persistent 3-tier
        demo CA. If ``False``, fall back to the legacy ephemeral self-signed
        cert (cannot reach LTA).

    Returns
    -------
    Path to the written PDF file.
    """
    MAX_EMBED_BYTES = 50 * 1024 * 1024   # 50 MB cap for evidence file embedding

    # ── 1. Resolve output path ────────────────────────────────────────────────
    if output_path is None:
        base = Path(json_log_path).with_suffix("") if json_log_path else Path("evidence")
        output_path = base.parent / (base.name + "_pades.pdf")
    output_path = Path(output_path)

    # ── 2. Resolve signing credentials + CA chain ────────────────────────────
    # Decision tree:
    #   (a) Caller supplied key + cert AND chain pieces → use them verbatim.
    #   (b) Caller supplied key + cert only → sign with leaf; LTA not reachable
    #       unless caller also supplies root_cert_pem.
    #   (c) Nothing supplied + use_demo_ca=True → issue a leaf from demo CA;
    #       full chain + CRLs filled in automatically. LTA is reachable.
    #   (d) Nothing supplied + use_demo_ca=False → legacy ephemeral self-signed;
    #       will sign as plain PAdES-B.
    if signing_key_pem is None or signing_cert_pem is None:
        if use_demo_ca and PKI_AVAILABLE:
            print("[pades] No credentials supplied — using demo CA chain.")
            bundle = _build_signing_chain(
                signer_cn  = signer_name,
                signer_org = location,
                ca_dir     = Path(ca_dir) if ca_dir else None,
            )
            signing_key_pem       = bundle["leaf_key_pem"]
            signing_cert_pem      = bundle["leaf_cert_pem"]
            intermediate_cert_pem = intermediate_cert_pem or bundle["intermediate_cert_pem"]
            root_cert_pem         = root_cert_pem         or bundle["root_cert_pem"]
            extra_crls_pem        = extra_crls_pem or [
                bundle["crl_signed_by_root"],
                bundle["crl_signed_by_intermediate"],
            ]
        else:
            print("[pades] No credentials and demo CA disabled — using ephemeral self-signed cert.")
            print("[pades] WARNING: Self-signed (no chain) — cannot reach PAdES-LT/LTA.")
            signing_key_pem, signing_cert_pem = _generate_ephemeral_cert(
                common_name=signer_name, org=location,
            )
    cert_pem_for_report = signing_cert_pem

    # ── 3. Load attachment data ───────────────────────────────────────────────
    def _read(path) -> Optional[bytes]:
        if not path:
            return None
        p = Path(path)
        return p.read_bytes() if p.exists() else None

    json_data = _read(json_log_path)
    txt_data  = _read(txt_report_path)

    ev_data: Optional[bytes] = None
    ev_size = 0
    if evidence_file_path:
        ep = Path(evidence_file_path)
        if ep.exists():
            ev_size = ep.stat().st_size
            if ev_size <= MAX_EMBED_BYTES:
                ev_data = ep.read_bytes()
            else:
                print(f"[pades] Evidence file too large ({_fmt_size(ev_size)}); "
                      "hash recorded but file NOT embedded.")

    ts = record.get("timestamp", {})
    raw_ts_b64  = ts.get("raw_response_b64") or ts.get("token_b64")
    raw_ts_data = base64.b64decode(raw_ts_b64) if raw_ts_b64 else None

    # ── 4. Compute extra hashes ───────────────────────────────────────────────
    extra_hashes: dict = {}

    if json_data:
        h = _bytes_hashes(json_data)
        extra_hashes["JSON Log"] = {
            "filename": Path(json_log_path).name if json_log_path else "evidence_log.json",
            **h,
        }
    if txt_data:
        h = _bytes_hashes(txt_data)
        extra_hashes["TXT Report"] = {
            "filename": Path(txt_report_path).name if txt_report_path else "evidence_report.txt",
            **h,
        }
    if evidence_file_path and Path(evidence_file_path).exists():
        h = _file_hashes(evidence_file_path)
        extra_hashes["Evidence File"] = {
            "filename": Path(evidence_file_path).name,
            **h,
        }
    if raw_ts_data:
        h = _bytes_hashes(raw_ts_data)
        extra_hashes["TSA Token"] = {
            "filename": "timestamp_token.tsr",
            **h,
        }

    # ── 5. Build artifact manifest ────────────────────────────────────────────
    ev_file_name = Path(evidence_file_path).name if evidence_file_path else "N/A"
    ev_hashes    = extra_hashes.get("Evidence File", {})

    manifest = [
        {
            "role":     "Berkas Barang Bukti (asli)",
            "filename": ev_file_name,
            "size":     _fmt_size(ev_size) if ev_size else "N/A",
            "sha256":   ev_hashes.get("sha256", record.get("hashes", {}).get("sha256", "N/A")),
            "embedded": ev_data is not None,
            "relation": "subjek utama",
        },
        {
            "role":     "Log JSON (catatan mesin)",
            "filename": extra_hashes.get("JSON Log", {}).get("filename", "N/A"),
            "size":     _fmt_size(extra_hashes.get("JSON Log", {}).get("size_bytes", 0)),
            "sha256":   extra_hashes.get("JSON Log", {}).get("sha256", "N/A"),
            "embedded": json_data is not None,
            "relation": "log otoritatif",
        },
        {
            "role":     "Laporan TXT (salinan manusia)",
            "filename": extra_hashes.get("TXT Report", {}).get("filename", "N/A"),
            "size":     _fmt_size(extra_hashes.get("TXT Report", {}).get("size_bytes", 0)),
            "sha256":   extra_hashes.get("TXT Report", {}).get("sha256", "N/A"),
            "embedded": txt_data is not None,
            "relation": "salinan yang dapat dibaca manusia",
        },
        {
            "role":     "Token RFC 3161",
            "filename": "timestamp_token.tsr",
            "size":     _fmt_size(extra_hashes.get("TSA Token", {}).get("size_bytes", 0)),
            "sha256":   extra_hashes.get("TSA Token", {}).get("sha256", "N/A"),
            "embedded": raw_ts_data is not None,
            "relation": "bukti stempel waktu",
        },
        {
            "role":     "PDF Ini",
            "filename": output_path.name,
            "size":     "(dihitung setelah penandatanganan)",
            "sha256":   "(dihitung setelah penandatanganan)",
            "embedded": False,
            "relation": "presentasi pengadilan",
        },
    ]

    # ── 6. Probe TSA → decide target PAdES level → render PDF body ───────────
    ts_real = (ts.get("type") == "RFC3161_REAL")

    # Determine the PAdES level we're about to TARGET. The PDF body describes
    # this target; the achieved level is recorded in the PDF's signature
    # dictionary after signing (viewers read it from there).
    tsa_reachable = bool(tsa_url) and _probe_tsa(tsa_url)
    if tsa_url and not tsa_reachable:
        print(f"[pades] TSA {tsa_url} unreachable — will fall back to PAdES-B.")
    have_trust_root = bool(root_cert_pem)
    if tsa_reachable and have_trust_root:
        pades_target_level = "B-LTA"
    elif tsa_reachable:
        pades_target_level = "B-T"
    else:
        pades_target_level = "B"

    print(f"[pades] Rendering report content for {record.get('evidence_id')} "
          f"(target level: PAdES-{pades_target_level})…")

    # v9.0: compute the Document Information dict ONCE here so the same
    # timestamps + values land in both the PDF /Info dict (set at render
    # time by the report module) and the XMP packet (set after the
    # incremental update by apply_pdf_metadata). Prior to v9, /Info was
    # set inside apply_pdf_metadata via writer.trailer mutation — which
    # pyHanko's IncrementalPdfFileWriter silently dropped on serialisation,
    # leaving every signed PDF carrying reportlab's defaults. See
    # pdf/evidence_pdf_metadata.py:apply_pdf_metadata docstring.
    generation_dt = datetime.now(timezone.utc)
    info_entries  = build_info_dict_entries(record, generation_dt)

    pdf_content = build_evidence_report_pdf(
        record                = record,
        cert_pem              = cert_pem_for_report,
        extra_hashes          = extra_hashes,
        manifest              = manifest,
        ts_real               = ts_real,
        intermediate_cert_pem = intermediate_cert_pem,
        root_cert_pem         = root_cert_pem,
        pades_target_level    = pades_target_level,
        tsa_url               = tsa_url if tsa_reachable else None,
        info_entries          = info_entries,
    )

    # ── 7. Embed attachments (incremental revision) ───────────────────────────
    print("[pades] Embedding attachments…")
    attachments = []
    if json_data:
        attachments.append({
            "filename":    extra_hashes["JSON Log"]["filename"],
            "data":        json_data,
            "mime_type":   "application/json",
            "description": "Evidence JSON Log (authoritative machine record)",
        })
    if txt_data:
        attachments.append({
            "filename":    extra_hashes["TXT Report"]["filename"],
            "data":        txt_data,
            "mime_type":   "text/plain",
            "description": "Evidence TXT Report (human-readable copy)",
        })
    if ev_data:
        mime = _guess_mime(ev_file_name)
        attachments.append({
            "filename":    ev_file_name,
            "data":        ev_data,
            "mime_type":   mime,
            "description": "Original Evidence File",
        })
    if raw_ts_data:
        attachments.append({
            "filename":    "timestamp_token.tsr",
            "data":        raw_ts_data,
            "mime_type":   "application/timestamp-reply",
            "description": "RFC 3161 Timestamp Token (raw TSA response)",
        })

    with_attachments = io.BytesIO(pdf_content)
    w = IncrementalPdfFileWriter(with_attachments)
    _embed_attachments(w, attachments)

    # ── 7.5. Embed XMP metadata stream ───────────────────────────────────────
    # Must happen on this same writer, before w.write(mid), so the XMP lands
    # in the same revision as the attachments — that revision is what the
    # PAdES signature will cover.
    #
    # The /Info dict was already written at render time (see § 6 above and
    # the v9.0 changelog) — pyHanko cannot reliably update /Info via
    # incremental write, so this step is XMP-only.
    #
    # Non-blocking by design: if XMP embedding fails, we still produce a
    # validly-signed PAdES PDF. A signature with weaker metadata is far
    # preferable to no signature at all.
    print("[pades] Embedding XMP metadata stream…")
    try:
        _meta_summary = apply_pdf_metadata(w, record, pades_target_level,
                                           generation_dt=generation_dt)
        print(f"[pades] XMP embedded: {_meta_summary['xmp_bytes']:,} bytes "
              f"({EVD_XMP_PREFIX}: namespace included)")
    except Exception as _meta_exc:
        # Surface the type AND message — earlier versions of this codebase had
        # bugs hidden by overly-terse exception logging.
        print(f"[pades] WARNING: XMP embedding failed "
              f"({type(_meta_exc).__name__}: {_meta_exc}); "
              "continuing with /Info-only metadata.")

    mid = io.BytesIO()
    w.write(mid)
    mid.seek(0)
    pdf_with_attachments = mid.read()

    # ── 8. Apply PAdES signature (try LTA, fall back gracefully) ─────────────
    inv_name   = record.get("investigator", {}).get("name", signer_name)
    inv_agency = record.get("investigator", {}).get("agency", location)
    effective_tsa = tsa_url if tsa_reachable else None
    print(f"[pades] Applying PAdES signature (target: {pades_target_level}, "
          f"tsa={effective_tsa or 'none'})…")
    signed_pdf, sig_info = asyncio.run(sign_pdf_pades(
        pdf_bytes             = pdf_with_attachments,
        signing_key_pem       = signing_key_pem,
        leaf_cert_pem         = signing_cert_pem,
        intermediate_cert_pem = intermediate_cert_pem,
        root_cert_pem         = root_cert_pem,
        extra_crls_pem        = extra_crls_pem,
        tsa_url               = effective_tsa,
        reason                = reason,
        location              = inv_agency or location,
        signer_name           = inv_name or signer_name,
    ))
    print(f"[pades] Achieved PAdES level: {sig_info['level']}  "
          f"(TSA: {'yes' if sig_info['tsa_used'] else 'no'}, "
          f"LTV: {'yes' if sig_info['ltv_embedded'] else 'no'}, "
          f"chain: {sig_info['chain_length']} cert{'s' if sig_info['chain_length'] != 1 else ''})")
    if sig_info.get("fallback_from") and sig_info.get("fallback_error"):
        print(f"[pades] Note: {sig_info['fallback_from']} signing fell back — "
              f"{sig_info['fallback_error']}")

    # ── 9. Write output ───────────────────────────────────────────────────────
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(signed_pdf)
    size = len(signed_pdf)
    print(f"[pades] Written: {output_path}  ({_fmt_size(size)})")
    return output_path


# ══════════════════════════════════════════════════════════════════════════════
# § 6  CLI ENTRY POINT
# ══════════════════════════════════════════════════════════════════════════════

def _cli() -> None:
    import argparse

    parser = argparse.ArgumentParser(
        description="Generate a PAdES-LTA signed court PDF from an evidence_logger JSON record.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(f"""\
        Examples:
          # Auto-discover .txt and evidence file from the JSON log path.
          # Uses the demo CA (keys/ca/) and the public DigiCert TSA.
          python pades_evidence_pdf.py --log evidence_logs/EVD-xxx_file.json

          # Supply your own signing credentials + chain:
          python pades_evidence_pdf.py \\
              --log    evidence_logs/EVD-xxx_file.json \\
              --key    keys/signing_key.pem \\
              --cert   keys/signing_cert.pem \\
              --intermediate keys/intermediate.pem \\
              --root         keys/root.pem \\
              --tsa-url      http://timestamp.digicert.com \\
              --out    /tmp/EVD-xxx_court.pdf

          # Force plain PAdES-B (no TSA, no LTV) — useful for offline tests:
          python pades_evidence_pdf.py --log ... --no-tsa --no-demo-ca

        Default TSA URL: {DEFAULT_TSA_URL}
        """),
    )
    parser.add_argument("--log",    required=True,  help="Path to JSON evidence log")
    parser.add_argument("--txt",    default=None,   help="Path to TXT report (auto-detected if omitted)")
    parser.add_argument("--evfile", default=None,   help="Path to original evidence file")
    parser.add_argument("--key",    default=None,
                        help="PEM leaf private key for signing (demo CA is used if omitted)")
    parser.add_argument("--cert",   default=None,
                        help="PEM leaf certificate for signing (demo CA is used if omitted)")
    parser.add_argument("--intermediate", default=None,
                        help="PEM intermediate CA cert for the leaf's chain (optional)")
    parser.add_argument("--root",   default=None,
                        help="PEM root CA cert — required as trust anchor for PAdES-LTA")
    parser.add_argument("--out",    default=None,   help="Output PDF path")
    parser.add_argument("--signer", default="Digital Evidence System", help="Signer name / leaf CN")
    parser.add_argument("--location", default="Forensic Lab",          help="Signing location / leaf O")
    parser.add_argument("--tsa-url", default=DEFAULT_TSA_URL,
                        help=f"RFC 3161 TSA endpoint (default: {DEFAULT_TSA_URL})")
    parser.add_argument("--no-tsa", action="store_true",
                        help="Disable TSA (forces PAdES-B, no timestamp, no LTV)")
    parser.add_argument("--ca-dir", default=None,
                        help="Demo-CA directory (default: keys/ca/)")
    parser.add_argument("--no-demo-ca", action="store_true",
                        help="Disable demo-CA issuance; requires --key/--cert explicitly")
    args = parser.parse_args()

    if not args.log or not args.log.strip():
        sys.exit("[ERROR] --log is required and cannot be empty")
    log_path = Path(args.log)
    if not log_path.exists():
        sys.exit(f"[ERROR] Log file not found: {log_path}")
    if log_path.is_dir():
        sys.exit(f"[ERROR] --log must point to a .json file, not a directory: {log_path}")
    if log_path.suffix.lower() != ".json":
        sys.exit(f"[ERROR] --log must be a .json file (got: {log_path.suffix})")

    # Load JSON record
    with open(log_path, "r", encoding="utf-8") as fh:
        record = json.load(fh)

    # Auto-detect TXT report path
    txt_path = args.txt
    if txt_path is None:
        auto_txt = log_path.parent / (log_path.stem + "_report.txt")
        if auto_txt.exists():
            txt_path = auto_txt
            print(f"[pades] Auto-detected TXT report: {txt_path}")

    # Auto-detect evidence file from record
    evfile_path = args.evfile
    if evfile_path is None and "file" in record:
        evfile_path = record["file"].get("original_path")
        if evfile_path and not Path(evfile_path).exists():
            print(f"[pades] Original evidence file not accessible at {evfile_path}; skipping embed.")
            evfile_path = None

    # Load signing credentials (all optional — defaults to demo CA)
    key_pem           = Path(args.key).read_bytes()          if args.key          else None
    cert_pem          = Path(args.cert).read_bytes()         if args.cert         else None
    intermediate_pem  = Path(args.intermediate).read_bytes() if args.intermediate else None
    root_pem          = Path(args.root).read_bytes()         if args.root         else None

    out = generate_pades_pdf(
        record                = record,
        json_log_path         = log_path,
        txt_report_path       = txt_path,
        evidence_file_path    = evfile_path,
        signing_key_pem       = key_pem,
        signing_cert_pem      = cert_pem,
        intermediate_cert_pem = intermediate_pem,
        root_cert_pem         = root_pem,
        output_path           = args.out,
        signer_name           = args.signer,
        location              = args.location,
        tsa_url               = None if args.no_tsa else args.tsa_url,
        ca_dir                = args.ca_dir,
        use_demo_ca           = not args.no_demo_ca,
    )
    print(f"\n[pades] Done.  Output: {out}")
    # Print SHA-256 of the final PDF for chain-of-custody reference
    digest = hashlib.sha256(out.read_bytes()).hexdigest()
    print(f"[pades] PDF SHA-256: {digest}")


if __name__ == "__main__":
    _cli()
