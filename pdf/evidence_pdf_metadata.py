"""
╔══════════════════════════════════════════════════════════════════════════════╗
║   EVIDENCE PDF METADATA  (Info dict + XMP — including custom forensic ns)    ║
║                                                                              ║
║   What this module produces:                                                 ║
║     1. Document Information dictionary (PDF Info dict, referenced from       ║
║        trailer):                                                             ║
║          /Title /Author /Subject /Keywords /Producer /Creator                ║
║          /CreationDate /ModDate                                              ║
║        Visible in any PDF reader's "Document Properties" dialog and in       ║
║        `pdfinfo` output.                                                     ║
║                                                                              ║
║     2. XMP metadata stream (Catalog → /Metadata, type /Metadata /XML):       ║
║          • Dublin Core (dc:)    — title, creator, description, subject tags  ║
║          • XMP Basic   (xmp:)   — CreatorTool, CreateDate, ModifyDate,       ║
║                                   MetadataDate                               ║
║          • Adobe PDF   (pdf:)   — Producer                                   ║
║          • Custom evd: namespace — evidenceId, schemaVersion, caseNumber,    ║
║                                    caseClassification, status, sha256,       ║
║                                    signatureAlgorithm, padesTargetLevel,     ║
║                                    tsaStatus, legallyTrusted, custodyEntry-  ║
║                                    Count, hasWitness, etc.                   ║
║       Readable by exiftool, Adobe DC, pdfinfo -meta, and any tool that       ║
║       understands XMP — without parsing the embedded JSON.                   ║
║                                                                              ║
║   What this module is NOT:                                                   ║
║     • It does NOT render the PDF body — see evidence_report_pdf.py           ║
║     • It does NOT sign the PDF — see evidence_pades_sign.py                  ║
║                                                                              ║
║   Usage (library, low-level — share a writer with other pre-sign steps):     ║
║     from evidence_pdf_metadata import apply_pdf_metadata                     ║
║     w = IncrementalPdfFileWriter(io.BytesIO(pdf_bytes))                      ║
║     summary = apply_pdf_metadata(w, record, pades_target_level="B-LTA")      ║
║     buf = io.BytesIO(); w.write(buf); out_bytes = buf.getvalue()             ║
║                                                                              ║
║   Usage (library, high-level — bytes in, bytes out):                         ║
║     from evidence_pdf_metadata import embed_metadata_in_pdf                  ║
║     enriched = embed_metadata_in_pdf(pdf_bytes, record,                      ║
║                                      pades_target_level="B-LTA")             ║
║                                                                              ║
║   Usage (CLI — stamp metadata onto an existing PDF):                         ║
║     python evidence_pdf_metadata.py --pdf in.pdf --log EVD-xxx.json          ║
║     python evidence_pdf_metadata.py --pdf in.pdf --log r.json --out out.pdf  ║
║                                                                              ║
║   Provenance note on dates:                                                  ║
║     /CreationDate and xmp:CreateDate reflect when THIS METADATA was applied, ║
║     NOT when the underlying evidence was collected. The collection time      ║
║     lives in evd:loggedAt (and inside the JSON record). Conflating the two   ║
║     would mislead viewers who reasonably read CreationDate as "when this     ║
║     artifact was produced".                                                  ║
║                                                                              ║
║   Security:                                                                  ║
║     Every record value is XML-escaped (control chars stripped, then          ║
║     html.escape with quote=True). This guards against XML injection from any ║
║     user-supplied field that flows through the evidence record (case names,  ║
║     investigator names, collection notes, etc.). Length-capped per field so  ║
║     a pathological record cannot produce a multi-megabyte XMP stream.        ║
║                                                                              ║
║   Threat-model fit:                                                          ║
║     When the orchestrator (pades_evidence_pdf.py) runs this BEFORE the PAdES ║
║     signing pass, the metadata is covered by the PAdES signature; tampering  ║
║     with it post-sign breaks the signature exactly like any other change.    ║
║                                                                              ║
║   Dependencies:                                                              ║
║     pip install pyhanko                                                      ║
╚══════════════════════════════════════════════════════════════════════════════╝
"""

from __future__ import annotations

import io
from datetime import datetime, timezone
from typing import Optional

from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter


# ══════════════════════════════════════════════════════════════════════════════
# § 1  CONSTANTS  (custom forensic XMP namespace + producer/creator strings)
# ══════════════════════════════════════════════════════════════════════════════

EVD_XMP_NAMESPACE = "https://digital-evidence-logger.example/ns/evidence/1.0/"
EVD_XMP_PREFIX    = "evd"
PDF_PRODUCER      = "DigitalEvidenceLogger PAdES Module v11.0"
PDF_CREATOR_TOOL  = "evidence_logger.py + pdf.pades_evidence_pdf"


# ══════════════════════════════════════════════════════════════════════════════
# § 2  LOW-LEVEL STRING HELPERS  (pure Python, no pyHanko required)
# ══════════════════════════════════════════════════════════════════════════════

def pdf_date_string(dt: datetime) -> str:
    """
    Format a datetime as a PDF Date string per ISO 32000-1 §7.9.4:
        D:YYYYMMDDHHmmSS+HH'mm'
    Always emits an explicit timezone offset; assumes UTC if naive.
    """
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    base = dt.strftime("D:%Y%m%d%H%M%S")
    off  = dt.utcoffset()
    secs = 0 if off is None else int(off.total_seconds())
    sign = "+" if secs >= 0 else "-"
    secs = abs(secs)
    return f"{base}{sign}{secs // 3600:02d}'{(secs % 3600) // 60:02d}'"


def xml_escape(value, *, max_len: int = 512) -> str:
    """
    XML-escape an arbitrary record value for safe placement inside an XMP
    element's text content (or attribute value, with quote=True below).

    Differs from a ReportLab-markup escape in two ways:
      • Strips C0 control characters that are illegal in XML 1.0 entirely
        (cannot be encoded even via numeric character references). Keeps
        TAB, LF, CR which ARE legal.
      • Escapes the apostrophe too (quote=True), so the result is safe
        inside both element content AND attribute values.
    """
    import html as _html
    import re as _re
    if value is None:
        return ""
    s = str(value)
    # XML 1.0 forbids C0 controls except \t \n \r outright.
    s = _re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", s)
    if len(s) > max_len:
        s = s[:max_len] + "…"
    return _html.escape(s, quote=True)


# Backwards-compatible private aliases (test_metadata.py and the orchestrator
# used these names in the older monolithic module).
_pdf_date_string = pdf_date_string
_xml_escape      = xml_escape


# ══════════════════════════════════════════════════════════════════════════════
# § 3  INFO DICT + XMP PACKET BUILDERS  (pure Python, unit-testable)
# ══════════════════════════════════════════════════════════════════════════════

def build_info_dict_entries(record: dict, generation_dt: datetime) -> dict:
    """
    Build the standard Document Information Dictionary entries for the PDF.

    Returns a plain {str: str} dict; the caller wraps each value in a pyHanko
    TextStringObject. Keeping this function independent of pyHanko types
    makes it trivially unit-testable.
    """
    eid       = record.get("evidence_id", "UNKNOWN")
    case_info = record.get("case_info", {}) or {}
    case_num  = case_info.get("case_number", "")
    case_name = case_info.get("case_name", "")
    classific = case_info.get("classification", "UNCLASSIFIED")
    inv       = record.get("investigator", {}) or {}
    inv_name  = inv.get("name", "")
    inv_agcy  = inv.get("agency", "")
    file_name = (record.get("file") or {}).get("name", "")
    sha256    = (record.get("hashes") or {}).get("sha256", "")
    sig_alg   = record.get("signature_algorithm", "")

    title_parts = [f"Barang Bukti {eid}"]
    if case_num:  title_parts.append(f"Perkara {case_num}")
    if file_name: title_parts.append(file_name)
    title = " — ".join(title_parts)

    author_parts = []
    if inv_name: author_parts.append(inv_name)
    if inv_agcy: author_parts.append(f"({inv_agcy})")
    author = " ".join(author_parts) or "Sistem Barang Bukti Digital"

    subject_bits = []
    if case_name: subject_bits.append(case_name)
    if classific: subject_bits.append(f"Klasifikasi: {classific}")
    subject_bits.append("Rantai Penanganan — Record Barang Bukti ber-tanda tangan PAdES")
    subject = " | ".join(subject_bits)

    keyword_tokens = [
        "forensik", "barang-bukti", "rantai-penanganan", "PAdES",
        eid,
        f"perkara:{case_num}" if case_num else "",
        classific,
        sig_alg.split()[0] if sig_alg else "",
        f"sha256:{sha256[:16]}" if sha256 else "",
    ]
    keywords = ", ".join(t for t in keyword_tokens if t)

    # Cap each field so a pathological record can't produce monster Info entries.
    def _cap(s: str, n: int) -> str:
        return s if len(s) <= n else s[:n] + "…"

    return {
        "/Title":        _cap(title,    256),
        "/Author":       _cap(author,   256),
        "/Subject":      _cap(subject,  512),
        "/Keywords":     _cap(keywords, 512),
        "/Creator":      PDF_CREATOR_TOOL,
        "/Producer":     PDF_PRODUCER,
        "/CreationDate": pdf_date_string(generation_dt),
        "/ModDate":      pdf_date_string(generation_dt),
    }


def build_xmp_packet(
    record: dict,
    generation_dt: datetime,
    pades_target_level: str,
) -> bytes:
    """
    Build a standards-compliant XMP packet (UTF-8 bytes).

    Includes Dublin Core, XMP Basic, Adobe PDF, and a custom forensic
    namespace (evd:). Wrapped in canonical <?xpacket?> processing
    instructions so downstream tools (exiftool, Adobe DC, pdfinfo -meta)
    can locate the packet without parsing the PDF object structure.

    XML construction is deliberate plain-string concatenation rather than
    an XML library: the structure is small and deterministic, every
    interpolated value goes through xml_escape(), and avoiding a third
    library keeps the security/dependency surface minimal.
    """
    case_info = record.get("case_info", {}) or {}
    inv       = record.get("investigator", {}) or {}
    file_d    = record.get("file", {}) or {}
    hashes    = record.get("hashes", {}) or {}
    ts        = record.get("timestamp", {}) or {}
    coll      = record.get("collection", {}) or {}

    eid        = record.get("evidence_id", "")
    case_num   = case_info.get("case_number", "")
    case_name  = case_info.get("case_name", "")
    classific  = case_info.get("classification", "UNCLASSIFIED")
    status     = record.get("status", "")
    schema_v   = record.get("schema_version", "")

    inv_name   = inv.get("name", "")
    inv_badge  = inv.get("badge_id", "")
    inv_agcy   = inv.get("agency", "")

    sha256     = hashes.get("sha256", "")
    sha512     = hashes.get("sha512", "")
    md5        = hashes.get("md5", "")
    file_size  = file_d.get("size_bytes", 0)
    fname      = file_d.get("name", "")
    ftype      = file_d.get("type", "")

    sig_alg    = record.get("signature_algorithm", "")
    has_witn   = bool(record.get("witness"))
    custody_n  = len(record.get("chain_of_custody") or [])

    ts_status  = ts.get("status", "")
    ts_type    = ts.get("type", "")
    ts_url     = ts.get("tsa_url", "")
    ts_trusted = bool(ts.get("legally_trusted", False))

    coll_meth  = coll.get("collection_method", "")
    coll_loc   = coll.get("collection_location", "")
    logged_at  = record.get("logged_at", "")

    # XMP date format is ISO 8601 — same shape we emit elsewhere.
    iso_now = generation_dt.isoformat().replace("+00:00", "Z")

    e = xml_escape

    # Dublin Core dc:subject is a Bag of keyword strings.
    subject_tags = ["barang-bukti-forensik", "rantai-penanganan", "PAdES"]
    if eid:       subject_tags.append(eid)
    if case_num:  subject_tags.append(f"perkara:{case_num}")
    if classific: subject_tags.append(classific)
    subject_xml = "\n".join(
        f"          <rdf:li>{e(tag)}</rdf:li>" for tag in subject_tags
    )

    title_text = f"Barang Bukti {eid}" + (f" — Perkara {case_num}" if case_num else "")
    desc_text  = case_name or "Record barang bukti forensik (ber-tanda tangan PAdES)"

    # Custom forensic namespace fields — picked for what a downstream
    # case-management or e-discovery tool would actually want to filter on.
    # Empty values are omitted rather than emitted as empty elements.
    evd_fields = [
        ("evidenceId",          eid),
        ("schemaVersion",       schema_v),
        ("caseNumber",          case_num),
        ("caseName",            case_name),
        ("caseClassification",  classific),
        ("status",              status),
        ("loggedAt",            logged_at),
        ("investigatorName",    inv_name),
        ("investigatorBadge",   inv_badge),
        ("investigatorAgency",  inv_agcy),
        ("hasWitness",          "true" if has_witn else "false"),
        ("custodyEntryCount",   str(custody_n)),
        ("fileName",            fname),
        ("fileType",            ftype),
        ("fileSizeBytes",       str(file_size) if file_size else ""),
        ("sha256",              sha256),
        ("sha512",              sha512),
        ("md5Legacy",           md5),
        ("signatureAlgorithm",  sig_alg),
        ("padesTargetLevel",    pades_target_level),
        ("collectionMethod",    coll_meth),
        ("collectionLocation",  coll_loc),
        ("tsaStatus",           ts_status),
        ("tsaType",             ts_type),
        ("tsaUrl",              ts_url),
        ("legallyTrusted",      "true" if ts_trusted else "false"),
    ]
    evd_xml = "\n".join(
        f"      <{EVD_XMP_PREFIX}:{name}>{e(val)}</{EVD_XMP_PREFIX}:{name}>"
        for name, val in evd_fields
        if val != ""
    )

    # XMP packet. The xpacket header's "begin" attribute carries a UTF-8
    # BOM (U+FEFF) so processors can detect encoding without parsing.
    xmp = (
        '<?xpacket begin="\ufeff" id="W5M0MpCehiHzreSzNTczkc9d"?>\n'
        f'<x:xmpmeta xmlns:x="adobe:ns:meta/" x:xmptk="{e(PDF_CREATOR_TOOL)}">\n'
        '  <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">\n'
        '    <rdf:Description rdf:about=""\n'
        '        xmlns:dc="http://purl.org/dc/elements/1.1/"\n'
        '        xmlns:xmp="http://ns.adobe.com/xap/1.0/"\n'
        '        xmlns:pdf="http://ns.adobe.com/pdf/1.3/"\n'
        f'        xmlns:{EVD_XMP_PREFIX}="{EVD_XMP_NAMESPACE}">\n'
        '\n'
        '      <dc:format>application/pdf</dc:format>\n'
        '      <dc:title>\n'
        f'        <rdf:Alt><rdf:li xml:lang="x-default">{e(title_text)}</rdf:li></rdf:Alt>\n'
        '      </dc:title>\n'
        '      <dc:creator>\n'
        f'        <rdf:Seq><rdf:li>{e(inv_name or "Sistem Barang Bukti Digital")}</rdf:li></rdf:Seq>\n'
        '      </dc:creator>\n'
        '      <dc:description>\n'
        f'        <rdf:Alt><rdf:li xml:lang="x-default">{e(desc_text)}</rdf:li></rdf:Alt>\n'
        '      </dc:description>\n'
        '      <dc:subject>\n'
        '        <rdf:Bag>\n'
        f'{subject_xml}\n'
        '        </rdf:Bag>\n'
        '      </dc:subject>\n'
        '\n'
        f'      <xmp:CreatorTool>{e(PDF_CREATOR_TOOL)}</xmp:CreatorTool>\n'
        f'      <xmp:CreateDate>{e(iso_now)}</xmp:CreateDate>\n'
        f'      <xmp:ModifyDate>{e(iso_now)}</xmp:ModifyDate>\n'
        f'      <xmp:MetadataDate>{e(iso_now)}</xmp:MetadataDate>\n'
        '\n'
        f'      <pdf:Producer>{e(PDF_PRODUCER)}</pdf:Producer>\n'
        '\n'
        '      <!-- Forensic-specific properties (custom namespace) -->\n'
        f'{evd_xml}\n'
        '\n'
        '    </rdf:Description>\n'
        '  </rdf:RDF>\n'
        '</x:xmpmeta>\n'
        # 1 KB of trailing whitespace padding per the XMP spec — lets
        # in-place editors extend the packet without reflowing the PDF.
        + (' ' * 1024) + '\n'
        '<?xpacket end="w"?>\n'
    )
    return xmp.encode("utf-8")


# Backwards-compatible private aliases.
_build_info_dict_entries = build_info_dict_entries
_build_xmp_packet        = build_xmp_packet


# ══════════════════════════════════════════════════════════════════════════════
# § 4  WRITER-BASED API  (low-level — share a writer with other pre-sign steps)
# ══════════════════════════════════════════════════════════════════════════════

def apply_pdf_metadata(
    writer: IncrementalPdfFileWriter,
    record: dict,
    pades_target_level: str,
    generation_dt: Optional[datetime] = None,
) -> dict:
    """
    Write the XMP metadata stream into *writer*.

    When called BEFORE a PAdES signing pass on the SAME writer, the XMP
    stream ends up covered by the signature's byte range — that is the
    orchestrator's contract. When called standalone (this module's CLI),
    it produces a self-contained PDF with XMP added as a new incremental
    revision.

    The Document Information dictionary (``/Info``) is NOT set here. From
    v9.0 onward, ``/Info`` is written at render time by the report module
    using ReportLab's native title/author/subject/creator/keywords params
    and a Canvas subclass that overrides ``/Producer``. We tried setting
    ``/Info`` via the writer's trailer (``writer.trailer["/Info"] = ...``)
    in v7–v8, but pyHanko's IncrementalPdfFileWriter silently dropped that
    on serialisation — the call appeared to succeed but the emitted PDF
    still carried ReportLab's defaults. See git history for the bug.

    XMP, by contrast, is attached to the Catalog (``/Catalog/Metadata``)
    via ``writer.update_container(catalog)``, which pyHanko handles
    correctly. So the XMP path stays here.

    Parameters
    ----------
    writer
        The incremental writer to mutate. Must not have been ``.write()``-d
        yet.
    record
        Evidence record dict — used to populate the XMP packet's evd:
        namespace fields.
    pades_target_level
        "B" | "B-T" | "B-LT" | "B-LTA" — recorded into the XMP packet.
    generation_dt
        UTC timestamp embedded in the XMP packet. If None, ``utcnow()`` is
        used. Pass the orchestrator's ``generation_dt`` so the XMP's
        timestamps and the ``/Info`` dict's ``/CreationDate`` agree.

    Returns
    -------
    Summary dict: {xmp_bytes, evd_ns, generated}.
    """
    if generation_dt is None:
        generation_dt = datetime.now(timezone.utc)

    # XMP metadata stream (Catalog → /Metadata).
    # StreamObject with stream_data only → no /Filter is set, which is what
    # the PDF spec recommends for XMP streams (uncompressed + unencrypted so
    # plain-text scanners can find them without decompressing).
    xmp_bytes = build_xmp_packet(record, generation_dt, pades_target_level)
    xmp_stream = generic.StreamObject(stream_data=xmp_bytes)
    xmp_stream[generic.NameObject("/Type")]    = generic.NameObject("/Metadata")
    xmp_stream[generic.NameObject("/Subtype")] = generic.NameObject("/XML")
    xmp_ref = writer.add_object(xmp_stream)

    catalog = writer.root
    catalog[generic.NameObject("/Metadata")] = xmp_ref
    writer.update_container(catalog)

    return {
        "xmp_bytes": len(xmp_bytes),
        "evd_ns":    EVD_XMP_NAMESPACE,
        "generated": generation_dt.isoformat().replace("+00:00", "Z"),
    }


# Backwards-compatible private alias.
_apply_pdf_metadata = apply_pdf_metadata


# ══════════════════════════════════════════════════════════════════════════════
# § 5  BYTES-BASED API  (high-level convenience for standalone use)
# ══════════════════════════════════════════════════════════════════════════════

def embed_metadata_in_pdf(
    pdf_bytes: bytes,
    record: dict,
    *,
    pades_target_level: str = "B",
) -> bytes:
    """
    Take an existing PDF and return a copy with /Info + XMP metadata added.

    This is the "bytes in, bytes out" version of apply_pdf_metadata().
    It opens an IncrementalPdfFileWriter on the input, calls
    apply_pdf_metadata(), and writes a new revision back out.

    For the in-pipeline case where the orchestrator wants to apply
    metadata + attachments + signing in a single incremental revision,
    use apply_pdf_metadata() on a shared writer instead.

    The resulting PDF is UNSIGNED — pass it to evidence_pades_sign.sign_pdf
    if you want it signed.
    """
    src = io.BytesIO(pdf_bytes)
    w   = IncrementalPdfFileWriter(src)
    apply_pdf_metadata(w, record, pades_target_level)
    out = io.BytesIO()
    w.write(out)
    return out.getvalue()


# ══════════════════════════════════════════════════════════════════════════════
# § 6  CLI ENTRY POINT  (stamp metadata onto an existing PDF)
# ══════════════════════════════════════════════════════════════════════════════

def _cli() -> None:
    import argparse
    import json
    import sys
    import textwrap
    from pathlib import Path

    parser = argparse.ArgumentParser(
        description="Embed evidence /Info + XMP metadata into an existing PDF.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
        This is the metadata-embedding half of the pipeline only. The PDF is
        not signed — use evidence_pades_sign.py after this if you want a
        PAdES signature.

        Why a separate step:
          The PAdES signature covers the entire PDF byte-for-byte. Anything
          you want to live INSIDE the signature must be written before
          signing — so chain it: metadata first, then sign.

        Example:
          python evidence_pdf_metadata.py --pdf draft.pdf --log EVD-xxx.json
        """),
    )
    parser.add_argument("--pdf",   required=True, help="Path to input PDF")
    parser.add_argument("--log",   required=True, help="Path to JSON evidence log")
    parser.add_argument("--level", default="B", choices=["B", "B-T", "B-LT", "B-LTA"],
                        help="PAdES target level to record in metadata. Default: B")
    parser.add_argument("--out",   default=None,  help="Output PDF path "
                        "(default: <pdf stem>_meta.pdf)")
    args = parser.parse_args()

    pdf_in = Path(args.pdf)
    if not pdf_in.exists():
        sys.exit(f"[ERROR] PDF not found: {pdf_in}")

    log_in = Path(args.log)
    if not log_in.exists():
        sys.exit(f"[ERROR] Log file not found: {log_in}")
    with open(log_in, "r", encoding="utf-8") as fh:
        record = json.load(fh)

    out_path = (
        Path(args.out) if args.out
        else pdf_in.parent / (pdf_in.stem + "_meta.pdf")
    )

    pdf_bytes = pdf_in.read_bytes()
    out_bytes = embed_metadata_in_pdf(pdf_bytes, record, pades_target_level=args.level)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(out_bytes)
    delta = len(out_bytes) - len(pdf_bytes)
    print(f"[metadata] Wrote: {out_path}")
    print(f"[metadata] Size change: {delta:+,} bytes "
          f"({EVD_XMP_PREFIX}: namespace, padesTargetLevel={args.level})")


if __name__ == "__main__":
    _cli()
