"""
╔══════════════════════════════════════════════════════════════════════════════╗
║   EVIDENCE REPORT PDF  (rendering only — no signing, no metadata, no attach) ║
║                                                                              ║
║   What this module produces:                                                 ║
║     • A human-readable, court-presentation PDF body via ReportLab            ║
║     • Cover page, case info, investigator, file/collection, hashes,          ║
║       signature profile, RFC 3161 timestamp, chain-of-custody, manifest,     ║
║       verification instructions, legal notice                                ║
║     • No PAdES signature, no /Info or XMP metadata, no embedded attachments  ║
║                                                                              ║
║   What this module is NOT:                                                   ║
║     • It does NOT sign PDFs — see evidence_pades_sign.py                     ║
║     • It does NOT embed PDF metadata (Info dict / XMP) — see                 ║
║       evidence_pdf_metadata.py                                               ║
║     • It does NOT attach files — see pades_evidence_pdf.py (orchestrator)    ║
║                                                                              ║
║   Usage (library):                                                           ║
║     from evidence_report_pdf import build_evidence_report_pdf                ║
║     unsigned_bytes = build_evidence_report_pdf(record, manifest=[...],       ║
║                                                extra_hashes={...}, ...)      ║
║                                                                              ║
║   Usage (CLI — render an unsigned draft for review):                         ║
║     python evidence_report_pdf.py --log EVD-xxx_file.json                    ║
║     python evidence_report_pdf.py --log EVD-xxx.json --out /tmp/draft.pdf    ║
║                                                                              ║
║   Dependencies (light):                                                      ║
║     pip install reportlab cryptography                                       ║
║     (NB: cryptography is only used to parse the optional cert chain shown    ║
║      in §5a. The module still works if you pass cert_pem=None.)              ║
╚══════════════════════════════════════════════════════════════════════════════╝
"""

from __future__ import annotations

import hashlib
import io
import textwrap
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

# ── reportlab ─────────────────────────────────────────────────────────────────
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    HRFlowable,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)
from reportlab.pdfgen.canvas import Canvas as _RLCanvas

# ── cryptography — only for parsing the cert chain shown in §5a ───────────────
# Lazy / optional: if the caller passes cert_pem=None we don't need it.
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes as _hashes


def _make_forensic_canvas(producer: str):
    """
    Build a Canvas subclass that overrides ReportLab's hard-coded
    ``/Producer`` string with the forensic ``PDF_PRODUCER`` value.

    Why a closure: ReportLab's ``SimpleDocTemplate(canvasmaker=...)`` calls
    the maker with ``(filename, *args, **kwargs)`` to instantiate the canvas
    once per build. We don't get to inject parameters after construction,
    so the producer string has to live on the class itself — this closure
    bakes it in at SimpleDocTemplate-construction time.

    Why ``save()`` and not ``__init__``: ReportLab re-stamps
    ``self._doc.info.producer`` somewhere during ``save()``-time finalisation,
    which silently undoes anything we set in the canvas constructor.
    Overriding at the start of ``save()`` runs right before serialisation
    and reliably lands in the emitted ``/Info`` dict on ReportLab 3.x–4.x.

    If a future ReportLab version refactors the Info-dict path and breaks
    this, the ``/Producer`` field falls back to ReportLab's default — the
    forensic identifier still lives in the XMP packet, which is the
    canonical metadata source per the PDF specification anyway.
    """
    class _ForensicCanvas(_RLCanvas):
        _producer = producer  # captured by closure, used at save() time
        def save(self):
            try:
                self._doc.info.producer = type(self)._producer
            except AttributeError:
                pass
            super().save()
    return _ForensicCanvas


# ══════════════════════════════════════════════════════════════════════════════
# § 0  PAGE GEOMETRY + COLOURS  (also imported by the orchestrator to compute
#                                the PAdES signature-field placement box)
# ══════════════════════════════════════════════════════════════════════════════

PAGE_W, PAGE_H = A4          # 595.28 x 841.89 pt
MARGIN_L = 20 * mm
MARGIN_R = 20 * mm
MARGIN_T = 20 * mm
MARGIN_B = 25 * mm
CONTENT_W = PAGE_W - MARGIN_L - MARGIN_R

C_NAVY    = colors.HexColor("#0D2137")
C_BLUE    = colors.HexColor("#1A4E82")
C_SILVER  = colors.HexColor("#D6DCE4")
C_WARN    = colors.HexColor("#C00000")
C_OK      = colors.HexColor("#1F5C2E")
C_AMBER   = colors.HexColor("#8B5E00")
C_LIGHT   = colors.HexColor("#F2F5FA")
C_WHITE   = colors.white
C_BLACK   = colors.black

_MAX_NOTE = 2048   # mirrors evidence_logger.py — max length for free-text note fields


# ══════════════════════════════════════════════════════════════════════════════
# § 0.5  INPUT SANITISATION FOR REPORTLAB MARKUP
# ══════════════════════════════════════════════════════════════════════════════

def _esc(value, max_len: int = 512) -> str:
    """
    Escape a record value for safe use inside a ReportLab Paragraph.

    ReportLab's Paragraph renderer parses content as XML, so unescaped
    ``<``, ``>``, or ``&`` characters from user-supplied metadata will
    raise an XMLSyntaxError and crash PDF generation.  This helper:

    * Coerces non-strings to str
    * Truncates to *max_len* characters (prevents oversized cells)
    * XML-escapes ``&``, ``<``, ``>`` so they render as literals
    * Replaces literal newlines with ``<br/>`` (safe in Paragraph markup)
    """
    import html as _html
    if value is None:
        return "—"
    s = str(value)
    if len(s) > max_len:
        s = s[:max_len] + "…"
    s = _html.escape(s, quote=False)
    s = s.replace("\n", "<br/>")
    return s


# ══════════════════════════════════════════════════════════════════════════════
# § 1  STYLE DEFINITIONS
# ══════════════════════════════════════════════════════════════════════════════

def _styles() -> dict:
    """Return a dict of named ParagraphStyles."""
    base = getSampleStyleSheet()

    def s(name, **kw) -> ParagraphStyle:
        parent = kw.pop("parent", "Normal")
        return ParagraphStyle(name, parent=base[parent], **kw)

    return {
        "cover_title":   s("cover_title",  fontName="Helvetica-Bold", fontSize=22,
                           textColor=C_WHITE, spaceAfter=4, leading=28),
        "cover_sub":     s("cover_sub",    fontName="Helvetica",      fontSize=11,
                           textColor=C_SILVER, spaceAfter=2, leading=15),
        "section_head":  s("section_head", fontName="Helvetica-Bold", fontSize=11,
                           textColor=C_WHITE, backColor=C_BLUE, spaceAfter=0,
                           spaceBefore=12, leftIndent=4, rightIndent=4, leading=16),
        "field_label":   s("field_label",  fontName="Helvetica-Bold", fontSize=9,
                           textColor=C_NAVY, leading=13),
        "field_value":   s("field_value",  fontName="Helvetica",      fontSize=9,
                           textColor=C_BLACK, leading=13),
        "mono":          s("mono",         fontName="Courier",        fontSize=7.5,
                           textColor=C_BLACK, leading=11, wordWrap="CJK"),
        "mono_warn":     s("mono_warn",    fontName="Courier-Bold",   fontSize=7.5,
                           textColor=C_WARN, leading=11),
        "mono_ok":       s("mono_ok",      fontName="Courier-Bold",   fontSize=7.5,
                           textColor=C_OK,   leading=11),
        "body":          s("body",         fontName="Helvetica",      fontSize=9,
                           leading=13, spaceAfter=4),
        "body_bold":     s("body_bold",    fontName="Helvetica-Bold", fontSize=9,
                           leading=13, spaceAfter=4),
        "warn_box":      s("warn_box",     fontName="Helvetica-Bold", fontSize=9,
                           textColor=C_WARN, leading=13, spaceAfter=4),
        "ok_box":        s("ok_box",       fontName="Helvetica-Bold", fontSize=9,
                           textColor=C_OK,   leading=13, spaceAfter=4),
        "instruction":   s("instruction",  fontName="Helvetica",      fontSize=8.5,
                           textColor=colors.HexColor("#2C2C2C"),
                           leading=13, leftIndent=6),
        "footer":        s("footer",       fontName="Helvetica",      fontSize=7,
                           textColor=colors.HexColor("#666666"), leading=10),
    }


# ══════════════════════════════════════════════════════════════════════════════
# § 2  HELPER FLOWABLE BUILDERS
# ══════════════════════════════════════════════════════════════════════════════

def _section(title: str, st: dict) -> list:
    """Dark-blue banner heading + thin rule."""
    return [
        Spacer(1, 6),
        Paragraph(f"&nbsp;&nbsp;{title}", st["section_head"]),
        HRFlowable(width="100%", thickness=1, color=C_NAVY, spaceAfter=4),
    ]


def _kv_table(rows: list[tuple], st: dict, col_pct=(0.32, 0.68)) -> Table:
    """Two-column label/value table.  rows = [(label, value), ...]"""
    w0 = CONTENT_W * col_pct[0]
    w1 = CONTENT_W * col_pct[1]
    data = [
        [
            Paragraph(_esc(lbl, max_len=128), st["field_label"]),
            Paragraph(_esc(val), st["field_value"]),
        ]
        for lbl, val in rows
    ]
    t = Table(data, colWidths=[w0, w1])
    t.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROWBACKGROUNDS", (0, 0), (-1, -1), [C_LIGHT, C_WHITE]),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                ("GRID", (0, 0), (-1, -1), 0.25, C_SILVER),
            ]
        )
    )
    return t


def _hash_table(rows: list[tuple], st: dict) -> Table:
    """Three-col table for hash manifest: file | algorithm | hex-digest."""
    cw = [CONTENT_W * 0.22, CONTENT_W * 0.12, CONTENT_W * 0.66]
    header = [
        Paragraph("<b>Artefak</b>", st["field_label"]),
        Paragraph("<b>Algoritma</b>", st["field_label"]),
        Paragraph("<b>Digest (heksadesimal)</b>", st["field_label"]),
    ]
    data = [header] + [
        [
            Paragraph(_esc(name, max_len=256), st["field_value"]),
            Paragraph(_esc(alg,  max_len=32),  st["field_value"]),
            Paragraph(_esc(digest, max_len=256), st["mono"]),
        ]
        for name, alg, digest in rows
    ]
    t = Table(data, colWidths=cw)
    t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), C_NAVY),
                ("TEXTCOLOR", (0, 0), (-1, 0), C_WHITE),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [C_LIGHT, C_WHITE]),
                ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                ("GRID", (0, 0), (-1, -1), 0.25, C_SILVER),
                ("WORDWRAP", (2, 1), (2, -1), True),
            ]
        )
    )
    return t


def _manifest_table(manifest: list[dict], st: dict) -> Table:
    """Artifact manifest table: Role | Filename | Size | SHA-256 | Embedded | Relation."""
    cw = [
        CONTENT_W * 0.14,
        CONTENT_W * 0.20,
        CONTENT_W * 0.09,
        CONTENT_W * 0.37,
        CONTENT_W * 0.10,
        CONTENT_W * 0.10,
    ]
    header = [
        Paragraph("<b>Peran</b>",       st["field_label"]),
        Paragraph("<b>Nama Berkas</b>", st["field_label"]),
        Paragraph("<b>Ukuran</b>",      st["field_label"]),
        Paragraph("<b>SHA-256</b>",     st["field_label"]),
        Paragraph("<b>Tertanam</b>",    st["field_label"]),
        Paragraph("<b>Hubungan</b>",    st["field_label"]),
    ]
    data = [header]
    for m in manifest:
        emb = "YA" if m.get("embedded") else "TIDAK"
        emb_style = st["mono_ok"] if m.get("embedded") else st["mono_warn"]
        data.append(
            [
                Paragraph(_esc(m.get("role", ""),     max_len=128), st["field_value"]),
                Paragraph(_esc(m.get("filename", ""), max_len=256), st["mono"]),
                Paragraph(_esc(m.get("size", ""),     max_len=32),  st["field_value"]),
                Paragraph(_esc(m.get("sha256", "N/A"), max_len=256), st["mono"]),
                Paragraph(emb, emb_style),
                Paragraph(_esc(m.get("relation", ""), max_len=128), st["field_value"]),
            ]
        )
    t = Table(data, colWidths=cw)
    t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), C_NAVY),
                ("TEXTCOLOR", (0, 0), (-1, 0), C_WHITE),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [C_LIGHT, C_WHITE]),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                ("GRID", (0, 0), (-1, -1), 0.25, C_SILVER),
            ]
        )
    )
    return t


def _boxed_text(text: str, bg: colors.Color, st: dict,
                style_key: str = "body") -> Table:
    """Single-cell coloured box containing a Paragraph."""
    t = Table(
        [[Paragraph(text, st[style_key])]],
        colWidths=[CONTENT_W],
    )
    t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), bg),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ("BOX", (0, 0), (-1, -1), 1, C_NAVY),
            ]
        )
    )
    return t


# ══════════════════════════════════════════════════════════════════════════════
# § 3  HASH UTILITIES   (exported — also used by the orchestrator)
# ══════════════════════════════════════════════════════════════════════════════

def file_hashes(path: Optional[str | Path]) -> dict:
    """Return SHA-256, SHA-512, and size for a file path (or empty dict)."""
    if not path:
        return {}
    p = Path(path)
    if not p.exists():
        return {"sha256": "[FILE NOT FOUND]", "sha512": "[FILE NOT FOUND]", "size_bytes": 0}
    sha256 = hashlib.sha256()
    sha512 = hashlib.sha512()
    size   = 0
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            sha256.update(chunk)
            sha512.update(chunk)
            size += len(chunk)
    return {"sha256": sha256.hexdigest(), "sha512": sha512.hexdigest(), "size_bytes": size}


def bytes_hashes(data: bytes) -> dict:
    return {
        "sha256":     hashlib.sha256(data).hexdigest(),
        "sha512":     hashlib.sha512(data).hexdigest(),
        "size_bytes": len(data),
    }


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def fmt_size(n: int) -> str:
    if n < 1024:        return f"{n} B"
    if n < 1024 ** 2:   return f"{n/1024:.1f} KB"
    return f"{n/1024**2:.2f} MB"


# Backwards-compatible private aliases (old code in this module referenced these)
_file_hashes  = file_hashes
_bytes_hashes = bytes_hashes
_now_iso      = now_iso
_fmt_size     = fmt_size


# ══════════════════════════════════════════════════════════════════════════════
# § 4  COVER PAGE
# ══════════════════════════════════════════════════════════════════════════════

def _build_cover(record: dict, ts_real: bool, st: dict) -> list:
    """Returns flowables for the cover page."""
    story = []

    ts_label = "STEMPEL WAKTU RFC 3161 ASLI" if ts_real else "STEMPEL WAKTU RFC 3161 SIMULASI"
    ts_color = "#1F5C2E" if ts_real else "#8B5E00"

    case_info    = record.get("case_info", {})
    investigator = record.get("investigator", {})

    banner_data = [
        [Paragraph("LAPORAN RANTAI PENANGANAN<br/>BARANG BUKTI DIGITAL", st["cover_title"])],
        [Paragraph(f"ID Barang Bukti:&nbsp;&nbsp;<b>{_esc(record.get('evidence_id', 'N/A'))}</b>", st["cover_sub"])],
        [Paragraph(f"Nomor Perkara:&nbsp;&nbsp;<b>{_esc(case_info.get('case_number', '—'))}</b>", st["cover_sub"])],
        [Paragraph(f"Nama Perkara:&nbsp;&nbsp;<b>{_esc(case_info.get('case_name', '—'))}</b>", st["cover_sub"])],
        [Paragraph(f"Status:&nbsp;&nbsp;<b>{_esc(record.get('status', 'ACTIVE'))}</b>", st["cover_sub"])],
        [Paragraph(f"Dibuat pada:&nbsp;&nbsp;<b>{now_iso()}</b>", st["cover_sub"])],
        [Paragraph(f"Jenis Stempel Waktu:&nbsp;&nbsp;<font color='{ts_color}'><b>{ts_label}</b></font>", st["cover_sub"])],
    ]

    banner = Table(banner_data, colWidths=[CONTENT_W])
    banner.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), C_NAVY),
                ("LEFTPADDING", (0, 0), (-1, -1), 16),
                ("RIGHTPADDING", (0, 0), (-1, -1), 16),
                ("TOPPADDING", (0, 0), (0, 0), 18),
                ("TOPPADDING", (0, 1), (-1, -1), 4),
                ("BOTTOMPADDING", (0, -1), (-1, -1), 18),
                ("BOTTOMPADDING", (0, 0), (-1, -2), 4),
            ]
        )
    )
    story.append(banner)
    story.append(Spacer(1, 10))

    qr_rows = [
        ("Pengadilan / Lembaga",  case_info.get("court_agency", "—")),
        ("Yurisdiksi",            case_info.get("jurisdiction", "—")),
        ("Klasifikasi",           case_info.get("classification", "—")),
        ("Penyidik Utama",        f"{_esc(investigator.get('name', '—'))} — {_esc(investigator.get('badge_id', '—'))}"),
        ("Dicatat pada (UTC)",    record.get("logged_at", "—")),
        ("Versi Skema",           record.get("schema_version", "4.0")),
    ]
    story.append(_kv_table(qr_rows, st))
    story.append(Spacer(1, 8))

    disc = (
        "<b>RAHASIA — HANYA UNTUK PENGGUNAAN PENGADILAN YANG BERWENANG.</b>  "
        "Dokumen ini merupakan catatan forensik yang dibuat secara otomatis. "
        "Seluruh hash kriptografis, tanda tangan digital, dan stempel waktu wajib "
        "diverifikasi secara independen sebelum diterima sebagai alat bukti. "
        "Lihat Bagian 10 (Petunjuk Verifikasi) untuk prosedurnya."
    )
    story.append(_boxed_text(disc, colors.HexColor("#FFF3CD"), st, style_key="body"))
    story.append(PageBreak())
    return story


# ══════════════════════════════════════════════════════════════════════════════
# § 5  CONTENT SECTIONS
# ══════════════════════════════════════════════════════════════════════════════

def _section_case(record: dict, st: dict) -> list:
    case = record.get("case_info", {})
    rows = [
        ("Nomor Perkara",         case.get("case_number")),
        ("Nama Perkara",          case.get("case_name")),
        ("Pengadilan / Lembaga",  case.get("court_agency")),
        ("Yurisdiksi",            case.get("jurisdiction")),
        ("Klasifikasi",           case.get("classification")),
        ("Status Barang Bukti",   record.get("status", "ACTIVE")),
        ("Dicatat pada (UTC)",    record.get("logged_at")),
        ("Versi Skema",           record.get("schema_version")),
        ("Duplikat Dari",         record.get("duplicate_of") or "Tidak ada"),
    ]
    return _section("1 — INFORMASI PERKARA", st) + [_kv_table(rows, st)]


def _section_investigator(record: dict, st: dict) -> list:
    inv = record.get("investigator", {})
    rows = [
        ("Nama",              inv.get("name")),
        ("Nomor Identitas",   inv.get("badge_id")),
        ("Pangkat / Jabatan", inv.get("rank_title")),
        ("Lembaga",           inv.get("agency")),
        ("Email",             inv.get("email")),
        ("Telepon",           inv.get("phone")),
    ]
    story = _section("2 — PENYIDIK UTAMA", st) + [_kv_table(rows, st)]

    witness = record.get("witness")
    if witness:
        story += _section("2a — SAKSI / PENANDA TANGAN PENDAMPING", st)
        wr = [
            ("Nama",                  witness.get("name")),
            ("Nomor Identitas",       witness.get("badge_id")),
            ("Pangkat / Jabatan",     witness.get("rank_title")),
            ("Lembaga",               witness.get("agency")),
            ("Ditandatangani pada",   witness.get("signed_at")),
            ("Pernyataan",            witness.get("statement")),
        ]
        story.append(_kv_table(wr, st))
    return story


def _section_file(record: dict, st: dict) -> list:
    f   = record.get("file", {})
    col = record.get("collection", {})
    rows = [
        ("Nama Berkas",              f.get("name")),
        ("Jenis / Ekstensi Berkas",  f.get("type")),
        ("Ukuran",                   f"{f.get('size_bytes', 0):,} bytes"),
        ("Jalur Asli",               f.get("original_path")),
        ("Tanggal Pengumpulan",      col.get("collection_date")),
        ("Waktu Pengumpulan (UTC)",  col.get("collection_datetime_utc")),
        ("Lokasi Pengumpulan",       col.get("collection_location")),
        ("Metode Pengumpulan",       col.get("collection_method")),
        ("Perangkat Sumber",         col.get("device_make_model")),
        ("Nomor Seri Perangkat",     col.get("device_serial")),
        ("Catatan Pengumpulan",      col.get("notes")),
    ]
    story = _section("3 — INFORMASI BERKAS & RINCIAN PENGUMPULAN", st) + [_kv_table(rows, st)]

    scan  = record.get("auto_scan", {})
    fs    = scan.get("file_system", {})
    exif  = scan.get("image_exif")
    audio = scan.get("audio_wav")

    if fs:
        story += _section("3a — METADATA SISTEM BERKAS", st)
        story.append(_kv_table([
            ("FS Dibuat",  fs.get("fs_created")),
            ("FS Diubah",  fs.get("fs_modified")),
            ("FS Diakses", fs.get("fs_accessed")),
            ("Ukuran FS",  f"{fs.get('fs_size_bytes', 0):,} bytes"),
            ("Inode",      fs.get("fs_inode")),
        ], st))

    if exif:
        story += _section("3b — METADATA EXIF GAMBAR", st)
        story.append(_kv_table([
            ("Status Pemindaian",      exif.get("scan_status")),
            ("Merek Kamera",           exif.get("camera_make")),
            ("Model Kamera",           exif.get("camera_model")),
            ("Model Lensa",            exif.get("lens_model")),
            ("Tanggal Pengambilan",    exif.get("date_taken")),
            ("Resolusi",               f"{exif.get('image_width')}×{exif.get('image_height')}" if exif.get("image_width") else None),
            ("Ruang Warna",            exif.get("color_space")),
            ("Kecepatan ISO",          exif.get("iso_speed")),
            ("Panjang Fokal",          f"{exif.get('focal_length_mm')} mm" if exif.get("focal_length_mm") else None),
            ("Waktu Eksposur",         exif.get("exposure_time")),
            ("Flash",                  exif.get("flash")),
            ("Koordinat GPS",          exif.get("gps_location_str")),
            ("Ketinggian GPS",         f"{exif.get('gps_altitude_m')} m" if exif.get("gps_altitude_m") else None),
            ("Perangkat Lunak",        exif.get("software")),
            ("Orientasi",              exif.get("orientation")),
            ("Jumlah Tag EXIF Mentah", exif.get("raw_exif_count")),
        ], st))

    if audio:
        story += _section("3c — METADATA AUDIO WAV", st)
        story.append(_kv_table([
            ("Status Pemindaian", audio.get("scan_status")),
            ("Kanal",             f"{audio.get('channels')} ({audio.get('channel_description', '')})"),
            ("Laju Sampel",       f"{audio.get('sample_rate_hz'):,} Hz" if audio.get("sample_rate_hz") else None),
            ("Kedalaman Bit",     f"{audio.get('bit_depth')} bit"       if audio.get("bit_depth")     else None),
            ("Durasi",            audio.get("duration_str")),
            ("Total Frame",       f"{audio.get('num_frames'):,}"        if audio.get("num_frames")    else None),
        ], st))

    return story


def _section_hashes(record: dict, extra_hashes: dict, st: dict) -> list:
    """Section 4: all cryptographic hashes."""
    h = record.get("hashes", {})
    story = _section("4 — HASH KRIPTOGRAFIS SELURUH ARTEFAK", st)

    story.append(Paragraph("<b>4.1  Berkas Barang Bukti Asli</b>", st["body_bold"]))
    story.append(_kv_table([
        ("SHA-256", h.get("sha256", "N/A")),
        ("SHA-512", h.get("sha512", "N/A")),
        ("MD5 ⚠ (LEMAH — hanya untuk kompatibilitas legacy)", h.get("md5", "N/A")),
        ("Ukuran", f"{h.get('size_bytes', 0):,} bytes"),
    ], st))

    if extra_hashes:
        story.append(Spacer(1, 6))
        story.append(Paragraph("<b>4.2  Hash Artefak Terkait</b>", st["body_bold"]))
        hash_rows = []
        for role, info in extra_hashes.items():
            if info.get("sha256"):
                hash_rows.append((f"{role}\n({info.get('filename','')})", "SHA-256", info["sha256"]))
            if info.get("sha512"):
                hash_rows.append(("", "SHA-512", info["sha512"]))
        if hash_rows:
            story.append(_hash_table(hash_rows, st))

    story.append(Spacer(1, 4))
    story.append(Paragraph(
        "<b>Catatan tentang MD5:</b>  MD5 telah terbukti rentan secara kriptografis dan disertakan "
        "semata-mata untuk kompatibilitas dengan perangkat forensik lama. <b>Jangan</b> mengandalkan "
        "MD5 untuk verifikasi integritas dalam proses peradilan.",
        st["body"],
    ))
    return story


def _section_signature(
    record: dict,
    cert_pem: Optional[bytes],
    st: dict,
    *,
    intermediate_cert_pem: Optional[bytes] = None,
    root_cert_pem: Optional[bytes] = None,
    pades_target_level: str = "B",
    tsa_url: Optional[str] = None,
) -> list:
    """Render section 5 (digital signature) and its sub-sections.

    The signature section covers TWO distinct signatures present in the
    final PDF:

       (a) The record-level detached signature over
           "evidence_id|logged_at|sha256" produced by evidence_logger.py.
           This is what the `signature` field in the JSON record describes.

       (b) The PAdES signature on this PDF itself, produced by
           evidence_pades_sign.py. Its achieved level depends on runtime
           conditions (TSA reachability, chain completeness); we record
           the TARGET here and leave the achieved level to be read from
           the PDF's signature dictionary by the viewer.
    """
    story = _section("5 — TANDA TANGAN DIGITAL", st)

    sig = record.get("signature", "SIGNATURE_UNAVAILABLE")
    alg = record.get("signature_algorithm", "RSA-2048-PSS / SHA-256")

    story.append(Paragraph("<b>5.1  Tanda Tangan Record (evidence_logger)</b>", st["body_bold"]))
    story.append(_kv_table([
        ("Algoritma",      alg),
        ("Cakupan Payload", "evidence_id | logged_at | sha256  (dipisah karakter pipa)"),
        ("Status",         "TERSEDIA" if sig != "SIGNATURE_UNAVAILABLE" else "TIDAK TERSEDIA"),
    ], st))

    if sig and sig != "SIGNATURE_UNAVAILABLE":
        story.append(Spacer(1, 4))
        story.append(Paragraph("<b>Tanda Tangan (DER ber-encoding Base64):</b>", st["body_bold"]))
        wrapped = "\n".join(textwrap.wrap(_esc(sig, max_len=4096), 90))
        story.append(Paragraph(wrapped, st["mono"]))

    # ── 5.2  PAdES document signature profile ──────────────────────────────
    story.append(Spacer(1, 6))
    story.append(Paragraph("<b>5.2  Profil Tanda Tangan Dokumen PAdES</b>", st["body_bold"]))

    level_descriptions = {
        "B":     "PAdES-B — tanda tangan dasar CAdES-detached; tanpa TSA, tanpa LTV",
        "B-T":   "PAdES-B-T — menambahkan stempel waktu TSA RFC 3161 di atas tanda tangan",
        "B-LT":  "PAdES-B-LT — menambahkan informasi validasi jangka panjang (DSS) di atas B-T",
        "B-LTA": "PAdES-B-LTA — menambahkan stempel waktu dokumen di atas informasi LT",
    }
    features = {
        "TSA pada saat penandatanganan":  tsa_url and pades_target_level in ("B-T", "B-LT", "B-LTA"),
        "LTV (informasi validasi)":       pades_target_level in ("B-LT", "B-LTA"),
        "Stempel waktu dokumen":          pades_target_level == "B-LTA",
    }
    feat_str = ", ".join(f"{k} [{'ya' if v else 'tidak'}]" for k, v in features.items())

    story.append(_kv_table([
        ("Tingkat Target",        f"PAdES-{pades_target_level}"),
        ("Profil",                level_descriptions.get(pades_target_level, pades_target_level)),
        ("Subfilter",             "ETSI.CAdES.detached"),
        ("Algoritma Digest",      "SHA-256"),
        ("Padding Tanda Tangan",  "RSA PSS (utama) / PKCS#1 v1.5 (cadangan)"),
        ("Fitur yang Aktif",      feat_str),
        ("TSA pada Penandatanganan", tsa_url or "— (tidak ada)"),
    ], st))

    story.append(Spacer(1, 3))
    story.append(Paragraph(
        "<b>Catatan tentang tingkat yang dicapai:</b>  Tingkat TARGET di atas mencerminkan apa "
        "yang diupayakan oleh pembangkit ini.  Tingkat YANG DICAPAI tercatat di dalam "
        "kamus tanda tangan PDF dan dapat dibaca oleh perangkat apa pun yang mendukung PAdES "
        "(panel Signatures pada Adobe Acrobat, <i>pyhanko sign validate</i>, dsb.). "
        "Jika TSA tidak dapat dijangkau pada saat penandatanganan, tingkat yang dicapai "
        "dapat menurun menjadi B-T atau B biasa.",
        st["body"],
    ))

    # ── 5a  Certificate Chain ──────────────────────────────────────────────
    story += _section("5a — RANTAI SERTIFIKAT", st)

    chain_parts: list[tuple[str, bytes]] = []
    if cert_pem:
        chain_parts.append(("Penandatangan (leaf)", cert_pem))
    if intermediate_cert_pem:
        chain_parts.append(("CA Perantara", intermediate_cert_pem))
    if root_cert_pem:
        chain_parts.append(("CA Akar (jangkar kepercayaan)", root_cert_pem))

    if not chain_parts:
        story.append(Paragraph(
            "Tidak ada rantai sertifikat yang diberikan kepada pembangkit ini. "
            "Tanda tangan PAdES yang tertanam pada dokumen ini tetap memuat "
            "rantai lengkap di dalam struktur CMS SignedData-nya.",
            st["body"],
        ))
        return story

    for label, pem in chain_parts:
        try:
            cert = x509.load_pem_x509_certificate(pem, default_backend())
            fp = cert.fingerprint(_hashes.SHA256()).hex()
            fp_fmt = ":".join(fp[i:i+2].upper() for i in range(0, len(fp), 2))
            story.append(Spacer(1, 4))
            story.append(Paragraph(f"<b>{_esc(label)}</b>", st["body_bold"]))
            story.append(_kv_table([
                ("Subjek",                    cert.subject.rfc4514_string()),
                ("Penerbit",                  cert.issuer.rfc4514_string()),
                ("Nomor Seri",                hex(cert.serial_number)),
                ("Berlaku Mulai",             cert.not_valid_before_utc.isoformat()),
                ("Berlaku Hingga",            cert.not_valid_after_utc.isoformat()),
                ("Algoritma Tanda Tangan",    cert.signature_algorithm_oid.dotted_string),
                ("Ukuran Kunci",              f"{cert.public_key().key_size} bit"),
                ("Sidik Jari SHA-256",        fp_fmt),
            ], st))
        except Exception as exc:
            story.append(Paragraph(
                f"[Tidak dapat membaca sertifikat {_esc(label)}: {_esc(str(exc))}]",
                st["body"],
            ))

    story.append(Spacer(1, 6))
    story.append(Paragraph("<b>Sertifikat PEM Leaf:</b>", st["body_bold"]))
    try:
        pem_str = cert_pem.decode("ascii") if cert_pem else ""
        story.append(Paragraph(_esc(pem_str, max_len=8192), st["mono"]))
    except Exception as exc:
        story.append(Paragraph(f"[Tidak dapat memecahkan kode PEM leaf: {_esc(str(exc))}]", st["body"]))

    return story


def _section_timestamp(record: dict, st: dict) -> list:
    ts        = record.get("timestamp", {})
    ts_type   = ts.get("type", "UNKNOWN")
    ts_status = ts.get("status", "UNKNOWN")
    is_real   = ts_type == "RFC3161_REAL"

    story = _section("6 — STEMPEL WAKTU RFC 3161", st)

    if is_real:
        badge_text = (
            "STEMPEL WAKTU RFC 3161 ASLI — Diperoleh dari Otoritas Stempel Waktu "
            "(Time-Stamp Authority/TSA) eksternal yang tepercaya. Token memuat "
            "sertifikat yang dikeluarkan TSA dan dapat diverifikasi secara independen."
        )
        badge_bg    = colors.HexColor("#D6ECD2")
        badge_style = "ok_box"
    else:
        badge_text = (
            "STEMPEL WAKTU SIMULASI / LOKAL — Tidak ada TSA eksternal yang dapat dijangkau "
            "pada saat pencatatan. Stempel waktu ini dibuat secara lokal dan TIDAK MEMILIKI "
            "bobot pembuktian yang sama dengan token RFC 3161 yang dikeluarkan oleh TSA. "
            "Pengadilan hendaknya memperlakukan stempel waktu ini sebagai indikatif, "
            "bukan otoritatif."
        )
        badge_bg    = colors.HexColor("#FDECEA")
        badge_style = "warn_box"

    story.append(_boxed_text(badge_text, badge_bg, st, style_key=badge_style))
    story.append(Spacer(1, 4))

    rows = [
        ("Jenis Stempel Waktu",   ts_type),
        ("Status",                ts_status),
        ("URL TSA",               ts.get("tsa_url", "LOCAL_SIMULATION")),
        ("Stempel Waktu (UTC)",   ts.get("timestamp")),
        ("Nomor Seri",            ts.get("serial_number")),
        ("Algoritma yang Dicakup","SHA-256 dari berkas barang bukti asli"),
    ]
    story.append(_kv_table(rows, st))

    token = ts.get("token_b64") or ts.get("raw_response_b64")
    if token:
        story.append(Spacer(1, 4))
        story.append(Paragraph("<b>Token Stempel Waktu (Base64):</b>", st["body_bold"]))
        wrapped = "\n".join(textwrap.wrap(_esc(token, max_len=4096), 90))
        story.append(Paragraph(wrapped, st["mono"]))

    return story


def _section_chain_of_custody(record: dict, st: dict) -> list:
    chain = record.get("chain_of_custody", [])
    story = _section("7 — RANTAI PENANGANAN BARANG BUKTI", st)

    if not chain:
        story.append(Paragraph("Tidak ada entri penanganan yang ditemukan.", st["body"]))
        return story

    for i, entry in enumerate(chain, 1):
        machine = entry.get("machine", {})
        story.append(Paragraph(f"<b>Entri #{i}</b>", st["body_bold"]))
        rows = [
            ("Tindakan",        entry.get("action")),
            ("Penangan",        entry.get("handler")),
            ("Nomor Identitas", entry.get("badge_id")),
            ("Lembaga",         entry.get("agency")),
            ("Stempel Waktu",   entry.get("timestamp")),
            ("Catatan",         entry.get("notes")),
            ("Mesin",           f"{_esc(machine.get('hostname', '—'), max_len=128)} / {_esc(machine.get('platform', '—'), max_len=64)}"),
            ("ID Sesi",         machine.get("session_id")),
        ]
        story.append(_kv_table(rows, st))
        story.append(Spacer(1, 4))

    notes = record.get("notes_history", [])
    if notes:
        story += _section("7a — RIWAYAT CATATAN", st)
        for n in notes:
            story.append(Paragraph(
                f"<b>[{_esc(n.get('timestamp', '?'), max_len=64)}]</b>  "
                f"{_esc(n.get('author', '?'))} (Nomor Identitas: {_esc(n.get('badge_id', '?'))})",
                st["body_bold"],
            ))
            story.append(Paragraph(_esc(n.get("note", ""), max_len=_MAX_NOTE), st["body"]))
            story.append(Spacer(1, 3))

    statuses = record.get("status_history", [])
    if statuses:
        story += _section("7b — RIWAYAT STATUS", st)
        for s in statuses:
            story.append(Paragraph(
                f"<b>[{_esc(s.get('timestamp', '?'), max_len=64)}]</b>  "
                f"{_esc(s.get('from_status', '?'))} → {_esc(s.get('to_status', '?'))}",
                st["body_bold"],
            ))
            story.append(Paragraph(f"Alasan: {_esc(s.get('reason', ''))}", st["body"]))
            story.append(Spacer(1, 3))

    return story


def _section_manifest(manifest: list[dict], st: dict) -> list:
    story = _section("8 — MANIFES ARTEFAK", st)
    story.append(Paragraph(
        "Tabel berikut memuat setiap artefak yang terkait dengan record barang bukti ini. "
        "Digest SHA-256 dihitung pada saat PDF ini dibuat. "
        "Verifikasikan setiap digest secara independen untuk memastikan integritas berkas.",
        st["body"],
    ))
    story.append(Spacer(1, 4))
    story.append(_manifest_table(manifest, st))

    story.append(Spacer(1, 6))

    alg_rows = [
        ("Hash Utama",      "SHA-256 (FIPS 180-4) — digunakan untuk seluruh pernyataan integritas"),
        ("Hash Sekunder",   "SHA-512 (FIPS 180-4) — kekuatan tambahan untuk berkas kritis"),
        ("Hash Legacy",     "MD5 — dipertahankan HANYA untuk kompatibilitas perangkat lama; TIDAK tahan kolisi"),
        ("Tanda Tangan",    "RSA-2048 PSS (PKCS#1 v2.1) dengan SHA-256; payload = evidence_id|logged_at|sha256"),
        ("Tanda Tangan PDF","Target PAdES-B-LTA (ETSI EN 319 102-1 / ISO 32000-2); "
                            "subfilter ETSI.CAdES.detached; dengan TSA RFC 3161 + DSS + "
                            "stempel waktu dokumen. Cadangan: B-T atau B jika TSA tidak terjangkau."),
        ("Stempel Waktu",   "RFC 3161 (IETF) / ISO 18014-3; hash TSA mencakup SHA-256 barang bukti"),
        ("HMAC",            "HMAC-SHA-512 pada baris jejak audit memakai kunci persisten per-instalasi"),
    ]
    story += _section("8a — REFERENSI ALGORITMA", st)
    story.append(_kv_table(alg_rows, st, col_pct=(0.25, 0.75)))
    return story


def _section_verification(record: dict, ts_real: bool, st: dict) -> list:
    ev_id = record.get("evidence_id", "N/A")
    sha   = record.get("hashes", {}).get("sha256", "N/A")

    story = _section("9 — PETUNJUK VERIFIKASI UNTUK PENGADILAN / PEMERIKSA", st)

    steps = [
        (
            "Langkah 1 — Verifikasi hash berkas barang bukti asli",
            f"Hitung ulang digest SHA-256 dari berkas barang bukti asli "
            f"dan bandingkan dengan:<br/>"
            f"<font name='Courier' size='8'>{sha}</font><br/>"
            "Adanya perbedaan menandakan berkas telah dimodifikasi sejak dicatat.",
        ),
        (
            "Langkah 2 — Verifikasi lampiran log JSON",
            "Buka lampiran <b>evidence_log.json</b> "
            "(lihat panel attachments pada penampil PDF Anda). "
            "Hitung ulang SHA-256-nya dan bandingkan dengan nilai pada Manifes Artefak (Bagian 8). "
            "Log JSON adalah catatan otoritatif yang dapat dibaca mesin.",
        ),
        (
            "Langkah 3 — Verifikasi tanda tangan digital PAdES",
            "PDF ini menargetkan tanda tangan PAdES-B-LTA (ETSI EN 319 102-1) — yaitu "
            "tanda tangan CAdES detached ditambah stempel waktu TSA RFC 3161, informasi "
            "validasi jangka panjang (kamus DSS berisi rantai sertifikat + data revokasi), "
            "dan stempel waktu dokumen yang menyaksikan informasi LT tersebut. Tingkat "
            "yang benar-benar dicapai dituliskan dalam kamus tanda tangan PDF dan dapat "
            "dibaca oleh perangkat apa pun yang mendukung PAdES.<br/>"
            "Untuk memverifikasi:<br/>"
            "• Adobe Acrobat: buka panel Signatures dan validasi seluruh tanda tangan. "
            "Jangkar kepercayaan (CA Akar pada Bagian 5a) harus terlebih dahulu diimpor "
            "ke trust store Acrobat, atau validasi rantai akan memunculkan peringatan.<br/>"
            "• CLI: <font name='Courier' size='8'>pyhanko sign validate --pretty-print "
            "--trust root_cert.pem &lt;pdf-ini&gt;</font><br/>"
            "• CLI (khusus LTV): <font name='Courier' size='8'>pyhanko sign validate "
            "--validation-context lta --trust root_cert.pem &lt;pdf-ini&gt;</font><br/>"
            "Tanda tangan yang sah membuktikan isi PDF tidak diubah sejak ditandatangani; "
            "rantai LTA yang sah juga membuktikan bahwa tanda tangan dan data revokasinya "
            "dapat dipercaya pada saat penandatanganan, terlepas dari kedaluwarsa "
            "sertifikat di kemudian hari.",
        ),
        (
            "Langkah 4 — Verifikasi tanda tangan record RSA (evidence_logger)",
            f"evidence_logger juga menghasilkan tanda tangan RSA-2048-PSS detached atas:<br/>"
            f"<font name='Courier' size='8'>{ev_id}|&lt;logged_at&gt;|{sha[:16]}...</font><br/>"
            "Kunci publik tersimpan dalam <b>keys/public_key.pem</b> pada sistem asal.",
        ),
        (
            "Langkah 5 — Verifikasi stempel waktu RFC 3161",
            (
                "Token stempel waktu (Base64 pada Bagian 6 dan sebagai lampiran tertanam) "
                "dapat didekode dengan:<br/>"
                "<font name='Courier' size='8'>openssl ts -reply -in token.tsr -text</font><br/>"
                + (
                    "Token ini ASLI, dikeluarkan TSA eksternal. "
                    "Sertifikat dan nomor seri TSA mengonfirmasi waktu pencatatan."
                    if ts_real else
                    "<b>PERINGATAN:</b> Token ini adalah SIMULASI (lokal, tanpa TSA). "
                    "Token ini tidak membawa pengesahan pihak ketiga atas waktu pencatatan."
                )
            ),
        ),
        (
            "Langkah 6 — Verifikasi HMAC jejak audit",
            "Berkas audit_trail.log pada sistem asal memuat tag HMAC-SHA-512 pada setiap "
            "entri. Jalankan:<br/>"
            "<font name='Courier' size='8'>python evidence_logger.py verify-audit</font><br/>"
            "Baris yang dimanipulasi akan dilaporkan.",
        ),
        (
            "Langkah 7 — Jalankan kembali pemeriksaan integritas penuh",
            "Dengan berkas barang bukti asli tersedia, jalankan:<br/>"
            f"<font name='Courier' size='8'>python evidence_logger.py verify {ev_id}_*.json</font><br/>"
            "Perintah ini akan menghitung ulang hash berkas dan memvalidasi ulang tanda tangan RSA.",
        ),
    ]

    for title, body in steps:
        t = Table(
            [[Paragraph(f"<b>{title}</b>", st["body_bold"]),
              Paragraph(body, st["instruction"])]],
            colWidths=[CONTENT_W * 0.30, CONTENT_W * 0.70],
        )
        t.setStyle(TableStyle([
            ("VALIGN",       (0, 0), (-1, -1), "TOP"),
            ("BACKGROUND",   (0, 0), (0, 0),   C_LIGHT),
            ("LEFTPADDING",  (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING",   (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING",(0, 0), (-1, -1), 5),
            ("GRID",         (0, 0), (-1, -1), 0.25, C_SILVER),
        ]))
        story.append(t)
        story.append(Spacer(1, 3))

    return story


def _section_footer_note(st: dict) -> list:
    story = _section("10 — PERNYATAAN HUKUM & INTEGRITAS", st)
    story.append(Paragraph(
        "Laporan ini dibuat secara otomatis oleh Sistem Pencatatan Rantai Penanganan Barang "
        "Bukti Digital (evidence_logger.py, skema v4.0). Seluruh nilai hash, tanda tangan, "
        "dan stempel waktu dihitung atau diperoleh pada saat penerimaan barang bukti, dan "
        "disalin sebagaimana adanya dari record log JSON asli. Dokumen ini ditandatangani "
        "secara digital menggunakan PAdES (ETSI EN 319 102-1) untuk menjamin integritasnya. "
        "Setiap perubahan pada PDF ini setelah ditandatangani akan membatalkan tanda tangan "
        "PAdES dan harus diperlakukan sebagai indikasi manipulasi.",
        st["body"],
    ))
    story.append(Spacer(1, 4))
    story.append(Paragraph(
        "<b>Ringkasan Hubungan Berkas:</b>  "
        "Log JSON (record utama) → Laporan TXT (salinan untuk manusia) → "
        "PDF ini (presentasi pengadilan + tanda tangan PAdES) membentuk rantai "
        "artefak tiga tingkat. Ketiganya berasal dari peristiwa penerimaan yang sama dan "
        "saling merujuk silang melalui ID Barang Bukti serta digest SHA-256 pada Manifes "
        "Artefak (Bagian 8).",
        st["body"],
    ))
    return story


# ══════════════════════════════════════════════════════════════════════════════
# § 6  PAGE DECORATIONS (header / footer via canvas callbacks)
# ══════════════════════════════════════════════════════════════════════════════

class _PageDeco:
    """Canvas callback object injecting running header + footer on every page."""

    def __init__(self, evidence_id: str, case_number: str):
        self.evidence_id = evidence_id
        self.case_number = case_number
        self._page       = 0

    def __call__(self, canvas, doc):
        self._page += 1
        canvas.saveState()
        w, h = A4

        # ── header bar
        canvas.setFillColor(C_NAVY)
        canvas.rect(MARGIN_L, h - MARGIN_T - 14, CONTENT_W, 14, fill=1, stroke=0)
        canvas.setFillColor(C_WHITE)
        canvas.setFont("Helvetica-Bold", 7)
        canvas.drawString(MARGIN_L + 4, h - MARGIN_T - 10,
                          "BARANG BUKTI DIGITAL — LAPORAN RANTAI PENANGANAN")
        canvas.setFont("Helvetica", 7)
        canvas.drawRightString(MARGIN_L + CONTENT_W - 4, h - MARGIN_T - 10,
                               f"EVD: {self.evidence_id}  |  Perkara: {self.case_number}")

        # ── footer rule + text
        y_foot = MARGIN_B - 10
        canvas.setStrokeColor(C_SILVER)
        canvas.setLineWidth(0.5)
        canvas.line(MARGIN_L, y_foot + 12, MARGIN_L + CONTENT_W, y_foot + 12)
        canvas.setFillColor(colors.HexColor("#666666"))
        canvas.setFont("Helvetica", 6.5)
        canvas.drawString(MARGIN_L, y_foot,
                          "RAHASIA — HANYA UNTUK PENGGUNAAN PENGADILAN YANG BERWENANG")
        canvas.drawCentredString(MARGIN_L + CONTENT_W / 2, y_foot,
                                 f"Halaman {self._page}")
        canvas.drawRightString(MARGIN_L + CONTENT_W, y_foot,
                               f"Dibuat: {now_iso()}")
        canvas.restoreState()


# ══════════════════════════════════════════════════════════════════════════════
# § 7  PUBLIC API — build_evidence_report_pdf
# ══════════════════════════════════════════════════════════════════════════════

def build_evidence_report_pdf(
    record: dict,
    *,
    cert_pem:              Optional[bytes]      = None,
    extra_hashes:          Optional[dict]       = None,
    manifest:              Optional[list[dict]] = None,
    ts_real:               Optional[bool]       = None,
    intermediate_cert_pem: Optional[bytes]      = None,
    root_cert_pem:         Optional[bytes]      = None,
    pades_target_level:    str                  = "B",
    tsa_url:               Optional[str]        = None,
    info_entries:          Optional[dict]       = None,
) -> bytes:
    """
    Render all report sections into a PDF byte buffer using reportlab.
    Returns raw PDF bytes — UNSIGNED, no embedded attachments, no XMP
    metadata. The ``/Info`` dict IS populated with forensic identifiers
    (see ``info_entries``), because pyHanko's IncrementalPdfFileWriter
    cannot reliably update the trailer's ``/Info`` after the fact — so
    that step happens here, at render time, instead.

    The orchestrator (pades_evidence_pdf.py) is responsible for:
      - embedding attachments
      - embedding the XMP metadata stream  (evidence_pdf_metadata.py)
      - applying the PAdES signature       (evidence_pades_sign.py)

    Parameters
    ----------
    record                : evidence record dict (from evidence_logger.py)
    cert_pem              : leaf signing cert PEM, used only to render §5a.
                            None is fine — §5a will say so.
    extra_hashes          : {role: {filename, sha256, sha512, size_bytes}}
                            for log / report / evidence / TSA token.
    manifest              : artifact manifest list.
    ts_real               : True if the record's RFC 3161 timestamp is real,
                            False if simulated. If None, inferred from record.
    intermediate_cert_pem : intermediate CA cert PEM (for §5a) — optional.
    root_cert_pem         : root CA cert PEM (for §5a) — optional.
    pades_target_level    : "B" | "B-T" | "B-LT" | "B-LTA" — used to render
                            §5.2's "Target Level" line. Purely cosmetic; the
                            actually-achieved level comes from the signing
                            module's return value, not from this string.
    tsa_url               : TSA endpoint URL — shown in §5.2 if set.
    info_entries          : Pre-computed Document Information dict from
                            ``evidence_pdf_metadata.build_info_dict_entries``.
                            Keys "/Title", "/Author", "/Subject", "/Keywords",
                            "/Creator", "/Producer" are honoured. If None,
                            we fall back to a minimal default so the
                            standalone-CLI ``--log`` mode still produces a
                            usable preview PDF — but the orchestrator should
                            always pass this in.

    Returns
    -------
    Unsigned PDF bytes with a populated /Info dict.
    """
    if extra_hashes is None:
        extra_hashes = {}
    if manifest is None:
        manifest = []
    if ts_real is None:
        ts_real = (record.get("timestamp", {}).get("type") == "RFC3161_REAL")

    # Default Info dict for standalone preview use. Orchestrator always passes
    # the proper forensic entries; this keeps `python pdf/evidence_report_pdf.py
    # --log ...` working without dragging in the metadata module.
    if info_entries is None:
        ev_id  = record.get("evidence_id", "UNKNOWN")
        case_n = record.get("case_info", {}).get("case_number", "N/A")
        info_entries = {
            "/Title":    f"Laporan Barang Bukti — {ev_id}",
            "/Author":   "Sistem Rantai Penanganan Barang Bukti Digital",
            "/Subject":  f"Perkara {case_n}",
            "/Creator":  "evidence_report_pdf.py (pratinjau standalone)",
            "/Producer": "DigitalEvidenceLogger (pratinjau belum ditandatangani)",
            "/Keywords": "forensik, barang bukti, pratinjau",
        }

    buf    = io.BytesIO()
    st     = _styles()
    ev_id  = record.get("evidence_id", "UNKNOWN")
    case_n = record.get("case_info", {}).get("case_number", "N/A")
    deco   = _PageDeco(ev_id, case_n)

    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=MARGIN_L,
        rightMargin=MARGIN_R,
        topMargin=MARGIN_T + 18,   # room for header bar
        bottomMargin=MARGIN_B + 6,
        title    = info_entries.get("/Title",    f"Laporan Barang Bukti — {ev_id}"),
        author   = info_entries.get("/Author",   "Sistem Rantai Penanganan Barang Bukti Digital"),
        subject  = info_entries.get("/Subject",  f"Perkara {case_n}"),
        creator  = info_entries.get("/Creator",  "evidence_report_pdf.py"),
        keywords = info_entries.get("/Keywords", ""),
    )

    story: list = []
    story += _build_cover(record, ts_real, st)
    story += _section_case(record, st)
    story += _section_investigator(record, st)
    story += _section_file(record, st)
    story += _section_hashes(record, extra_hashes, st)
    story += _section_signature(
        record, cert_pem, st,
        intermediate_cert_pem = intermediate_cert_pem,
        root_cert_pem         = root_cert_pem,
        pades_target_level    = pades_target_level,
        tsa_url               = tsa_url,
    )
    story += _section_timestamp(record, st)
    story += _section_chain_of_custody(record, st)
    story += _section_manifest(manifest, st)
    story += _section_verification(record, ts_real, st)
    story += _section_footer_note(st)

    # canvasmaker lets us override /Producer in the PDF's Info dict.
    # ReportLab's default ("ReportLab PDF Library - <ver>") wins otherwise.
    _producer = info_entries.get("/Producer", "DigitalEvidenceLogger")
    doc.build(
        story,
        onFirstPage = deco,
        onLaterPages = deco,
        canvasmaker = _make_forensic_canvas(_producer),
    )
    buf.seek(0)
    return buf.read()


# Backwards-compatible private alias for internal callers that used the old name.
_build_pdf_content = build_evidence_report_pdf


# ══════════════════════════════════════════════════════════════════════════════
# § 8  CLI ENTRY POINT  (render an unsigned draft for review)
# ══════════════════════════════════════════════════════════════════════════════

def _cli() -> None:
    import argparse
    import json
    import sys

    parser = argparse.ArgumentParser(
        description="Render an UNSIGNED evidence report PDF from a JSON log "
                    "(no PAdES signature, no attachments, no XMP/Info metadata).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
        This is the report-rendering half of the pipeline only. The result is
        useful for previewing layout, debugging styles, or feeding into the
        metadata/signing modules manually.

        For the full court-ready PDF (signed + metadata + attachments) use:
            python pades_evidence_pdf.py --log <...>
        """),
    )
    parser.add_argument("--log", required=True, help="Path to JSON evidence log")
    parser.add_argument("--out", default=None,   help="Output PDF path "
                        "(default: <log stem>_report_unsigned.pdf in same dir)")
    args = parser.parse_args()

    log_path = Path(args.log)
    if not log_path.exists():
        sys.exit(f"[ERROR] Log file not found: {log_path}")
    with open(log_path, "r", encoding="utf-8") as fh:
        record = json.load(fh)

    out_path = (
        Path(args.out) if args.out
        else log_path.parent / (log_path.stem + "_report_unsigned.pdf")
    )

    # Build a minimal manifest reflecting the record itself — purely for §8.
    manifest = [{
        "role":     "Berkas Barang Bukti (asli)",
        "filename": (record.get("file") or {}).get("name", "N/A"),
        "size":     f"{(record.get('file') or {}).get('size_bytes', 0):,} bytes",
        "sha256":   (record.get("hashes") or {}).get("sha256", "N/A"),
        "embedded": False,
        "relation": "subjek utama",
    }]

    pdf_bytes = build_evidence_report_pdf(record, manifest=manifest)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(pdf_bytes)
    print(f"[report] Wrote unsigned report: {out_path}  ({fmt_size(len(pdf_bytes))})")


if __name__ == "__main__":
    _cli()
