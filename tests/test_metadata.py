"""
Smoke test for the metadata helpers in pdf.evidence_pdf_metadata.

Exercises only the pure-Python helpers (no pyHanko writer needed) so we can
verify XML well-formedness, escaping, missing-field tolerance, and the Info
dict shape without spinning up the full PDF pipeline.

Run from the project root:  python3 tests/test_metadata.py
"""

import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

# Make the project root importable so `pdf` resolves whether this test is
# invoked as `python tests/test_metadata.py` or `python -m tests.test_metadata`.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

# Clean module-level imports — the helpers are part of the public surface
# of pdf.evidence_pdf_metadata, so no source-exec hackery is needed.
from pdf.evidence_pdf_metadata import (
    pdf_date_string,
    xml_escape,
    build_info_dict_entries,
    build_xmp_packet,
    EVD_XMP_NAMESPACE,
)


def main():
    # ── 1. pdf_date_string ────────────────────────────────────────────────────
    dt = datetime(2026, 5, 4, 14, 30, 0, tzinfo=timezone.utc)
    assert pdf_date_string(dt) == "D:20260504143000+00'00'", pdf_date_string(dt)
    naive = datetime(2026, 5, 4, 14, 30, 0)
    assert pdf_date_string(naive) == "D:20260504143000+00'00'"
    print("[ok] pdf_date_string")

    # ── 2. xml_escape ─────────────────────────────────────────────────────────
    assert xml_escape("hello") == "hello"
    assert xml_escape("<script>alert(1)</script>") == "&lt;script&gt;alert(1)&lt;/script&gt;"
    assert xml_escape('he said "hi" & \'bye\'') == "he said &quot;hi&quot; &amp; &#x27;bye&#x27;"
    # Strip illegal XML 1.0 control chars but keep tab/lf/cr
    assert xml_escape("a\x00b\x01c\td") == "abc\td"
    # Length cap
    assert xml_escape("A" * 1000, max_len=10).endswith("…")
    assert len(xml_escape("A" * 1000, max_len=10)) == 11   # 10 chars + ellipsis
    assert xml_escape(None) == ""
    assert xml_escape(42) == "42"
    print("[ok] xml_escape")

    # ── 3. build_info_dict_entries — full record ──────────────────────────────
    rec_full = {
        "evidence_id": "EVD-ABC123",
        "case_info": {
            "case_number": "2026-CR-001",
            "case_name":   "State v. Doe",
            "classification": "RESTRICTED",
        },
        "investigator": {
            "name":   "Det. Jane Smith",
            "agency": "City PD",
        },
        "file": {"name": "photo.jpg"},
        "hashes": {"sha256": "deadbeef" * 8},
        "signature_algorithm": "Ed25519 (payload: ...)",
    }
    info = build_info_dict_entries(rec_full, dt)
    for required in ("/Title", "/Author", "/Subject", "/Keywords",
                     "/Creator", "/Producer", "/CreationDate", "/ModDate"):
        assert required in info, f"missing {required}"
        assert isinstance(info[required], str)
    assert "EVD-ABC123" in info["/Title"]
    assert "2026-CR-001" in info["/Title"]
    assert "Det. Jane Smith" in info["/Author"]
    assert "City PD" in info["/Author"]
    assert "RESTRICTED" in info["/Subject"]
    # Keyword prefix is Indonesian ("perkara:" = case), matching the localized
    # PDF metadata. (Was "case:" before the Bahasa Indonesia translation.)
    assert "perkara:2026-CR-001" in info["/Keywords"]
    assert info["/CreationDate"].startswith("D:")
    print("[ok] build_info_dict_entries (full)")

    # ── 4. build_info_dict_entries — sparse record ────────────────────────────
    rec_sparse = {"evidence_id": "EVD-X"}
    info2 = build_info_dict_entries(rec_sparse, dt)
    assert "EVD-X" in info2["/Title"]
    # Localized default author when no investigator is present.
    assert info2["/Author"] == "Sistem Barang Bukti Digital"
    print("[ok] build_info_dict_entries (sparse)")

    # ── 5. build_xmp_packet — full record produces valid XML ──────────────────
    rec_full["status"] = "ACTIVE"
    rec_full["schema_version"] = "8.0"
    rec_full["chain_of_custody"] = [{"action": "INITIAL_INTAKE"}]
    rec_full["timestamp"] = {
        "status": "VERIFIED", "type": "RFC3161_REAL",
        "tsa_url": "http://timestamp.digicert.com",
        "legally_trusted": True,
    }
    rec_full["collection"] = {
        "collection_method": "Direct",
        "collection_location": "Crime Scene 1",
    }
    rec_full["logged_at"] = "2026-05-04T14:30:00Z"
    xmp = build_xmp_packet(rec_full, dt, "B-LTA")
    assert isinstance(xmp, bytes)
    assert xmp.startswith(b"<?xpacket begin=")
    assert xmp.rstrip().endswith(b'<?xpacket end="w"?>')
    # Strip xpacket processing instructions (not strictly XML); parse the rest
    inner_start = xmp.index(b"<x:xmpmeta")
    inner_end   = xmp.index(b"</x:xmpmeta>") + len(b"</x:xmpmeta>")
    inner = xmp[inner_start:inner_end]
    root = ET.fromstring(inner)
    assert root.tag.endswith("xmpmeta"), root.tag
    # Find the evd:evidenceId element using the module's published namespace
    ns_evd = EVD_XMP_NAMESPACE
    eid = root.find(f".//{{{ns_evd}}}evidenceId")
    assert eid is not None and eid.text == "EVD-ABC123"
    pades_lvl = root.find(f".//{{{ns_evd}}}padesTargetLevel")
    assert pades_lvl is not None and pades_lvl.text == "B-LTA"
    trusted = root.find(f".//{{{ns_evd}}}legallyTrusted")
    assert trusted is not None and trusted.text == "true"
    print("[ok] build_xmp_packet — well-formed XML, evd: namespace populated")

    # ── 6. XML injection from a hostile case name is escaped ──────────────────
    rec_evil = dict(rec_full)
    rec_evil["case_info"] = dict(rec_full["case_info"])
    rec_evil["case_info"]["case_name"] = "</dc:title><evil/><dc:title>"
    xmp_evil = build_xmp_packet(rec_evil, dt, "B")
    inner = xmp_evil[xmp_evil.index(b"<x:xmpmeta"):xmp_evil.index(b"</x:xmpmeta>") + 12]
    # Must still parse — escaping prevents the injection from breaking structure
    root_evil = ET.fromstring(inner)
    # And the literal "<evil/>" must NOT be a child of dc:description (or anything)
    assert root_evil.find(".//evil") is None
    print("[ok] XML injection in case name is neutralized")

    # ── 7. Sparse record with empty fields produces clean XMP ─────────────────
    rec_min = {"evidence_id": "EVD-MIN"}
    xmp_min = build_xmp_packet(rec_min, dt, "B")
    inner = xmp_min[xmp_min.index(b"<x:xmpmeta"):xmp_min.index(b"</x:xmpmeta>") + 12]
    root_min = ET.fromstring(inner)
    # Empty optional fields should be omitted, not emitted as empty elements
    case_num_el = root_min.find(f".//{{{ns_evd}}}caseNumber")
    assert case_num_el is None, "empty caseNumber should be omitted"
    eid_el = root_min.find(f".//{{{ns_evd}}}evidenceId")
    assert eid_el is not None and eid_el.text == "EVD-MIN"
    print("[ok] sparse record produces clean XMP (empty fields omitted)")

    # ── 8. Control chars in a value are stripped, not escape-encoded ──────────
    rec_ctrl = dict(rec_full)
    rec_ctrl["evidence_id"] = "EVD-\x00BAD\x01"
    xmp_c = build_xmp_packet(rec_ctrl, dt, "B")
    inner = xmp_c[xmp_c.index(b"<x:xmpmeta"):xmp_c.index(b"</x:xmpmeta>") + 12]
    root_c = ET.fromstring(inner)
    eid_c = root_c.find(f".//{{{ns_evd}}}evidenceId")
    assert eid_c is not None
    assert "\x00" not in eid_c.text
    assert eid_c.text == "EVD-BAD"
    print("[ok] control chars stripped from values")

    # ── 9. Regression: forensic /Info dict actually lands in the final PDF ──
    # This catches the v7/v8 silent-no-op bug where apply_pdf_metadata would
    # call writer.trailer["/Info"] = info_ref, the call would appear to
    # succeed (returning the expected summary dict), but pyHanko's
    # IncrementalPdfFileWriter would silently drop the trailer mutation on
    # serialisation — leaving every signed PDF carrying ReportLab's defaults.
    #
    # We test the END-TO-END path (generate_pades_pdf → signed PDF → pypdf
    # readback) rather than apply_pdf_metadata in isolation, because the
    # bug only manifests after the incremental-write + signature pass.
    import hashlib, json, tempfile
    from pathlib import Path
    try:
        import pypdf
        from pdf import generate_pades_pdf
    except ImportError as e:
        print(f"[skip] end-to-end /Info regression test: missing dep ({e})")
    else:
        sandbox = Path(tempfile.mkdtemp(prefix="evd-info-regression-"))
        ev = sandbox / "photo.jpg"
        ev.write_bytes(b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01" + b"TEST" * 200)

        record_e2e = {
            "evidence_id": "EVD-INFO-TEST-001",
            "schema_version": "7.0", "status": "ACTIVE",
            "logged_at": "2026-05-23T10:00:00Z",
            "case_info": {"case_number": "2026-INFO-TEST",
                          "case_name": "Info Regression",
                          "classification": "INTERNAL"},
            "investigator": {"name": "Det. RegressionTest",
                             "agency": "Test Lab"},
            "file": {"name": "photo.jpg",
                     "original_path": str(ev),
                     "size_bytes": ev.stat().st_size},
            "hashes": {
                "sha256": hashlib.sha256(ev.read_bytes()).hexdigest(),
                "sha1":   hashlib.sha1(ev.read_bytes()).hexdigest(),
                "sha512": hashlib.sha512(ev.read_bytes()).hexdigest(),
                "md5":    hashlib.md5(ev.read_bytes()).hexdigest()},
            "timestamp": {"status": "PENDING", "type": "NONE",
                          "legally_trusted": False},
            "chain_of_custody": [{"action": "INITIAL_INTAKE",
                                  "timestamp": "2026-05-23T10:00:00Z"}],
            "collection": {"collection_method": "Direct",
                           "collection_location": "Test Lab"}}
        log = sandbox / "EVD-INFO-TEST-001.json"
        log.write_text(json.dumps(record_e2e))

        out = generate_pades_pdf(
            record=record_e2e, json_log_path=log, evidence_file_path=ev,
            output_path=sandbox / "out.pdf",
            tsa_url=None, use_demo_ca=True, ca_dir=sandbox / "ca")
        info = pypdf.PdfReader(str(out)).metadata

        assert "EVD-INFO-TEST-001" in info["/Title"],  f"/Title regression: {info['/Title']!r}"
        assert "Det. RegressionTest" in info["/Author"], f"/Author regression: {info['/Author']!r}"
        assert "Info Regression"   in info["/Subject"], f"/Subject regression: {info['/Subject']!r}"
        assert "EVD-INFO-TEST-001" in info["/Keywords"], f"/Keywords regression: {info['/Keywords']!r}"
        assert "evidence_logger"   in info["/Creator"], f"/Creator regression: {info['/Creator']!r}"
        # Compare against the live PDF_PRODUCER constant rather than hard-coding
        # a version — keeps the test tracking future version bumps automatically.
        from pdf.evidence_pdf_metadata import PDF_PRODUCER
        assert PDF_PRODUCER in info["/Producer"], f"/Producer regression: {info['/Producer']!r}"
        # And the OLD reportlab strings must NOT appear — that was the bug signature
        assert "v4.0"              not in info["/Author"],  "v7/v8 regression: stale v4.0 in /Author"
        assert "evidence_report_pdf.py" != info["/Creator"], "v7/v8 regression: rendering-stage Creator leaked"
        print("[ok] end-to-end /Info dict — all 6 forensic fields land in signed PDF")

    print("\nAll metadata helper smoke tests passed.")


if __name__ == "__main__":
    main()
