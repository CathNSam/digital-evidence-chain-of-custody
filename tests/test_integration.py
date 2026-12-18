"""
Integration test: exercise the patched evidence_logger.py's reliability hooks
without going through main() or PIN auth.

Verifies:
  1. _run_reliability_analysis appends to record["reliability_reports"]
     and writes the JSON back to disk.
  2. The audit trail picks up a RELIABILITY_ANALYZED line.
  3. export_human_readable now includes the reliability section.
  4. The analyzer surfaces the right findings on a deliberately weak record.
"""

import datetime
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

# Make the project root importable so `evidence_logger`, `pdf`, and `core` all
# resolve regardless of where this test is invoked from.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

# Use a per-test BASE_DIR by chdir'ing into a temp dir BEFORE importing the
# logger — the logger computes its paths from __file__'s parent. So instead
# we'll re-point a few module-level paths after import.

import evidence_logger as el


def _utc(dt):
    return dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def main():
    work = Path(tempfile.mkdtemp(prefix="evd-rel-it-"))
    print(f"Using sandbox: {work}")

    # Point the module's paths at the sandbox.
    el.BASE_DIR       = work
    el.LOG_DIR        = work / "evidence_logs"
    el.KEY_DIR        = work / "keys"
    el.CASES_DIR      = work / "cases"
    el.DB_FILE        = work / "evidence_registry.json"
    el.DB_MAC_FILE    = work / "evidence_registry.json.mac"
    el.CONFIG_FILE    = work / "config.json"
    el.AUDIT_FILE     = work / "audit_trail.log"
    el.SEC_LOG        = work / "security_events.log"
    el.APP_LOG        = work / "app.log"
    el.HMAC_KEY_FILE  = el.KEY_DIR / "audit_hmac.key"
    el.LOG_DIR.mkdir(parents=True, exist_ok=True)
    el.KEY_DIR.mkdir(parents=True, exist_ok=True)

    now = datetime.datetime.now(datetime.timezone.utc)
    eid = "EVD-INTEGRATION-1"

    # Build a record that should fire findings:
    #   - simulated TSA (PROV-001 MEDIUM)
    #   - no witness (CORR-001 MEDIUM)
    #   - EXIF date in the future (CONS-002 HIGH)
    #   - placeholder badge (TRUST-001 MEDIUM)
    record = {
        "schema_version": "8.0",
        "evidence_id":    eid,
        "logged_at":      _utc(now),
        "status":         "ACTIVE",
        "case_info":      {"case_number":    "CASE-IT-001",
                           "case_name":      "Integration Test",
                           "court_agency":   "Test Bench",
                           "classification": "RESTRICTED"},
        "investigator":   {"name": "Det. Test", "badge_id": "TEST",
                           "agency": "City PD", "rank_title": "Det."},
        "witness":        None,
        "collection":     {"collection_location": "Lab",
                           "notes": "Captured for integration test."},
        "file":           {"name": "x.jpg", "type": ".jpg",
                           "size_bytes": 1234,
                           "original_path": str(work / "x.jpg")},
        "hashes":         {"sha256":     "deadbeef" * 8,
                           "sha512":     "cafebabe" * 16,
                           "md5":        "ab" * 16,
                           "size_bytes": 1234},
        "auto_scan": {
            "collection_datetime_utc": _utc(now),
            "collection_machine": "test-machine",
            "file_system": {
                "fs_created":  _utc(now - datetime.timedelta(minutes=30)),
                "fs_modified": _utc(now - datetime.timedelta(minutes=30)),
                "fs_accessed": _utc(now),
            },
            "image_exif": {
                "scan_status":    "OK",
                "camera_make":    "Canon",
                "camera_model":   "EOS",
                "date_taken":     (now + datetime.timedelta(days=10)).strftime(
                                    "%Y:%m:%d %H:%M:%S"),  # future!
                "raw_exif_count": 40,
                "image_width":    1920,
                "image_height":   1080,
            },
        },
        "signature":           "ZmFrZS1zaWctYmFzZTY0",
        "signature_algorithm": "Ed25519",
        "timestamp": {
            "type":            "RFC3161_SIMULATED",
            "status":          "SIMULATED",
            "legally_trusted": False,
            "trust_note":      "Simulated for integration test.",
            "timestamp":       _utc(now),
        },
        "chain_of_custody": [{
            "timestamp": _utc(now),
            "action":    "INITIAL_INTAKE",
            "handler":   "Det. Test",
            "badge_id":  "TEST",
            "agency":    "City PD",
            "notes":     "Test intake.",
            "machine":   {"hostname": "test", "platform": "Linux"},
        }],
        "status_history":   [],
        "notes_history":    [],
        "integrity_checks": [],
    }

    db = {
        "evidence": {
            eid: {
                "file_name":    "x.jpg",
                "sha256":       record["hashes"]["sha256"],
                "logged_at":    record["logged_at"],
                "investigator": "Det. Test",
                "case_number":  "CASE-IT-001",
                "status":       "ACTIVE",
            },
        },
        "hashes": {record["hashes"]["sha256"]: eid},
    }

    log_file = el.LOG_DIR / f"{eid}_x.json"
    txt_file = el.LOG_DIR / f"{eid}_x_report.txt"
    log_file.write_text(json.dumps(record, indent=2))

    # Pre-seed an audit line so CORR-100 doesn't fire (we want to test the
    # *positive* path where the audit attests the record).
    el.audit("EVIDENCE_LOGGED",
             f"{eid} | x.jpg | SHA256:deadbeefdeadbeef | "
             f"Case:CASE-IT-001 | By:Det. Test")

    # ── Run reliability analysis ──
    report = el._run_reliability_analysis(
        record, db, persist=True, log_path=log_file, quiet=True,
    )
    assert report is not None, "Engine should return a report"
    print(f"  score={report.score} confidence={report.confidence} "
          f"findings={len(report.findings)}")

    codes = {f.code for f in report.findings}
    print(f"  codes: {sorted(codes)}")
    assert "PROV-001"  in codes
    assert "CORR-001"  in codes
    assert "CONS-002"  in codes
    assert "TRUST-001" in codes

    # ── Confirm persistence ──
    saved = json.loads(log_file.read_text())
    assert "reliability_reports" in saved
    assert len(saved["reliability_reports"]) == 1
    assert saved["reliability_reports"][0]["score"] == report.score
    print(f"  persisted to {log_file.name}: "
          f"{len(saved['reliability_reports'])} report(s)")

    # ── Confirm audit attestation ──
    audit_lines = el.AUDIT_FILE.read_text().splitlines()
    rel_lines = [l for l in audit_lines if "RELIABILITY_ANALYZED" in l]
    assert len(rel_lines) == 1, f"expected 1 RELIABILITY_ANALYZED line, got {len(rel_lines)}"
    assert eid in rel_lines[0]
    assert "HMAC-SHA512:" in rel_lines[0]
    print(f"  audit-trail attestation: 1 RELIABILITY_ANALYZED line, HMAC present")

    # ── Confirm txt report has the reliability section ──
    el.export_human_readable(saved, str(txt_file))
    txt = txt_file.read_text()
    assert "RELIABILITY ANALYSIS" in txt
    assert str(report.score) in txt
    assert "PROV-001" in txt
    print(f"  txt report includes reliability section: {len(txt)} chars")

    # ── Run a second analysis — reports should accumulate (append-only) ──
    report2 = el._run_reliability_analysis(
        saved, db, persist=True, log_path=log_file, quiet=True,
    )
    saved2 = json.loads(log_file.read_text())
    assert len(saved2["reliability_reports"]) == 2
    print(f"  second analysis appended: "
          f"{len(saved2['reliability_reports'])} report(s) in record")

    audit_lines = el.AUDIT_FILE.read_text().splitlines()
    rel_lines = [l for l in audit_lines if "RELIABILITY_ANALYZED" in l]
    assert len(rel_lines) == 2

    # Verify each line's HMAC against the chain
    ok, fail, _ = el.verify_audit_trail(quiet=True)
    assert fail == 0, f"audit trail integrity failed: {fail} lines bad"
    print(f"  audit-trail HMAC chain valid: {ok} ok / {fail} fail")

    # Cleanup
    shutil.rmtree(work)
    print("\nIntegration test PASSED.")


if __name__ == "__main__":
    main()