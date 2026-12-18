"""
Smoke tests for evidence_reliability.py — verifies the three example cases
from the design spec actually produce the expected findings and score ranges.
"""

import sys
import datetime
import tempfile
from pathlib import Path

# Make the project root importable so `core` (and any siblings) resolve.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from core import evidence_reliability as er


def _utc(dt):
    """Format a datetime as ISO 8601 with trailing Z."""
    return dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _base_record(eid="EVD-TEST-0001", logged_at=None):
    """A well-formed record with no reliability issues — used as a baseline."""
    if logged_at is None:
        logged_at = datetime.datetime.now(datetime.timezone.utc)
    return {
        "schema_version": "8.0",
        "evidence_id":    eid,
        "logged_at":      _utc(logged_at),
        "status":         "ACTIVE",
        "case_info": {
            "case_number":     "CASE-2025-0042",
            "classification": "RESTRICTED",
        },
        "investigator": {
            "name":     "Detective Alice Murray",
            "badge_id": "BADGE-4471",
            "agency":   "City PD",
            "rank_title": "Detective",
        },
        "witness": {
            "name":     "Sgt. Bob Chen",
            "badge_id": "BADGE-2103",
        },
        "collection": {
            "collection_location": "Suspect residence, 14 Oak St",
            "notes":               "Recovered from desktop computer.",
        },
        "file": {
            "name":          "photo.jpg",
            "type":          ".jpg",
            "size_bytes":    1024000,
            "original_path": "/tmp/photo.jpg",
        },
        "hashes": {"sha256": "a" * 64, "md5": "b" * 32},
        "auto_scan": {
            "collection_datetime_utc": _utc(logged_at),
            "collection_machine":      "forensics-01",
            "file_system": {
                "fs_created":  _utc(logged_at - datetime.timedelta(minutes=10)),
                "fs_modified": _utc(logged_at - datetime.timedelta(minutes=10)),
                "fs_accessed": _utc(logged_at),
            },
            "image_exif": {
                "scan_status":    "OK",
                "camera_make":    "Canon",
                "camera_model":   "EOS R5",
                "date_taken":     "2025:05:01 14:30:22",
                "software":       "Canon Digital Photo Pro",
                "raw_exif_count": 42,
                "image_width":    6720,
                "image_height":   4480,
            },
        },
        "signature":           "ZmFrZS1zaWctYmFzZTY0",
        "signature_algorithm": "Ed25519",
        "timestamp": {
            "type":            "RFC3161_REAL",
            "status":          "VERIFIED",
            "legally_trusted": True,
            "tsa_url":         "http://timestamp.digicert.com",
            "trust_note":      "RFC 3161 token issued by digicert",
            "timestamp":       _utc(logged_at),
        },
        "chain_of_custody": [
            {
                "timestamp": _utc(logged_at),
                "action":    "INITIAL_INTAKE",
                "handler":   "Detective Alice Murray",
                "badge_id":  "BADGE-4471",
                "agency":    "City PD",
                "notes":     "Evidence logged at intake.",
                "machine":   {"hostname": "forensics-01", "platform": "Linux"},
            },
        ],
        "status_history":     [],
        "notes_history":      [],
        "integrity_checks":   [],
        "reliability_reports": [],
    }


def _base_db(record):
    """Registry matching the record."""
    return {
        "evidence": {
            record["evidence_id"]: {
                "file_name":    record["file"]["name"],
                "sha256":       record["hashes"]["sha256"],
                "logged_at":    record["chain_of_custody"][0]["timestamp"],
                "investigator": record["chain_of_custody"][0]["handler"],
                "case_number":  record["case_info"]["case_number"],
                "status":       record.get("status", "ACTIVE"),
            },
        },
        "hashes": {record["hashes"]["sha256"]: record["evidence_id"]},
    }


def _write_audit_for(eid, logged_at_iso, tmpdir, missing=False, time_drift=False):
    """Build a minimal audit_trail.log that contains an EVIDENCE_LOGGED line."""
    path = tmpdir / "audit_trail.log"
    if missing:
        path.write_text("")  # empty file
        return path
    if time_drift:
        # Audit timestamp differs from logged_at by ~10 minutes
        audit_dt = (_parse(logged_at_iso) + datetime.timedelta(minutes=10))
        audit_ts = _utc(audit_dt)
    else:
        audit_ts = logged_at_iso
    line = (f"{audit_ts} | SYSTEM | EVIDENCE_LOGGED | {eid} | photo.jpg | "
            f"SHA256:aaaaaaaaaaaaaaaa… | Case:CASE-2025-0042 | "
            f"By:Detective Alice Murray | SID:fake-session | "
            f"HMAC-SHA512:0123456789abcdef\n")
    path.write_text(line)
    return path


def _parse(s):
    s = s.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    return datetime.datetime.fromisoformat(s)


# ──────────────────────────────────────────────────────────────────────────────
# Baseline: a clean record should score very high.
# ──────────────────────────────────────────────────────────────────────────────
def test_clean_record_scores_high():
    rec = _base_record()
    db  = _base_db(rec)
    with tempfile.TemporaryDirectory() as td:
        af = _write_audit_for(rec["evidence_id"], rec["logged_at"], Path(td))
        rep = er.analyze_record(rec, db=db, audit_file=af)
    print(f"  baseline       : score={rep.score} confidence={rep.confidence} "
          f"findings={len(rep.findings)}")
    assert rep.score >= 90, f"clean record should score ≥90, got {rep.score}"
    assert rep.confidence == "High"
    assert not any(f.severity in (er.Severity.CRITICAL, er.Severity.HIGH)
                   for f in rep.findings)


# ──────────────────────────────────────────────────────────────────────────────
# Case 1 (from spec): EXIF date edited to be after ingestion + clearly later
# than filesystem creation. Engine should fire CONS-002 and CONS-003 (HIGH).
# ──────────────────────────────────────────────────────────────────────────────
def test_case1_exif_manipulation():
    now = datetime.datetime.now(datetime.timezone.utc)
    rec = _base_record(logged_at=now)
    # Attacker bumps EXIF DateTimeOriginal to a year in the future
    future = now + datetime.timedelta(days=365 + 30)   # > 1y → also CONS-005
    rec["auto_scan"]["image_exif"]["date_taken"] = future.strftime("%Y:%m:%d %H:%M:%S")
    db = _base_db(rec)
    with tempfile.TemporaryDirectory() as td:
        af = _write_audit_for(rec["evidence_id"], rec["logged_at"], Path(td))
        rep = er.analyze_record(rec, db=db, audit_file=af)
    codes = {f.code for f in rep.findings}
    print(f"  case1 (EXIF)   : score={rep.score} confidence={rep.confidence} "
          f"codes={sorted(codes)}")
    assert "CONS-002" in codes, "should detect EXIF date after ingestion"
    assert rep.score < 90


# ──────────────────────────────────────────────────────────────────────────────
# Case 2 (from spec): Insider tampering — registry hash != record hash.
# Engine should fire CUST-010 (CRITICAL).
# ──────────────────────────────────────────────────────────────────────────────
def test_case2_silent_replacement():
    rec = _base_record()
    db  = _base_db(rec)
    # Attacker swapped the JSON: record's hash field was rewritten, but
    # the registry still holds the original hash.
    rec["hashes"]["sha256"] = "f" * 64
    with tempfile.TemporaryDirectory() as td:
        af = _write_audit_for(rec["evidence_id"], rec["logged_at"], Path(td))
        rep = er.analyze_record(rec, db=db, audit_file=af)
    codes = {f.code for f in rep.findings}
    print(f"  case2 (silent) : score={rep.score} confidence={rep.confidence} "
          f"codes={sorted(codes)}")
    assert "CUST-010" in codes, "should detect registry/record hash mismatch"
    assert rep.score < 70


# ──────────────────────────────────────────────────────────────────────────────
# Case 2b: Audit trail has no EVIDENCE_LOGGED line for this record.
# Record exists but its ingestion was never HMAC-attested → CORR-100 HIGH.
# ──────────────────────────────────────────────────────────────────────────────
def test_case2b_audit_silence():
    rec = _base_record()
    db  = _base_db(rec)
    with tempfile.TemporaryDirectory() as td:
        af = _write_audit_for(rec["evidence_id"], rec["logged_at"], Path(td),
                              missing=True)
        rep = er.analyze_record(rec, db=db, audit_file=af)
    codes = {f.code for f in rep.findings}
    print(f"  case2b (audit) : score={rep.score} confidence={rep.confidence} "
          f"codes={sorted(codes)}")
    assert "CORR-100" in codes, "should detect missing audit attestation"


# ──────────────────────────────────────────────────────────────────────────────
# Case 3 (from spec): weak evidentiary reliability —
#   no trusted timestamp, no witness, placeholder collection notes, duplicate file.
# Engine should land in the Low / Very Low band.
# ──────────────────────────────────────────────────────────────────────────────
def test_case3_weak_record():
    rec = _base_record()
    rec["timestamp"] = {
        "type":            "RFC3161_SIMULATED",
        "status":          "SIMULATED",
        "legally_trusted": False,
        "trust_note":      "LOCAL SIMULATION — NOT A LEGALLY TRUSTED TIMESTAMP",
    }
    rec["witness"] = None
    rec["collection"]["notes"] = ""
    rec["collection"]["collection_location"] = "n/a"
    rec["investigator"]["badge_id"] = "TEST"
    rec["auto_scan"]["image_exif"]["raw_exif_count"] = 2   # ANOM-003
    db = _base_db(rec)
    # Add a duplicate hash entry under a different evidence ID
    db["evidence"]["EVD-OTHER-0099"] = dict(db["evidence"][rec["evidence_id"]])
    # Simulate the global hash index pointing at the OTHER id first.
    # ANOM-020 needs hashes_idx[sha] != record evidence_id.
    db["hashes"][rec["hashes"]["sha256"]] = "EVD-OTHER-0099"
    with tempfile.TemporaryDirectory() as td:
        af = _write_audit_for(rec["evidence_id"], rec["logged_at"], Path(td))
        rep = er.analyze_record(rec, db=db, audit_file=af)
    codes = {f.code for f in rep.findings}
    print(f"  case3 (weak)   : score={rep.score} confidence={rep.confidence} "
          f"codes={sorted(codes)}")
    assert "PROV-001"  in codes
    assert "CORR-001"  in codes   # no witness
    assert "TRUST-001" in codes   # placeholder badge
    assert "TRUST-002" in codes   # empty notes
    assert "ANOM-020"  in codes   # duplicate hash
    assert rep.score < 60, f"weak record should score <60, got {rep.score}"
    assert rep.confidence in ("Low", "Very Low")


# ──────────────────────────────────────────────────────────────────────────────
# Custody continuity: out-of-order timestamps should fire CUST-002.
# ──────────────────────────────────────────────────────────────────────────────
def test_custody_out_of_order():
    rec = _base_record()
    now = datetime.datetime.now(datetime.timezone.utc)
    rec["chain_of_custody"].append({
        "timestamp": _utc(now - datetime.timedelta(days=1)),   # BEFORE intake
        "action":    "TRANSFERRED",
        "handler":   "Officer Diaz",
        "badge_id":  "BADGE-9001",
        "agency":    "City PD",
        "notes":     "Transfer to lab.",
        "machine":   {"hostname": "lab-01", "platform": "Linux"},
    })
    with tempfile.TemporaryDirectory() as td:
        af = _write_audit_for(rec["evidence_id"], rec["logged_at"], Path(td))
        rep = er.analyze_record(rec, db=_base_db(rec), audit_file=af)
    codes = {f.code for f in rep.findings}
    print(f"  custody order  : score={rep.score} codes={sorted(codes)}")
    assert "CUST-002" in codes


# ──────────────────────────────────────────────────────────────────────────────
# SEALED but custody entry added after seal → CUST-005 CRITICAL.
# ──────────────────────────────────────────────────────────────────────────────
def test_sealed_then_touched():
    rec = _base_record()
    now = datetime.datetime.now(datetime.timezone.utc)
    rec["status"] = "SEALED"
    rec["status_history"] = [{
        "timestamp":   _utc(now - datetime.timedelta(days=2)),
        "from_status": "ACTIVE",
        "to_status":   "SEALED",
        "reason":      "Case closed.",
    }]
    rec["chain_of_custody"].append({
        "timestamp": _utc(now),
        "action":    "TRANSFERRED",
        "handler":   "Officer Diaz",
        "badge_id":  "BADGE-9001",
        "agency":    "City PD",
        "notes":     "Unauthorized re-handling.",
        "machine":   {"hostname": "lab-01", "platform": "Linux"},
    })
    with tempfile.TemporaryDirectory() as td:
        af = _write_audit_for(rec["evidence_id"], rec["logged_at"], Path(td))
        rep = er.analyze_record(rec, db=_base_db(rec), audit_file=af)
    codes = {f.code for f in rep.findings}
    print(f"  sealed-touched : score={rep.score} codes={sorted(codes)}")
    assert "CUST-005" in codes


# ──────────────────────────────────────────────────────────────────────────────
# JSON serialization round-trip — the report must be storable in the record.
# ──────────────────────────────────────────────────────────────────────────────
def test_report_json_roundtrip():
    import json
    rec = _base_record()
    rep = er.analyze_record(rec, db=_base_db(rec))
    d = rep.to_dict()
    s = json.dumps(d)
    back = json.loads(s)
    assert back["score"] == rep.score
    assert back["confidence"] == rep.confidence
    assert len(back["findings"]) == len(rep.findings)
    print(f"  json roundtrip : OK ({len(s)} bytes)")


# ──────────────────────────────────────────────────────────────────────────────
# Text formatter doesn't crash and produces non-empty output.
# ──────────────────────────────────────────────────────────────────────────────
def test_text_formatter():
    rec = _base_record()
    rec["witness"] = None
    rec["timestamp"]["legally_trusted"] = False
    rec["timestamp"]["status"] = "SIMULATED"
    rep = er.analyze_record(rec, db=_base_db(rec))
    txt = er.format_report_text(rep)
    assert "EVIDENCE RELIABILITY ANALYSIS" in txt
    assert str(rep.score) in txt
    assert "PROV-001" in txt
    print(f"  text formatter : OK ({len(txt)} chars)")


if __name__ == "__main__":
    print("Running reliability engine tests...\n")
    for name, fn in list(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
            except AssertionError as e:
                print(f"  FAIL {name}: {e}")
                raise
            except Exception as e:
                print(f"  ERROR {name}: {type(e).__name__}: {e}")
                raise
    print("\nAll tests passed.")