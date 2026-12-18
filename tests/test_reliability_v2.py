"""
v2.0-specific tests for evidence_reliability.

Covers the additions over v1.0:
  • FATAL severity → INVALID classification + score 0
  • Six-dimension breakdown (Integrity / Authenticity / Provenance /
    Consistency / Temporal Validity / Corroboration)
  • Per-dimension subscores, weights, and forensic-principle mapping
  • Weighted penalty contributions (a HIGH in INTEGRITY hits harder
    than a HIGH in CORROBORATION)
  • Backwards-compatible JSON output (legacy keys still present)

The helpers from test_reliability.py are reused via direct import to
keep the baseline-record builder in one place.
"""

import sys
import datetime
import json
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from core import evidence_reliability as er
from tests.test_reliability import _base_record, _base_db, _write_audit_for, _utc


# ──────────────────────────────────────────────────────────────────────────────
# Static API surface — these tests pin down v2.0 module invariants
# ──────────────────────────────────────────────────────────────────────────────

def test_v2_methodology_version_is_2():
    """The 2.x line is the dimension/fatal-tier methodology family. The
    exact patch level (2.0, 2.1, …) bumps with scoring changes; this test
    pins the major line and the current patch level so any future bump is
    explicit. Currently 2.1 with diminishing returns + dynamic confidence."""
    assert er.METHODOLOGY_VERSION.startswith("2."), \
        f"v2.x module should report methodology 2.x, got {er.METHODOLOGY_VERSION}"
    assert er.METHODOLOGY_VERSION == "2.1", \
        f"current methodology should be 2.1, got {er.METHODOLOGY_VERSION}"


def test_v2_dimension_weights_sum_to_one():
    """The six weights must sum to 1.0 (within floating-point tolerance)."""
    total = sum(d.weight for d in er.Dimension)
    assert abs(total - 1.0) < 1e-9, \
        f"Dimension weights should sum to 1.0, got {total}"


def test_v2_each_dimension_has_principle():
    """Every dimension is tied to a named forensic principle (non-empty string)."""
    for d in er.Dimension:
        assert isinstance(d.principle, str)
        assert len(d.principle.strip()) > 0
        assert d.weight > 0


def test_v2_integrity_is_highest_weighted():
    """
    Sanity check on the weight ordering. Integrity must be the highest-
    weighted dimension — tampered evidence is inadmissible, and the
    weights need to reflect that.
    """
    weights = sorted(((d.weight, d.value) for d in er.Dimension),
                     reverse=True)
    assert weights[0][1] == "INTEGRITY", \
        f"INTEGRITY must be highest-weighted, got order {weights}"


def test_v2_fatal_severity_exists():
    """FATAL must exist as a distinct severity level (above CRITICAL)."""
    assert hasattr(er.Severity, "FATAL")
    assert er.Severity.FATAL.value == "FATAL"


def test_v2_category_is_alias_for_dimension():
    """Legacy v1.0 imports of `Category` must still work."""
    assert er.Category is er.Dimension


# ──────────────────────────────────────────────────────────────────────────────
# Fatal short-circuit: tampered evidence cannot score 72% reliable
# ──────────────────────────────────────────────────────────────────────────────

def test_v2_tampered_integrity_history_invalidates():
    """
    The whole point of v2.0: an integrity_checks entry recording TAMPERED
    bytes must force classification=INVALID and score=0, regardless of
    how clean every other dimension is.
    """
    rec = _base_record()
    rec["integrity_checks"] = [{
        "status":          "TAMPERED",
        "stored_sha256":   rec["hashes"]["sha256"],
        "current_sha256":  "f" * 64,
        "hash_match":      False,
        "signature_valid": True,
        "checked_at":      _utc(datetime.datetime.now(datetime.timezone.utc)),
    }]
    rep = er.analyze_record(rec, db=_base_db(rec))
    assert rep.classification == "INVALID", \
        f"tampered bytes must classify as INVALID, got {rep.classification}"
    assert rep.score == 0, \
        f"tampered bytes must score 0, got {rep.score}"
    assert "INT-100" in rep.fatal_findings
    print(f"  v2 tampered-history : score={rep.score} class={rep.classification} "
          f"fatal={rep.fatal_findings}")


def test_v2_intact_integrity_history_no_finding():
    """An INTACT verification result must NOT fire INT-100."""
    rec = _base_record()
    rec["integrity_checks"] = [{
        "status":          "INTACT",
        "stored_sha256":   rec["hashes"]["sha256"],
        "current_sha256":  rec["hashes"]["sha256"],
        "hash_match":      True,
        "signature_valid": True,
        "checked_at":      _utc(datetime.datetime.now(datetime.timezone.utc)),
    }]
    rep = er.analyze_record(rec, db=_base_db(rec))
    codes = {f.code for f in rep.findings}
    assert "INT-100" not in codes
    assert rep.classification == "RELIABLE"


def test_v2_invalid_signature_in_history_invalidates_authenticity():
    """
    INT-101: integrity_checks recorded signature_valid=False (but bytes intact).
    This is an AUTHENTICITY failure, not an INTEGRITY failure, but it's still
    FATAL — the record cannot be attributed to its claimed signer.
    """
    rec = _base_record()
    rec["integrity_checks"] = [{
        "status":          "INTACT",
        "stored_sha256":   rec["hashes"]["sha256"],
        "current_sha256":  rec["hashes"]["sha256"],
        "hash_match":      True,
        "signature_valid": False,
        "checked_at":      _utc(datetime.datetime.now(datetime.timezone.utc)),
    }]
    rep = er.analyze_record(rec, db=_base_db(rec))
    assert rep.classification == "INVALID"
    assert "INT-101" in rep.fatal_findings


def test_v2_missing_signature_invalidates():
    """No signature at all → FATAL PROV-003 → INVALID."""
    rec = _base_record()
    rec["signature"] = "SIGNATURE_UNAVAILABLE"
    rep = er.analyze_record(rec, db=_base_db(rec))
    assert rep.classification == "INVALID"
    assert "PROV-003" in rep.fatal_findings
    assert rep.score == 0


def test_v2_registry_hash_mismatch_invalidates():
    """CUST-010 is now FATAL — silent replacement classifies as INVALID."""
    rec = _base_record()
    db  = _base_db(rec)
    rec["hashes"]["sha256"] = "f" * 64   # record disagrees with registry
    rep = er.analyze_record(rec, db=db)
    assert rep.classification == "INVALID"
    assert "CUST-010" in rep.fatal_findings


def test_v2_empty_custody_chain_invalidates():
    """Empty CoC → FATAL CUST-001 → INVALID."""
    rec = _base_record()
    # Build the registry while CoC is still populated (the registry helper
    # reads CoC[0] for the logging investigator), then clear CoC on the record.
    db = _base_db(rec)
    rec["chain_of_custody"] = []
    rep = er.analyze_record(rec, db=db)
    assert rep.classification == "INVALID"
    assert "CUST-001" in rep.fatal_findings


def test_v2_future_logged_at_invalidates():
    """logged_at in the future → FATAL CONS-100 → INVALID."""
    future = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=2)
    rec = _base_record(logged_at=future)
    rep = er.analyze_record(rec, db=_base_db(rec))
    assert rep.classification == "INVALID"
    assert "CONS-100" in rep.fatal_findings


def test_v2_post_seal_custody_invalidates():
    """Seal then add custody → FATAL CUST-005 → INVALID (was CRITICAL in v1)."""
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
    rep = er.analyze_record(rec, db=_base_db(rec))
    assert rep.classification == "INVALID"
    assert "CUST-005" in rep.fatal_findings


# ──────────────────────────────────────────────────────────────────────────────
# Dimension breakdown
# ──────────────────────────────────────────────────────────────────────────────

def test_v2_clean_record_all_dimensions_full():
    """A genuinely clean record — base intake plus one handoff so that the
    chain-of-custody is not single-entry — should land at subscore 100 in
    every dimension. (A bare single-intake record legitimately fires
    CORR-002 in the CORROBORATION dimension, which is the desired behavior.)
    """
    rec = _base_record()
    now = datetime.datetime.now(datetime.timezone.utc)
    rec["chain_of_custody"].append({
        "timestamp": _utc(now + datetime.timedelta(hours=1)),
        "action":    "TRANSFERRED",
        "handler":   "Detective Bob Chen",
        "badge_id":  "BADGE-2280",
        "agency":    "City PD",
        "notes":     "Transferred to evidence locker.",
        "machine":   {"hostname": "forensics-01", "platform": "Linux"},
    })
    rep = er.analyze_record(rec, db=_base_db(rec))
    assert rep.classification == "RELIABLE"
    for name, ds in rep.dimensions.items():
        assert ds.subscore == 100, \
            f"{name} subscore should be 100 on clean record, got {ds.subscore}"
        assert ds.finding_count == 0
        assert isinstance(ds.principle, str) and ds.principle


def test_v2_dimensions_keys_and_shape():
    """All six dimensions must be present in every report's dimensions dict."""
    expected = {"INTEGRITY", "AUTHENTICITY", "PROVENANCE",
                "CONSISTENCY", "TEMPORAL_VALIDITY", "CORROBORATION"}
    rec = _base_record()
    rep = er.analyze_record(rec, db=_base_db(rec))
    assert set(rep.dimensions.keys()) == expected
    for name in expected:
        ds = rep.dimensions[name]
        assert hasattr(ds, "subscore")
        assert hasattr(ds, "weight")
        assert hasattr(ds, "principle")
        assert hasattr(ds, "finding_count")


def test_v2_dimension_subscore_zero_when_fatal_present():
    """
    When a dimension contains a FATAL finding, its subscore must be 0 even
    though we short-circuit the overall score. Otherwise a reviewer reading
    only the dimension table could miss the failure.
    """
    rec = _base_record()
    rec["signature"] = "SIGNATURE_UNAVAILABLE"   # FATAL PROV-003 in AUTHENTICITY
    rep = er.analyze_record(rec, db=_base_db(rec))
    assert rep.dimensions["AUTHENTICITY"].subscore == 0
    # Other dimensions should still show their unweighted subscore
    assert rep.dimensions["INTEGRITY"].subscore == 100
    assert rep.dimensions["PROVENANCE"].subscore == 100


def test_v2_weighted_penalty_hits_integrity_harder():
    """
    Same severity finding in INTEGRITY vs CORROBORATION should produce
    different score deltas — INTEGRITY weight 0.30 vs CORROBORATION 0.05.
    Test by comparing a record with one MEDIUM in each.
    """
    # Record A: a sparse-EXIF anomaly (ANOM-003 MEDIUM in INTEGRITY)
    rec_a = _base_record()
    rec_a["auto_scan"]["image_exif"]["raw_exif_count"] = 2
    rep_a = er.analyze_record(rec_a, db=_base_db(rec_a))
    int_finding_count = sum(1 for f in rep_a.findings if f.code == "ANOM-003")
    assert int_finding_count == 1

    # Record B: a no-witness finding (CORR-001 MEDIUM in CORROBORATION) +
    # a no-collection-notes finding (TRUST-002 LOW in CORROBORATION) +
    # a no-collection-location finding (TRUST-003 LOW in CORROBORATION) +
    # a no-second-handler finding (CORR-002 LOW in CORROBORATION).
    # Even with FOUR findings in CORROBORATION, the score should still
    # exceed record A's score (which has just one INTEGRITY finding).
    rec_b = _base_record()
    rec_b["witness"] = None
    rec_b["collection"]["notes"] = ""
    rec_b["collection"]["collection_location"] = "n/a"
    # CORR-002 LOW fires anyway because baseline coc has only one entry
    rep_b = er.analyze_record(rec_b, db=_base_db(rec_b))

    # Integrity is 6x more heavily weighted than Corroboration. So even
    # though rec_b has more findings, rec_a should score lower.
    assert rep_a.score < rep_b.score, (
        f"INTEGRITY-weighted finding should drag score harder than "
        f"CORROBORATION-weighted findings: rec_a (INTEGRITY) scored "
        f"{rep_a.score}, rec_b (CORROBORATION) scored {rep_b.score}"
    )
    print(f"  v2 weighting    : INTEGRITY-MEDIUM={rep_a.score} "
          f"CORROBORATION 4-findings={rep_b.score}  (INTEGRITY hits harder ✓)")


# ──────────────────────────────────────────────────────────────────────────────
# Classification bands
# ──────────────────────────────────────────────────────────────────────────────

def test_v2_classification_bands():
    """
    Verify the four non-INVALID bands by constructing records of varying
    quality. INVALID is covered by the fatal tests above.
    """
    # RELIABLE: clean record
    rec = _base_record()
    rep = er.analyze_record(rec, db=_base_db(rec))
    assert rep.classification == "RELIABLE", \
        f"clean record should be RELIABLE, got {rep.classification}"

    # MODERATELY_RELIABLE: missing witness only (one MEDIUM in low-weight dim)
    rec = _base_record()
    rec["witness"] = None
    rep = er.analyze_record(rec, db=_base_db(rec))
    assert rep.classification in ("RELIABLE", "MODERATELY_RELIABLE"), \
        f"witness-missing record should still be MODERATELY_RELIABLE or " \
        f"better, got {rep.classification}"

    # LOW_RELIABILITY band example: simulated TSA (PROV-001 MEDIUM in
    # PROVENANCE w=0.20) + missing witness + placeholder collection
    rec = _base_record()
    rec["timestamp"]["legally_trusted"] = False
    rec["timestamp"]["status"] = "NO_TIMESTAMP"   # HIGH not MEDIUM
    rec["witness"] = None
    rec["investigator"]["badge_id"] = "TEST"
    rec["collection"]["notes"] = ""
    rec["collection"]["collection_location"] = ""
    rec["auto_scan"]["image_exif"]["raw_exif_count"] = 1
    rep = er.analyze_record(rec, db=_base_db(rec))
    assert rep.classification in ("LOW_RELIABILITY", "QUESTIONABLE"), \
        f"weak record should be LOW_RELIABILITY or QUESTIONABLE, got " \
        f"{rep.classification} (score {rep.score})"
    print(f"  v2 bands        : clean=RELIABLE   "
          f"weak={rep.classification} (score {rep.score})")


def test_v2_confidence_legacy_string_consistent_with_classification():
    """The legacy `confidence` band string must always agree with classification."""
    expected = {
        "RELIABLE":            "High",
        "MODERATELY_RELIABLE": "Medium",
        "LOW_RELIABILITY":     "Low",
        "QUESTIONABLE":        "Very Low",
        "INVALID":             "Invalid",
    }
    # Clean record
    rec = _base_record()
    rep = er.analyze_record(rec, db=_base_db(rec))
    assert rep.confidence == expected[rep.classification]

    # INVALID record
    rec["signature"] = None
    rep = er.analyze_record(rec, db=_base_db(rec))
    assert rep.confidence == "Invalid"
    assert rep.classification == "INVALID"


# ──────────────────────────────────────────────────────────────────────────────
# JSON output shape
# ──────────────────────────────────────────────────────────────────────────────

def test_v2_to_dict_includes_v1_and_v2_keys():
    """
    to_dict() must include every legacy v1.0 key (so the existing renderer
    in evidence_logger.py keeps working) AND the new v2.0 keys.
    """
    rec = _base_record()
    rec["witness"] = None
    rep = er.analyze_record(rec, db=_base_db(rec))
    d = rep.to_dict()

    legacy = {"evidence_id", "score", "confidence", "methodology_version",
              "generated_at", "findings", "summary"}
    v2_new = {"classification", "dimensions", "fatal_findings"}

    missing_legacy = legacy - set(d.keys())
    missing_v2     = v2_new - set(d.keys())
    assert not missing_legacy, f"missing legacy keys: {missing_legacy}"
    assert not missing_v2,     f"missing v2.0 keys: {missing_v2}"


def test_v2_finding_to_dict_has_both_category_and_dimension():
    """
    Each finding's to_dict must carry BOTH `category` (v1.0 field name,
    used by evidence_logger.py's inline renderer) and `dimension` (v2.0
    preferred name) so old and new readers both find what they expect.
    """
    rec = _base_record()
    rec["witness"] = None
    rep = er.analyze_record(rec, db=_base_db(rec))
    assert rep.findings, "expected at least one finding"
    fd = rep.findings[0].to_dict()
    assert "category"  in fd
    assert "dimension" in fd
    assert fd["category"] == fd["dimension"], \
        "category and dimension should carry the same value"


def test_v2_dimensions_serialize_in_json():
    """Dimensions dict survives a full JSON round-trip."""
    rec = _base_record()
    rep = er.analyze_record(rec, db=_base_db(rec))
    s = json.dumps(rep.to_dict())
    back = json.loads(s)
    assert "dimensions" in back
    for name in ("INTEGRITY", "AUTHENTICITY", "PROVENANCE",
                 "CONSISTENCY", "TEMPORAL_VALIDITY", "CORROBORATION"):
        assert name in back["dimensions"]
        assert back["dimensions"][name]["weight"] > 0
        assert back["dimensions"][name]["principle"]


def test_v2_text_formatter_shows_dimensions_and_invalid():
    """Text formatter must surface the dimension table and FATAL/INVALID."""
    rec = _base_record()
    rec["signature"] = None
    rep = er.analyze_record(rec, db=_base_db(rec))
    txt = er.format_report_text(rep)
    assert "DIMENSION BREAKDOWN" in txt
    assert "INTEGRITY"           in txt
    assert "AUTHENTICITY"        in txt
    assert "Classification"      in txt
    assert "INVALID"             in txt
    assert "PROV-003"            in txt


if __name__ == "__main__":
    print("Running reliability v2.0 tests...\n")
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
    print("\nAll v2.0 tests passed.")
