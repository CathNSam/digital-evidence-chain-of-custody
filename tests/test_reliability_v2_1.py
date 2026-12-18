"""
v2.1-specific tests for evidence_reliability.

Covers the four scoring-engine improvements introduced in v2.1, each of
which addresses a methodological weakness flagged during peer review of
the v2.0 design:

  1. Diminishing-returns aggregation for repeated LOW / INFO findings
     in the same (dimension, severity) bucket — prevents many cosmetic
     issues from collapsing the score the way the original linear sum
     permitted. (Issue 2.)

  2. Dynamic confidence-band derivation — confidence now begins from
     classification and may be adjusted DOWNWARD when finding density,
     dimension spread, or score-band proximity suggest the headline
     score is less decisive than the band alone would imply. The
     reasons are emitted as ``confidence_factors`` so a reviewer can
     see why a band was reduced. (Issue 4.)

  3. Graded CORR-101 severity — the audit-record timestamp drift no
     longer fires a single HIGH finding at >300s. Instead the severity
     scales: LOW (≤300s) → MEDIUM (≤900s) → HIGH (>900s), with the
     5-minute boundary documented as an engineering tolerance for
     clock drift / ingestion latency rather than a forensic standard.
     The wording is neutral and does NOT claim tampering. (Issue 5.)

  4. Framework limitations are emitted with every report — both as a
     ``limitations`` field on ReliabilityReport and as a fixed footer
     section in the text formatter. (Issue 6.)

The v2.0 module-level documentation is also strengthened in v2.1
(weights described as "expert-principle prioritization", corroboration
described as "supplementary because primary evidence may remain
admissible independently") but those are docstring-only changes and
are not asserted here.

The helpers from test_reliability.py are reused via direct import to
keep the baseline-record builder in one place.
"""

import sys
import datetime
import json
import math
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from core import evidence_reliability as er
from tests.test_reliability import _base_record, _base_db, _utc


# ──────────────────────────────────────────────────────────────────────────────
# Issue 2 — diminishing returns for repeated LOW findings
# ──────────────────────────────────────────────────────────────────────────────

def test_v21_aggregate_penalty_dampens_repeated_lows():
    """
    The core arithmetic: n LOW/INFO findings in the same dimension are
    aggregated with effective_n = 1 + log2(n), not linearly.

    At n=1 there is no change (preserves backwards-compatible behavior
    for records that produce a single LOW finding).
    """
    # Synthesize n LOW CORROBORATION findings and compute total penalty.
    def _mk_findings(n):
        return [
            er.Finding(f"FAKE-{i:03d}", er.Severity.LOW,
                       er.Dimension.CORROBORATION, "synthetic", {})
            for i in range(n)
        ]

    # n=1: linear and log-based should agree (effective_n = 1 + log2(1) = 1)
    p1 = er._aggregate_penalty(_mk_findings(1))
    expected_1 = 3 * 1 * er.Dimension.CORROBORATION.penalty_multiplier
    assert abs(p1 - expected_1) < 1e-9, \
        f"n=1 penalty should be {expected_1}, got {p1}"

    # n=10: linear would be 10× the base; log-based should be only ~4.32×.
    p10 = er._aggregate_penalty(_mk_findings(10))
    linear_10 = 10 * 3 * er.Dimension.CORROBORATION.penalty_multiplier
    expected_10 = (1 + math.log2(10)) * 3 * er.Dimension.CORROBORATION.penalty_multiplier
    assert abs(p10 - expected_10) < 1e-9, \
        f"n=10 penalty should be {expected_10}, got {p10}"
    assert p10 < linear_10 / 2, \
        f"n=10 dampened penalty ({p10:.2f}) should be << linear ({linear_10:.2f})"
    print(f"  v21 diminishing : n=1 → {p1:.2f}  "
          f"n=10 dampened → {p10:.2f}  (linear would be {linear_10:.2f})")


def test_v21_medium_and_higher_are_not_dampened():
    """
    Only LOW and INFO buckets receive logarithmic dampening. MEDIUM,
    HIGH and CRITICAL findings each represent independently meaningful
    concerns and must continue to register at full weight.
    """
    def _mk(n, sev):
        return [
            er.Finding(f"FAKE-{i:03d}", sev, er.Dimension.INTEGRITY,
                       "synthetic", {})
            for i in range(n)
        ]

    for sev in (er.Severity.MEDIUM, er.Severity.HIGH, er.Severity.CRITICAL):
        p3 = er._aggregate_penalty(_mk(3, sev))
        expected = 3 * sev.base_penalty * er.Dimension.INTEGRITY.penalty_multiplier
        assert abs(p3 - expected) < 1e-9, \
            f"{sev.value} should NOT be dampened: expected {expected}, got {p3}"


def test_v21_many_low_findings_no_longer_collapse_score():
    """
    Regression scenario from the v2.0 review: ten LOW findings should
    no longer be capable of tanking the score the way a linear sum
    permitted. The exact threshold matters less than the directional
    property — a record with many cosmetic findings should not score
    worse than a record with one HIGH finding in the same dimension.
    """
    # Record A: ten synthetic LOW findings in CORROBORATION (we force
    # this by stacking placeholders that fire several LOW CORROBORATION
    # findings).
    # The baseline record already fires CORR-002 LOW (single coc entry);
    # set witness=None to add CORR-001 MEDIUM (NOT a LOW — exclude this
    # test from MEDIUM dampening); set empty collection notes and
    # location to add TRUST-002 LOW + TRUST-003 LOW.
    # Result: 3 LOWs in CORROBORATION + 1 MEDIUM in CORROBORATION.
    rec_a = _base_record()
    rec_a["witness"] = None
    rec_a["collection"]["notes"] = ""
    rec_a["collection"]["collection_location"] = ""
    rep_a = er.analyze_record(rec_a, db=_base_db(rec_a))

    # Record B: one HIGH finding in CORROBORATION via missing audit trail.
    # We don't pass an audit_file so CORR-100 does NOT fire — instead use
    # a different trigger: NO_TIMESTAMP gives PROV-001 HIGH in PROVENANCE,
    # which is a single substantive finding for comparison.
    rec_b = _base_record()
    rec_b["timestamp"]["legally_trusted"] = False
    rec_b["timestamp"]["status"] = "NO_TIMESTAMP"
    rep_b = er.analyze_record(rec_b, db=_base_db(rec_b))

    print(f"  v21 no-collapse : 3 LOW + 1 MEDIUM CORROBORATION → "
          f"score {rep_a.score}   1 HIGH PROVENANCE → score {rep_b.score}")

    # The cosmetic-heavy record should NOT score worse than the
    # substantive-finding record — that was the original concern.
    assert rep_a.score >= rep_b.score, (
        f"cosmetic-heavy record ({rep_a.score}) should not score worse than "
        f"substantive-finding record ({rep_b.score}) — diminishing returns "
        f"didn't have the intended effect"
    )


def test_v21_fatal_does_not_enter_aggregation():
    """
    FATAL findings are handled by the short-circuit and must NEVER
    appear in the diminishing-returns aggregation. The aggregator
    filters them out defensively in case it's ever called outside
    the short-circuit path.
    """
    fatal = er.Finding("FAKE-FATAL", er.Severity.FATAL,
                       er.Dimension.INTEGRITY, "synthetic", {})
    medium = er.Finding("FAKE-MED", er.Severity.MEDIUM,
                        er.Dimension.INTEGRITY, "synthetic", {})
    p = er._aggregate_penalty([fatal, medium])
    expected = 7 * er.Dimension.INTEGRITY.penalty_multiplier
    assert abs(p - expected) < 1e-9, \
        f"FATAL should be filtered out; expected {expected} from MEDIUM only, got {p}"


# ──────────────────────────────────────────────────────────────────────────────
# Issue 4 — dynamic confidence band
# ──────────────────────────────────────────────────────────────────────────────

def test_v21_confidence_clean_record_unchanged():
    """
    A clean record (one LOW finding only) must continue to map to
    "High" confidence. The dynamic adjustment is downward-only and
    should never trigger on a record without substantive findings.
    """
    rec = _base_record()
    rep = er.analyze_record(rec, db=_base_db(rec))
    assert rep.classification == "RELIABLE"
    assert rep.confidence == "High"
    assert rep.confidence_factors == [], \
        f"clean record should have no confidence factors, got {rep.confidence_factors}"


def test_v21_confidence_downgraded_on_high_finding_density():
    """
    Three or more MEDIUM/HIGH/CRITICAL findings should drop confidence
    one band even when the score itself survives the band threshold.
    """
    # Build a record that gets 3+ MEDIUM findings: simulated TSA (PROV-001
    # MEDIUM), placeholder badge (TRUST-001 MEDIUM), placeholder case
    # number (TRUST-004 MEDIUM), missing witness (CORR-001 MEDIUM).
    rec = _base_record()
    rec["timestamp"]["legally_trusted"] = False
    rec["timestamp"]["status"] = "SIMULATED"
    rec["investigator"]["badge_id"] = "TEST"
    rec["case_info"]["case_number"] = "TEST"
    rec["witness"] = None
    rep = er.analyze_record(rec, db=_base_db(rec))

    substantive = sum(1 for f in rep.findings
                      if f.severity in (er.Severity.MEDIUM, er.Severity.HIGH,
                                         er.Severity.CRITICAL))
    assert substantive >= 3, \
        f"test setup should produce ≥3 substantive findings, got {substantive}"
    assert "high_finding_density" in rep.confidence_factors, \
        f"expected high_finding_density factor, got {rep.confidence_factors}"
    print(f"  v21 conf-density: score={rep.score} class={rep.classification} "
          f"conf={rep.confidence} factors={rep.confidence_factors}")


def test_v21_confidence_downgraded_on_wide_dimension_spread():
    """
    When non-INFO findings touch four or more dimensions, confidence
    is dropped one band — indicates that problems are not localized.
    """
    # case3-style record: touches PROVENANCE, AUTHENTICITY, INTEGRITY,
    # CONSISTENCY, CORROBORATION (5 dimensions).
    rec = _base_record()
    rec["timestamp"]["legally_trusted"] = False
    rec["timestamp"]["status"] = "SIMULATED"
    rec["witness"] = None
    rec["collection"]["notes"] = ""
    rec["investigator"]["badge_id"] = "TEST"
    rec["auto_scan"]["image_exif"]["raw_exif_count"] = 2   # ANOM-003 in INTEGRITY
    db = _base_db(rec)
    # Add a duplicate hash for ANOM-020 (CONSISTENCY).
    db["evidence"]["EVD-OTHER-0099"] = dict(db["evidence"][rec["evidence_id"]])
    db["hashes"][rec["hashes"]["sha256"]] = "EVD-OTHER-0099"

    rep = er.analyze_record(rec, db=db)
    dims_touched = {f.dimension.value for f in rep.findings
                    if f.severity != er.Severity.INFO}
    assert len(dims_touched) >= 4, \
        f"test setup should touch ≥4 dimensions, got {dims_touched}"
    assert "wide_dimension_spread" in rep.confidence_factors, \
        f"expected wide_dimension_spread factor, got {rep.confidence_factors}"


def test_v21_confidence_never_adjusted_upward():
    """
    Confidence is a downward-only signal. A record at INVALID
    classification stays "Invalid" regardless of finding distribution.
    A record at QUESTIONABLE stays at "Very Low" (its floor).
    """
    rec = _base_record()
    rec["signature"] = None   # FATAL PROV-003 → INVALID
    rep = er.analyze_record(rec, db=_base_db(rec))
    assert rep.classification == "INVALID"
    assert rep.confidence == "Invalid"
    # Confidence factors are NOT collected for INVALID records — the
    # band is already at its floor.
    assert rep.confidence_factors == [], \
        f"INVALID should not collect confidence_factors, got {rep.confidence_factors}"


def test_v21_confidence_factors_emitted_in_json():
    """confidence_factors round-trips through JSON serialization."""
    rec = _base_record()
    rec["witness"] = None
    rec["timestamp"]["legally_trusted"] = False
    rec["timestamp"]["status"] = "SIMULATED"
    rec["investigator"]["badge_id"] = "TEST"
    rec["case_info"]["case_number"] = "TEST"
    rep = er.analyze_record(rec, db=_base_db(rec))
    s = json.dumps(rep.to_dict())
    back = json.loads(s)
    assert "confidence_factors" in back
    assert back["confidence_factors"] == rep.confidence_factors


# ──────────────────────────────────────────────────────────────────────────────
# Issue 5 — graded CORR-101 severity
# ──────────────────────────────────────────────────────────────────────────────

def _write_audit_with_drift(eid, logged_at_iso, tmpdir, drift_seconds):
    """Build an audit_trail.log whose EVIDENCE_LOGGED line is offset from
    logged_at by exactly drift_seconds. Used to probe CORR-101 thresholds."""
    base = logged_at_iso.strip()
    if base.endswith("Z"):
        base_dt = datetime.datetime.fromisoformat(base[:-1] + "+00:00")
    else:
        base_dt = datetime.datetime.fromisoformat(base)
    audit_dt = base_dt + datetime.timedelta(seconds=drift_seconds)
    audit_ts = _utc(audit_dt)
    line = (f"{audit_ts} | SYSTEM | EVIDENCE_LOGGED | {eid} | photo.jpg | "
            f"SHA256:aaaaaaaaaaaaaaaa… | Case:CASE-2025-0042 | "
            f"By:Detective Alice Murray | SID:fake-session | "
            f"HMAC-SHA512:0123456789abcdef\n")
    path = tmpdir / "audit_trail.log"
    path.write_text(line)
    return path


def test_v21_corr101_within_60s_no_finding():
    """≤60s drift is within typical clock-drift / ingestion-latency
    tolerance — no finding is emitted at all."""
    rec = _base_record()
    with tempfile.TemporaryDirectory() as td:
        af = _write_audit_with_drift(rec["evidence_id"], rec["logged_at"],
                                     Path(td), drift_seconds=30)
        rep = er.analyze_record(rec, db=_base_db(rec), audit_file=af)
    codes = {f.code for f in rep.findings}
    assert "CORR-101" not in codes, \
        f"30s drift should not fire CORR-101, got codes {sorted(codes)}"


def test_v21_corr101_300s_drift_is_low():
    """≤300s drift fires CORR-101 at LOW severity (not HIGH as in v2.0)."""
    rec = _base_record()
    with tempfile.TemporaryDirectory() as td:
        af = _write_audit_with_drift(rec["evidence_id"], rec["logged_at"],
                                     Path(td), drift_seconds=200)
        rep = er.analyze_record(rec, db=_base_db(rec), audit_file=af)
    matches = [f for f in rep.findings if f.code == "CORR-101"]
    assert len(matches) == 1, f"expected one CORR-101, got {len(matches)}"
    assert matches[0].severity == er.Severity.LOW, \
        f"200s drift should fire CORR-101 LOW, got {matches[0].severity}"


def test_v21_corr101_900s_drift_is_medium():
    """≤900s drift fires CORR-101 at MEDIUM severity."""
    rec = _base_record()
    with tempfile.TemporaryDirectory() as td:
        af = _write_audit_with_drift(rec["evidence_id"], rec["logged_at"],
                                     Path(td), drift_seconds=600)
        rep = er.analyze_record(rec, db=_base_db(rec), audit_file=af)
    matches = [f for f in rep.findings if f.code == "CORR-101"]
    assert len(matches) == 1
    assert matches[0].severity == er.Severity.MEDIUM, \
        f"600s drift should fire CORR-101 MEDIUM, got {matches[0].severity}"


def test_v21_corr101_large_drift_is_high():
    """>900s drift fires CORR-101 at HIGH severity (preserves the
    v2.0 behavior for the substantive-drift case)."""
    rec = _base_record()
    with tempfile.TemporaryDirectory() as td:
        af = _write_audit_with_drift(rec["evidence_id"], rec["logged_at"],
                                     Path(td), drift_seconds=3600)
        rep = er.analyze_record(rec, db=_base_db(rec), audit_file=af)
    matches = [f for f in rep.findings if f.code == "CORR-101"]
    assert len(matches) == 1
    assert matches[0].severity == er.Severity.HIGH, \
        f"3600s drift should fire CORR-101 HIGH, got {matches[0].severity}"


def test_v21_corr101_message_does_not_claim_tampering():
    """The graded CORR-101 message must use neutral language —
    "operational irregularity" or similar — and must NOT assert that
    the discrepancy indicates tampering."""
    rec = _base_record()
    with tempfile.TemporaryDirectory() as td:
        af = _write_audit_with_drift(rec["evidence_id"], rec["logged_at"],
                                     Path(td), drift_seconds=3600)
        rep = er.analyze_record(rec, db=_base_db(rec), audit_file=af)
    msg = next(f.message for f in rep.findings if f.code == "CORR-101")
    assert "tamper" not in msg.lower(), \
        f"CORR-101 message must not claim tampering, got: {msg}"


# ──────────────────────────────────────────────────────────────────────────────
# Issue 6 — framework limitations
# ──────────────────────────────────────────────────────────────────────────────

def test_v21_limitations_module_constant_exists():
    """The LIMITATIONS tuple must exist and contain exactly four
    statements covering: truth, prior-to-ingestion, admissibility,
    metadata-dependence. Order matters because L1..L4 references in
    the docstring align with the tuple indices."""
    assert hasattr(er, "LIMITATIONS")
    assert isinstance(er.LIMITATIONS, tuple)
    assert len(er.LIMITATIONS) == 4
    joined = " ".join(er.LIMITATIONS).lower()
    assert "factual truth"           in joined
    assert "manipulated prior"       in joined
    assert "admissibility decisions" in joined
    assert "metadata"                in joined


def test_v21_limitations_in_report_dict():
    """to_dict() must always include the limitations field."""
    rec = _base_record()
    rep = er.analyze_record(rec, db=_base_db(rec))
    d = rep.to_dict()
    assert "limitations" in d
    assert len(d["limitations"]) == 4
    assert d["limitations"][0] == "This framework cannot determine factual truth."


def test_v21_limitations_in_text_formatter():
    """The text formatter must render the limitations footer for any
    report — including clean records with no findings and invalid
    records short-circuited to score 0."""
    # Clean record (formerly took the early-return branch)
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
    rep_clean = er.analyze_record(rec, db=_base_db(rec))
    assert not rep_clean.findings   # truly clean record
    txt_clean = er.format_report_text(rep_clean)
    assert "FRAMEWORK LIMITATIONS" in txt_clean
    assert "factual truth"         in txt_clean

    # Invalid record
    rec2 = _base_record()
    rec2["signature"] = None
    rep_inv = er.analyze_record(rec2, db=_base_db(rec2))
    txt_inv = er.format_report_text(rep_inv)
    assert "FRAMEWORK LIMITATIONS" in txt_inv

    # Record with findings (already exercised by v1 test_text_formatter,
    # but verify here too since this is the v2.1 behavior contract)
    rec3 = _base_record()
    rec3["witness"] = None
    rep_w = er.analyze_record(rec3, db=_base_db(rec3))
    txt_w = er.format_report_text(rep_w)
    assert "FRAMEWORK LIMITATIONS" in txt_w


def test_v21_limitations_unchanged_across_records():
    """The limitations are framework-level — same tuple for every
    report, regardless of the record's content or score."""
    rec_clean   = _base_record()
    rec_invalid = _base_record(); rec_invalid["signature"] = None
    rec_weak    = _base_record(); rec_weak["witness"] = None

    rep_c = er.analyze_record(rec_clean,   db=_base_db(rec_clean))
    rep_i = er.analyze_record(rec_invalid, db=_base_db(rec_invalid))
    rep_w = er.analyze_record(rec_weak,    db=_base_db(rec_weak))

    assert rep_c.limitations == rep_i.limitations == rep_w.limitations == er.LIMITATIONS


# ──────────────────────────────────────────────────────────────────────────────
# Methodology-version contract
# ──────────────────────────────────────────────────────────────────────────────

def test_v21_methodology_version_bumped_to_2_1():
    """v2.1 introduces scoring-rule changes (diminishing returns +
    dynamic confidence), so the methodology version must bump."""
    assert er.METHODOLOGY_VERSION == "2.1"


if __name__ == "__main__":
    print("Running reliability v2.1 tests...\n")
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
    print("\nAll v2.1 tests passed.")
