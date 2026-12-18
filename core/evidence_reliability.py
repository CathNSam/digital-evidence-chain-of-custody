"""
╔══════════════════════════════════════════════════════════════════════════════╗
║         EVIDENCE RELIABILITY ANALYSIS  v2.1                                  ║
║         Companion module for evidence_logger.py (v8+)                        ║
╚══════════════════════════════════════════════════════════════════════════════╝

This module is a DECISION-SUPPORT MECHANISM. It does not produce truth. It
produces a structured second opinion that a human reviewer can audit: every
contribution to the score is a named finding with a fixed weight, every
weight is justified, and every dimension is tied to a stated forensic
principle. The output is meant to focus reviewer attention, not replace it.

What this module is NOT:
  • Not a tamper-proof judgment. The signature on the record proves the
    record's bytes haven't changed; nothing here vouches for the underlying
    evidence beyond that.
  • Not an oracle. The score is a function of declared, inspectable rules.
  • Not isolated per file. It cross-checks the record against the registry
    and the HMAC-chained audit trail.

─── Framework limitations (READ FIRST) ───────────────────────────────────────

These limitations are intentional and should accompany any reporting that
cites a score produced by this module. They are also surfaced in every
emitted report (see the ``limitations`` field on ReliabilityReport).

  L1. This framework CANNOT determine factual truth. A high score does not
      prove the underlying event occurred as described; a low score does
      not prove deception. It scores whether the *handling* of the
      evidence is forensically sound.
  L2. The system assumes the evidence was not manipulated PRIOR to
      ingestion. The reliability engine inspects what arrived at intake
      and what happened to it after — it has no visibility into events
      upstream of intake.
  L3. The framework evaluates RELIABILITY INDICATORS, not legal
      admissibility decisions. Admissibility is a determination for a
      court or tribunal under the applicable rules of evidence; this
      module provides supporting structure for that determination.
  L4. Scoring outcomes depend on AVAILABLE METADATA AND CORROBORATING
      ARTIFACTS. Absent fields cannot be reasoned about: missing data
      can lower confidence but cannot prove the underlying claim either
      way. A clean record with sparse metadata is a different finding
      from a clean record with rich metadata.

─── Reliability framework ────────────────────────────────────────────────────

Reliability is broken into six dimensions, each tied to a named forensic
concept. A separate sub-score per dimension makes it possible to see WHICH
aspect of the evidence is weakest, rather than only HOW weak it is overall.

  ┌───────────────────────┬────────────────────────────┬────────┐
  │ Dimension             │ Forensic principle         │ Weight │
  ├───────────────────────┼────────────────────────────┼────────┤
  │ INTEGRITY             │ Admissibility / best-      │  0.30  │
  │                       │   evidence rule            │        │
  │ AUTHENTICITY          │ Non-repudiation            │  0.20  │
  │ PROVENANCE            │ Chain of custody           │  0.20  │
  │ CONSISTENCY           │ Internal coherence         │  0.15  │
  │ TEMPORAL_VALIDITY     │ Event reconstruction       │  0.10  │
  │ CORROBORATION         │ Completeness               │  0.05  │
  └───────────────────────┴────────────────────────────┴────────┘

Methodological note on the weights:

  Weights were determined using EXPERT-PRINCIPLE PRIORITIZATION derived
  from digital forensic admissibility requirements rather than statistical
  optimization. No labelled corpus of "reliable" and "unreliable" records
  was used to learn these numbers, and no cross-validation was performed
  against ground-truth outcomes. The ranking expresses the relative
  forensic importance of each dimension as documented in the admissibility
  literature; the specific magnitudes are calibrated so that a single
  failure in the highest-weighted dimension is more consequential than
  multiple failures in the lowest-weighted dimension. Adjusting the
  weights by ±0.05 would not, in our testing, materially change the
  classification band assigned to any record in the smoke-test suite.

Rationale for the relative ordering:
  • Integrity is highest because in any forensic forum the first question
    asked of an exhibit is "are these the original bytes?". A failure here
    invalidates everything else.
  • Authenticity and Provenance share second place: a verified signer plus
    a documented chain of custody are jointly the textbook requirements
    for admissibility. Either one missing materially weakens the record.
  • Consistency follows: internally coherent metadata is necessary but
    not sufficient — a record can be internally consistent and still wrong.
  • Temporal Validity is lower because legitimate timeline drift is common
    (camera clocks, filesystem timestamps copied across machines, etc.)
    and a single failure here is rarely decisive on its own.
  • Corroboration carries the lowest weight (0.05) intentionally:
    CORROBORATION IS SUPPLEMENTARY BECAUSE PRIMARY EVIDENCE MAY REMAIN
    ADMISSIBLE INDEPENDENTLY of secondary attestations. A duly signed,
    duly logged record can stand on its own merits even when no second
    witness, no audit echo, and no duplicate custody handler exists.
    A LOW weight does NOT mean corroboration is unimportant — it means
    that its absence reduces but does not invalidate the record's
    evidentiary weight.

─── Critical (fatal) failure conditions ─────────────────────────────────────

Some failures are not subtractive — they invalidate the record outright.
Mismatched bytes do not become 72% reliable just because the metadata is
clean. A finding with severity FATAL forces:

    score          → 0
    classification → INVALID

The fatal conditions are:

    FATAL ── INT-100   Bytes-on-disk verification recorded a TAMPERED
                       result in the record's integrity_checks history.
    FATAL ── CONS-100  logged_at is in the future relative to the system
                       clock. The record's own timestamp is impossible.
    FATAL ── CUST-001  Chain of custody is empty. No provenance trail
                       exists for the evidence.
    FATAL ── CUST-005  A custody entry was added after the record was
                       set to SEALED. The chain of custody is broken.
    FATAL ── CUST-010  registry.sha256 ≠ record.hashes.sha256. The JSON
                       log has been silently replaced or the registry
                       has been edited out of step with the record.
    FATAL ── PROV-003  Record has no cryptographic signature. The signer
                       cannot be verified at all.

Everything else is penalty-based. The penalty for a finding is:

    effective_penalty = severity_base × (dimension_weight / 0.1667)

where the divisor is the mean of the six weights (1.00 / 6 ≈ 0.1667), so a
finding's contribution scales with the importance of its dimension. A HIGH
finding in INTEGRITY (×1.80) hits the score more than a HIGH in
CORROBORATION (×0.30).

    severity_base:  FATAL → invalidates outright
                    CRITICAL → 30   HIGH → 15   MEDIUM → 7   LOW → 3   INFO → 0

─── Diminishing returns for repeated low-severity findings (v2.1) ───────────

LOW (and INFO) findings within the same (dimension, severity) bucket are
aggregated with a logarithmic dampening factor:

    effective_count = 1 + log₂(n)         for n LOW/INFO findings in
                                          the same dimension

  ┌────┬─────────────────┐
  │ n  │ effective_count │
  ├────┼─────────────────┤
  │ 1  │      1.00       │
  │ 2  │      2.00       │
  │ 3  │      2.58       │
  │ 5  │      3.32       │
  │ 10 │      4.32       │
  └────┴─────────────────┘

Rationale: ten cosmetic findings should not outweigh one substantive
one. The first cosmetic issue in a dimension carries its full weight
(no behavioural change at n=1); subsequent issues at the same severity
in the same dimension contribute progressively less. MEDIUM, HIGH and
CRITICAL findings are NOT dampened — each substantive issue counts at
full weight because each represents an independently meaningful concern.

─── Confidence-band derivation (v2.1) ────────────────────────────────────────

Confidence is no longer a static classification → band mapping. It begins
from the classification band and may be ADJUSTED DOWNWARD (never upward)
when the finding distribution suggests the headline score is less decisive
than it looks. Adjustment factors:

    high_finding_density   — three or more MEDIUM/HIGH/CRITICAL findings
                             indicate multiple substantive concerns even
                             when the score survives.
    wide_dimension_spread  — four or more dimensions affected by non-INFO
                             findings indicates that problems are not
                             localized to a single aspect of the record.
    borderline_score       — score within three points of the next-lower
                             classification threshold, suggesting the
                             assigned band is unstable.

Any one factor triggers a single-step downgrade. The factors are emitted
in the report (``confidence_factors``) so a reviewer can see why a
confidence band was reduced.

─── Output ──────────────────────────────────────────────────────────────────

analyze_record() returns a ReliabilityReport with:

    score                — int in [0, 100]
    confidence           — "High" | "Medium" | "Low" | "Very Low" | "Invalid"
    classification       — "RELIABLE" | "MODERATELY_RELIABLE" |
                           "LOW_RELIABILITY" | "QUESTIONABLE" | "INVALID"
    confidence_factors   — list of strings describing any downward
                           adjustment applied to the confidence band
    dimensions           — per-dimension subscore, weight, principle, count
    fatal_findings       — list of finding codes that forced INVALID
    findings             — full list of Finding records
    summary              — counts by severity
    methodology_version  — bumped when scoring rules change
    limitations          — fixed list of framework limitations (see L1–L4)

Backwards-compatible: ReliabilityReport.to_dict() emits all legacy v1.0 keys
(score, confidence, methodology_version, generated_at, findings, summary)
so existing renderers in evidence_logger.py continue to work. New v2.0/v2.1
keys (classification, dimensions, fatal_findings, confidence_factors,
limitations) are additive.

Threat model carried over from v1.0:

  T1. Metadata manipulation BEFORE intake — caught by TEMPORAL_VALIDITY
      cross-checks between EXIF, filesystem, and ingestion timestamps.
  T2. Silent replacement of the JSON log AFTER intake — caught by INTEGRITY
      cross-check between registry SHA-256 and record SHA-256, plus
      CORROBORATION check that the audit trail attests ingestion.
  T3. Weak evidentiary posture passed off as solid — surfaced as the
      *combination* of penalties across multiple dimensions; a record with
      no TSA + no witness + placeholder investigator lands in LOW or
      QUESTIONABLE without any single finding being decisive.
"""

from __future__ import annotations

import datetime
import json
import math
import re
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Optional

METHODOLOGY_VERSION = "2.1"

# Mean of the six dimension weights. Pre-computed so dimension penalty
# multipliers can be derived without recomputing each time.
_MEAN_DIMENSION_WEIGHT = 1.0 / 6.0   # 0.1667


# ── Framework limitations ─────────────────────────────────────────────────────
#
# These statements travel with every emitted report (see ReliabilityReport.
# to_dict()). They exist to keep the framework honest about what it can and
# cannot claim — any report consumer should be able to read them alongside
# the score. The text is intentionally fixed; if it ever changes the
# methodology version must change with it.

LIMITATIONS: tuple = (
    "This framework cannot determine factual truth.",
    "The system assumes evidence was not manipulated prior to ingestion.",
    "The framework evaluates reliability indicators, not legal admissibility "
    "decisions.",
    "Scoring outcomes depend on available metadata and corroborating artifacts.",
)


# ── Enums ─────────────────────────────────────────────────────────────────────

class Severity(str, Enum):
    """
    Severity drives the per-finding penalty. FATAL is special — it invalidates
    the classification outright rather than subtracting points. The other
    levels are linear penalties calibrated so a single CRITICAL drops the
    score out of the High band, and a HIGH + MEDIUM lands roughly in Medium.
    """
    FATAL    = "FATAL"
    CRITICAL = "CRITICAL"
    HIGH     = "HIGH"
    MEDIUM   = "MEDIUM"
    LOW      = "LOW"
    INFO     = "INFO"

    @property
    def base_penalty(self) -> int:
        """
        Point penalty before dimension weighting. FATAL is sentinel-valued
        (very large) but the scoring code never reaches the arithmetic path
        for it — fatal findings short-circuit to score=0 instead.
        """
        return {
            "FATAL":    100,   # sentinel; actual handling is short-circuit
            "CRITICAL":  30,
            "HIGH":      15,
            "MEDIUM":     7,
            "LOW":        3,
            "INFO":       0,
        }[self.value]

    @property
    def rich_style(self) -> str:
        """Rich markup style for console output."""
        return {
            "FATAL":    "bold white on red",
            "CRITICAL": "bold red",
            "HIGH":     "red",
            "MEDIUM":   "yellow",
            "LOW":      "dim yellow",
            "INFO":     "cyan",
        }[self.value]


class Dimension(str, Enum):
    """
    The six reliability dimensions. Each has a documented forensic principle
    and a weight justified in the module docstring.
    """
    INTEGRITY         = "INTEGRITY"
    AUTHENTICITY      = "AUTHENTICITY"
    PROVENANCE        = "PROVENANCE"
    CONSISTENCY       = "CONSISTENCY"
    TEMPORAL_VALIDITY = "TEMPORAL_VALIDITY"
    CORROBORATION     = "CORROBORATION"

    @property
    def weight(self) -> float:
        return {
            "INTEGRITY":         0.30,
            "AUTHENTICITY":      0.20,
            "PROVENANCE":        0.20,
            "CONSISTENCY":       0.15,
            "TEMPORAL_VALIDITY": 0.10,
            "CORROBORATION":     0.05,
        }[self.value]

    @property
    def principle(self) -> str:
        """Named forensic principle this dimension corresponds to."""
        return {
            "INTEGRITY":         "Admissibility (best-evidence rule)",
            "AUTHENTICITY":      "Non-repudiation",
            "PROVENANCE":        "Chain of custody",
            "CONSISTENCY":       "Internal coherence",
            "TEMPORAL_VALIDITY": "Event reconstruction",
            "CORROBORATION":     "Completeness",
        }[self.value]

    @property
    def penalty_multiplier(self) -> float:
        """
        How much a finding in this dimension contributes to the headline
        score relative to a finding in an average-weighted dimension. By
        construction the multipliers average to 1.0 across the six
        dimensions, so the dimension model doesn't inflate or deflate
        overall harshness — it just redistributes it.
        """
        return self.weight / _MEAN_DIMENSION_WEIGHT


# Backward-compat alias. v1.0 callers (including evidence_logger.py's inline
# renderer, which reads f["category"] from the to_dict output) continue to
# import `Category` and read the field name "category".
Category = Dimension


class Classification(str, Enum):
    """
    Named bands the score falls into. Layered on top of the legacy
    `confidence` string for backwards compatibility — both are emitted.
    """
    RELIABLE             = "RELIABLE"
    MODERATELY_RELIABLE  = "MODERATELY_RELIABLE"
    LOW_RELIABILITY      = "LOW_RELIABILITY"
    QUESTIONABLE         = "QUESTIONABLE"
    INVALID              = "INVALID"


# Map classification -> legacy confidence string. Preserves the
# audit("RELIABILITY_ANALYZED", f"... confidence={report.confidence}")
# line in evidence_logger.py without changes.
_CONFIDENCE_FROM_CLASS: dict = {
    Classification.RELIABLE.value:            "High",
    Classification.MODERATELY_RELIABLE.value: "Medium",
    Classification.LOW_RELIABILITY.value:     "Low",
    Classification.QUESTIONABLE.value:        "Very Low",
    Classification.INVALID.value:             "Invalid",
}


# ── Data classes ──────────────────────────────────────────────────────────────

@dataclass
class Finding:
    code:      str
    severity:  Severity
    dimension: Dimension
    message:   str
    evidence:  dict = field(default_factory=dict)

    @property
    def category(self) -> Dimension:
        """v1.0 alias. The JSON field is still 'category' in to_dict()."""
        return self.dimension

    def to_dict(self) -> dict:
        # Emit BOTH 'category' (v1.0) and 'dimension' (v2.0) so older
        # renderers and newer ones both find what they expect.
        return {
            "code":      self.code,
            "severity":  self.severity.value,
            "category":  self.dimension.value,
            "dimension": self.dimension.value,
            "message":   self.message,
            "evidence":  self.evidence,
        }


@dataclass
class DimensionScore:
    """
    Per-dimension breakdown surfaced in the report so a reviewer can see
    where the score is being dragged down. `subscore` is the unweighted
    100-minus-penalties number for findings inside this dimension only —
    intentionally NOT the dimension's contribution to the headline score.
    The headline score uses penalty multipliers; the subscore here is a
    "what would this dimension score on its own" figure for diagnostics.
    """
    name:          str
    subscore:      int
    weight:        float
    principle:     str
    finding_count: int

    def to_dict(self) -> dict:
        return {
            "name":          self.name,
            "subscore":      self.subscore,
            "weight":        self.weight,
            "principle":     self.principle,
            "finding_count": self.finding_count,
        }


@dataclass
class ReliabilityReport:
    evidence_id:         str
    score:               int
    confidence:          str        # legacy band string (may be adjusted)
    classification:      str        # v2.0 named band
    methodology_version: str
    generated_at:        str
    findings:            list       # list[Finding]
    summary:             dict       # {severity: count}
    dimensions:          dict       # {dimension_name: DimensionScore}
    fatal_findings:      list       # list[str] of finding codes
    confidence_factors:  list = field(default_factory=list)
                                    # v2.1: reasons confidence was downgraded
    limitations:         tuple = LIMITATIONS
                                    # v2.1: fixed framework limitations

    def to_dict(self) -> dict:
        return {
            # v1.0 keys (preserved for backwards compatibility)
            "evidence_id":         self.evidence_id,
            "score":               self.score,
            "confidence":          self.confidence,
            "methodology_version": self.methodology_version,
            "generated_at":        self.generated_at,
            "findings":            [f.to_dict() for f in self.findings],
            "summary":             self.summary,
            # v2.0 additions
            "classification":      self.classification,
            "dimensions":          {k: v.to_dict()
                                    for k, v in self.dimensions.items()},
            "fatal_findings":      list(self.fatal_findings),
            # v2.1 additions
            "confidence_factors":  list(self.confidence_factors),
            "limitations":         list(self.limitations),
        }


# ── Internal helpers ──────────────────────────────────────────────────────────

def _now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")


_EXIF_FORMATS = (
    "%Y:%m:%d %H:%M:%S",   # canonical EXIF
    "%Y-%m-%d %H:%M:%S",
    "%Y/%m/%d %H:%M:%S",
)


def _parse_dt(value: Optional[str]) -> Optional[datetime.datetime]:
    """
    Tolerant ISO 8601 / EXIF datetime parser. Returns timezone-aware UTC
    datetime on success, None on any failure. Never raises.
    """
    if not value or not isinstance(value, str):
        return None
    v = value.strip()
    if not v:
        return None

    # ISO-ish via fromisoformat (handles offsets, fractional seconds)
    try:
        if v.endswith("Z"):
            return datetime.datetime.fromisoformat(v[:-1] + "+00:00")
        dt = datetime.datetime.fromisoformat(v)
        return dt if dt.tzinfo else dt.replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        pass

    # EXIF / fallback formats
    for fmt in _EXIF_FORMATS:
        try:
            dt = datetime.datetime.strptime(v, fmt)
            return dt.replace(tzinfo=datetime.timezone.utc)
        except ValueError:
            continue
    return None


def _humanize_delta(seconds: float) -> str:
    seconds = abs(int(seconds))
    if seconds < 60:
        return f"{seconds}s"
    if seconds < 3600:
        return f"{seconds // 60}m {seconds % 60}s"
    if seconds < 86400:
        h, rem = divmod(seconds, 3600)
        return f"{h}h {rem // 60}m"
    d, rem = divmod(seconds, 86400)
    return f"{d}d {rem // 3600}h"


_PLACEHOLDER_TOKENS = {
    "", "n/a", "na", "none", "null", "test", "tester",
    "tbd", "unknown", "xxx", "-", "...", "todo",
}


def _looks_like_placeholder(value: Optional[str]) -> bool:
    if value is None:
        return True
    s = str(value).strip().lower()
    if s in _PLACEHOLDER_TOKENS:
        return True
    # All-same-character or all-asterisks under length 6
    if re.fullmatch(r"(.)\1+", s) and len(s) <= 6:
        return True
    return False


# Common image editors that, when present in EXIF Software, suggest
# post-capture processing. Lowercase substring match.
_EDITING_SOFTWARE_PATTERNS = (
    "photoshop", "lightroom", "gimp", "affinity", "capture one",
    "luminar", "darktable", "rawtherapee", "snapseed", "vsco",
    "facetune", "picsart", "pixlr", "paint.net", "krita",
)

# Standard sample rates emitted by real recording hardware. Anything outside
# this set is unusual and worth a low-severity flag.
_STANDARD_SAMPLE_RATES = {
    8000, 11025, 16000, 22050, 32000, 44100, 48000,
    88200, 96000, 176400, 192000,
}


# ──────────────────────────────────────────────────────────────────────────────
# Per-dimension check functions
#
# Each check returns a list of Finding objects in one or more dimensions.
# The functions are intentionally short and order-independent so they can be
# unit-tested in isolation. None of them rely on global state.
# ──────────────────────────────────────────────────────────────────────────────


# ── INTEGRITY ─────────────────────────────────────────────────────────────────

def _check_integrity_history(record: dict) -> list:
    """
    INT-100. Consume `record["integrity_checks"]` and look at the most recent
    verification result. The list is appended-to by evidence_logger.py's
    verify_integrity() (when wired) — each entry contains:
        {"status": "INTACT"|"TAMPERED"|"FILE_NOT_FOUND",
         "stored_sha256": ..., "current_sha256": ...,
         "hash_match": bool, "signature_valid": bool, "checked_at": iso}

    A recent TAMPERED result invalidates the evidence — score=0, classification
    INVALID. There is no defensible score for evidence whose bytes don't match
    what was originally signed.
    """
    out = []
    checks = record.get("integrity_checks") or []
    if not checks:
        return out
    latest = checks[-1] if isinstance(checks[-1], dict) else None
    if not latest:
        return out

    status = latest.get("status")
    hash_match = latest.get("hash_match")
    sig_valid  = latest.get("signature_valid")

    if status == "TAMPERED" or hash_match is False:
        out.append(Finding(
            "INT-100", Severity.FATAL, Dimension.INTEGRITY,
            "Most recent integrity verification recorded TAMPERED status — "
            "on-disk SHA-256 does not match the stored hash. The bytes that "
            "were signed at intake are not the bytes present now.",
            {
                "checked_at":     latest.get("checked_at"),
                "stored_sha256":  latest.get("stored_sha256"),
                "current_sha256": latest.get("current_sha256"),
            },
        ))
        # We deliberately do not also fire signature-invalid below — INT-100
        # already invalidates, no point piling on.
        return out

    if sig_valid is False:
        # Bytes are intact but the signature does not verify. This isn't a
        # bytes-on-disk problem, so it's AUTHENTICITY, not INTEGRITY — but
        # the data lives in the integrity_checks history, hence this branch.
        out.append(Finding(
            "INT-101", Severity.FATAL, Dimension.AUTHENTICITY,
            "Most recent integrity verification recorded a signature "
            "verification failure. The record's signature does not validate "
            "against the configured public key.",
            {"checked_at": latest.get("checked_at")},
        ))

    return out


def _check_integrity_artifacts(record: dict, db: Optional[dict]) -> list:
    """
    Bytes-on-disk indicators of editing or unusual provenance. Each finding
    here is on its own benign — a phone might tag its camera app in EXIF
    Software, an audio file might legitimately use a non-standard sample
    rate — but combinations point to post-capture processing.
    """
    out = []
    scan      = record.get("auto_scan") or {}
    exif      = scan.get("image_exif")  or {}
    audio     = scan.get("audio_wav")   or {}
    file_info = record.get("file")      or {}

    # ANOM-001: editing software fingerprint in EXIF Software field.
    software = (exif.get("software") or "").lower()
    if software:
        hits = [p for p in _EDITING_SOFTWARE_PATTERNS if p in software]
        if hits:
            out.append(Finding(
                "ANOM-001", Severity.LOW, Dimension.INTEGRITY,
                f"EXIF 'Software' field references a known image editor "
                f"({hits[0]}). May indicate post-capture processing — not "
                "by itself evidence of tampering.",
                {"software": exif.get("software"), "matched": hits},
            ))

    # ANOM-002 / ANOM-003: JPEG metadata health.
    ext = (file_info.get("type") or "").lower()
    if ext in (".jpg", ".jpeg"):
        exif_status = exif.get("scan_status")
        if exif_status == "NO_EXIF":
            out.append(Finding(
                "ANOM-002", Severity.LOW, Dimension.INTEGRITY,
                "JPEG contains no EXIF metadata. Common when images are "
                "re-saved by messaging apps or social platforms, but also "
                "consistent with intentional metadata stripping.",
                {"scan_status": exif_status},
            ))
        elif exif_status == "OK" and exif.get("raw_exif_count", 0) < 5:
            out.append(Finding(
                "ANOM-003", Severity.MEDIUM, Dimension.INTEGRITY,
                f"JPEG has very few EXIF tags ({exif.get('raw_exif_count')}). "
                "Most cameras emit 20+ tags; sparse EXIF can indicate "
                "selective stripping.",
                {"raw_exif_count": exif.get("raw_exif_count")},
            ))

    # ANOM-010 / ANOM-011: audio anomalies.
    if audio.get("scan_status") == "OK":
        sr = audio.get("sample_rate_hz")
        if sr is not None and sr not in _STANDARD_SAMPLE_RATES:
            out.append(Finding(
                "ANOM-010", Severity.LOW, Dimension.INTEGRITY,
                f"Audio sample rate ({sr} Hz) is not a standard recording "
                "rate. May indicate re-sampling or synthetic audio.",
                {"sample_rate_hz": sr},
            ))
        dur = audio.get("duration_seconds")
        if dur is not None and dur < 0.1:
            out.append(Finding(
                "ANOM-011", Severity.LOW, Dimension.INTEGRITY,
                f"Audio duration is suspiciously short ({dur}s).",
                {"duration_seconds": dur},
            ))

    # ANOM-030: image dimensions implausible.
    if ext in (".jpg", ".jpeg", ".png"):
        w = exif.get("image_width")
        h = exif.get("image_height")
        if w is not None and h is not None:
            if w < 10 or h < 10:
                out.append(Finding(
                    "ANOM-030", Severity.LOW, Dimension.INTEGRITY,
                    f"Image dimensions are unusually small ({w}x{h}).",
                    {"image_width": w, "image_height": h},
                ))

    return out


# ── TEMPORAL_VALIDITY ─────────────────────────────────────────────────────────

def _check_temporal_validity(record: dict) -> list:
    """
    Cross-source timestamp coherence: logged_at vs filesystem vs EXIF.
    These checks catch metadata manipulation BEFORE intake (T1 in the
    threat model). Most are HIGH/MEDIUM penalties — a single one is usually
    explainable (clock drift) and rarely decisive on its own.
    """
    out = []
    scan = record.get("auto_scan") or {}
    fs   = scan.get("file_system") or {}
    exif = scan.get("image_exif")  or {}

    logged_at   = _parse_dt(record.get("logged_at"))
    fs_created  = _parse_dt(fs.get("fs_created"))
    fs_modified = _parse_dt(fs.get("fs_modified"))
    exif_date   = _parse_dt(exif.get("date_taken"))
    now         = datetime.datetime.now(datetime.timezone.utc)

    # CONS-100: logged_at in the future. The record itself claims to have
    # been written at a time that has not yet occurred. The condition is
    # operationally impossible and remains FATAL, but the WORDING does not
    # speculate about cause (clock fault, post-dating, deliberate forgery
    # all produce the same observable). A reviewer can ascertain which.
    if logged_at and logged_at > now + datetime.timedelta(minutes=5):
        out.append(Finding(
            "CONS-100", Severity.FATAL, Dimension.TEMPORAL_VALIDITY,
            "Record's logged_at timestamp is in the future relative to "
            "system clock — operationally impossible. May indicate "
            "evidence handling anomalies including clock misconfiguration, "
            "post-dating of the record, or system-clock manipulation.",
            {"logged_at": record.get("logged_at"), "current_time": _now_iso()},
        ))

    # CONS-001: file modified AFTER it was logged.
    # 60-second grace covers normal IO/clock jitter on intake.
    if fs_modified and logged_at and fs_modified > logged_at + datetime.timedelta(seconds=60):
        delta = (fs_modified - logged_at).total_seconds()
        out.append(Finding(
            "CONS-001", Severity.HIGH, Dimension.TEMPORAL_VALIDITY,
            f"Source file modified AFTER ingestion (Δ={_humanize_delta(delta)}). "
            "Source bytes may have changed since this record was created.",
            {
                "fs_modified": fs.get("fs_modified"),
                "logged_at":   record.get("logged_at"),
            },
        ))

    # CONS-002: EXIF DateTimeOriginal claims a time AFTER ingestion.
    # Cameras don't take photos of files we've already logged.
    if exif_date and logged_at and exif_date > logged_at + datetime.timedelta(minutes=5):
        delta = (exif_date - logged_at).total_seconds()
        out.append(Finding(
            "CONS-002", Severity.HIGH, Dimension.TEMPORAL_VALIDITY,
            f"EXIF capture date is AFTER ingestion (Δ={_humanize_delta(delta)}). "
            "May indicate camera-clock misconfiguration, EXIF field "
            "modification, or other operational irregularity in the "
            "capture-to-intake pipeline.",
            {
                "exif_date_taken": exif.get("date_taken"),
                "logged_at":       record.get("logged_at"),
            },
        ))

    # CONS-003: EXIF date significantly later than filesystem creation time.
    # If a file was copied onto disk at time T, EXIF date should generally
    # be <= T. EXIF later than fs_created by >1h is unusual.
    # (We don't flag the reverse: EXIF earlier than fs_created is normal —
    # a photo taken yesterday and copied to disk today.)
    if exif_date and fs_created and exif_date > fs_created + datetime.timedelta(hours=1):
        delta = (exif_date - fs_created).total_seconds()
        out.append(Finding(
            "CONS-003", Severity.MEDIUM, Dimension.TEMPORAL_VALIDITY,
            f"EXIF capture date is later than filesystem creation time "
            f"(Δ={_humanize_delta(delta)}). May indicate the EXIF "
            "DateTimeOriginal field has been edited, or that file system "
            "metadata was not preserved during transfer.",
            {
                "exif_date_taken": exif.get("date_taken"),
                "fs_created":      fs.get("fs_created"),
            },
        ))

    # CONS-004/005: nonsensical EXIF date.
    if exif_date:
        if exif_date.year < 1990:
            out.append(Finding(
                "CONS-004", Severity.MEDIUM, Dimension.TEMPORAL_VALIDITY,
                f"EXIF capture date is implausibly old (year {exif_date.year}).",
                {"exif_date_taken": exif.get("date_taken")},
            ))
        elif exif_date > now + datetime.timedelta(days=365):
            out.append(Finding(
                "CONS-005", Severity.MEDIUM, Dimension.TEMPORAL_VALIDITY,
                "EXIF capture date is more than a year in the future.",
                {"exif_date_taken": exif.get("date_taken")},
            ))

    return out


# ── PROVENANCE ────────────────────────────────────────────────────────────────

def _check_provenance(record: dict) -> list:
    """
    Chain-of-custody existence and TSA anchoring. The "where did this come
    from and can we trust the time" half. The signature itself goes to
    AUTHENTICITY; this function deals with origin only.
    """
    out = []
    coc = record.get("chain_of_custody") or []

    # CUST-001: empty chain → FATAL. No provenance trail at all.
    if not coc:
        out.append(Finding(
            "CUST-001", Severity.FATAL, Dimension.PROVENANCE,
            "Chain of custody is empty. No provenance trail exists for "
            "this evidence — its origin cannot be established.",
            {},
        ))
        # No point checking timestamps; return what we have. TSA check below
        # still runs so the reviewer sees the full picture.
    elif coc[0].get("action") != "INITIAL_INTAKE":
        out.append(Finding(
            "CUST-001", Severity.HIGH, Dimension.PROVENANCE,
            f"First custody entry is '{coc[0].get('action')}', expected "
            "'INITIAL_INTAKE'. Custody chain does not begin at ingestion.",
            {"first_action": coc[0].get("action")},
        ))

    # PROV-001 / PROV-002: legally trusted timestamp present?
    ts = record.get("timestamp") or {}
    if not ts:
        out.append(Finding(
            "PROV-002", Severity.HIGH, Dimension.PROVENANCE,
            "Record has no timestamp section at all.",
            {},
        ))
    elif not ts.get("legally_trusted", False):
        status = ts.get("status", "UNKNOWN")
        # Simulated TSA (user explicitly confirmed) is bad-but-known;
        # NO_TIMESTAMP / TSA_ABORTED is worse — user gave up on trust entirely.
        sev = Severity.MEDIUM if status == "SIMULATED" else Severity.HIGH
        out.append(Finding(
            "PROV-001", sev, Dimension.PROVENANCE,
            f"No legally trusted RFC 3161 timestamp (status: {status}). "
            "Record's ingestion time is not anchored to a third-party TSA.",
            {
                "tsa_url":         ts.get("tsa_url"),
                "tsa_status":      status,
                "legally_trusted": ts.get("legally_trusted", False),
                "trust_note":      ts.get("trust_note"),
            },
        ))

    return out


# ── AUTHENTICITY ──────────────────────────────────────────────────────────────

def _check_authenticity(record: dict, db: Optional[dict]) -> list:
    """
    Verified signer + signed-by-whom checks. The signature itself going
    missing is FATAL — without a signature the record's authorship cannot
    be established at all. Placeholder investigator fields and registry/
    record drift in the signer's identity are non-fatal but reduce the
    signer's evidentiary weight.
    """
    out = []

    # PROV-003: cryptographic signature missing. FATAL.
    sig = record.get("signature")
    if not sig or sig == "SIGNATURE_UNAVAILABLE":
        out.append(Finding(
            "PROV-003", Severity.FATAL, Dimension.AUTHENTICITY,
            "Record is not cryptographically signed. The signer cannot "
            "be verified and the record cannot be attributed to anyone.",
            {"signature_field": str(sig)[:64] if sig else None},
        ))

    # TRUST-001: investigator fields look like placeholders.
    inv = record.get("investigator") or {}
    placeholder_fields = [
        k for k in ("name", "badge_id", "agency")
        if _looks_like_placeholder(inv.get(k))
    ]
    if placeholder_fields:
        out.append(Finding(
            "TRUST-001", Severity.MEDIUM, Dimension.AUTHENTICITY,
            f"Investigator field(s) appear to be placeholder values: "
            f"{', '.join(placeholder_fields)}.",
            {f"investigator_{k}": inv.get(k) for k in placeholder_fields},
        ))

    # TRUST-004: case classification missing / default.
    case = record.get("case_info") or {}
    if _looks_like_placeholder(case.get("case_number")):
        out.append(Finding(
            "TRUST-004", Severity.MEDIUM, Dimension.AUTHENTICITY,
            "Case number appears to be a placeholder.",
            {"case_number": case.get("case_number")},
        ))

    # CUST-011: investigator name drift between registry and first custody entry.
    if db:
        eid = record.get("evidence_id")
        reg = (db.get("evidence") or {}).get(eid) or {}
        if reg:
            reg_inv = reg.get("investigator")
            rec_inv = ((record.get("chain_of_custody") or [{}])[0]).get("handler")
            if reg_inv and rec_inv and reg_inv != rec_inv:
                out.append(Finding(
                    "CUST-011", Severity.HIGH, Dimension.AUTHENTICITY,
                    "Registry investigator name does not match the record's "
                    "first custody entry. The signer's identity disagrees "
                    "between the two stores.",
                    {
                        "registry_investigator": reg_inv,
                        "record_investigator":   rec_inv,
                    },
                ))

    return out


# ── CONSISTENCY ───────────────────────────────────────────────────────────────

def _check_consistency(record: dict, db: Optional[dict]) -> list:
    """
    Internal coherence: custody chain structure, ordering, and registry
    agreement on shared fields. Hash-mismatch between registry and record
    is INTEGRITY (and FATAL); structural-ordering issues live here.

    CUST-005 (custody entry added after SEALED) is FATAL — the chain of
    custody is broken by definition once the seal is violated.
    """
    out = []
    coc = record.get("chain_of_custody") or []

    if not coc:
        # CUST-001 already fired in _check_provenance; nothing else to check.
        return out

    # CUST-002: timestamps must be monotonically non-decreasing.
    prev_ts = None
    for i, entry in enumerate(coc, 1):
        ts = _parse_dt(entry.get("timestamp"))
        if ts and prev_ts and ts < prev_ts:
            out.append(Finding(
                "CUST-002", Severity.HIGH, Dimension.CONSISTENCY,
                f"Custody entry #{i} timestamp is earlier than entry #{i-1}. "
                "Chain of custody is not chronologically ordered.",
                {
                    "entry_index":     i,
                    "entry_timestamp": entry.get("timestamp"),
                    "prev_timestamp":  coc[i-2].get("timestamp"),
                },
            ))
        if ts:
            prev_ts = ts

    # CUST-003: every entry needs handler/badge/agency/action.
    for i, entry in enumerate(coc, 1):
        missing = [k for k in ("handler", "badge_id", "agency", "action")
                   if not entry.get(k)]
        if missing:
            out.append(Finding(
                "CUST-003", Severity.HIGH, Dimension.CONSISTENCY,
                f"Custody entry #{i} is missing required field(s): "
                f"{', '.join(missing)}.",
                {"entry_index": i, "missing_fields": missing},
            ))

    # CUST-004: long gap between consecutive entries (LOW — informational).
    for i in range(1, len(coc)):
        a = _parse_dt(coc[i-1].get("timestamp"))
        b = _parse_dt(coc[i].get("timestamp"))
        if a and b:
            gap = (b - a).total_seconds()
            if gap > 30 * 86400:
                out.append(Finding(
                    "CUST-004", Severity.LOW, Dimension.CONSISTENCY,
                    f"Gap of {int(gap // 86400)} days between custody "
                    f"entries #{i} and #{i+1}.",
                    {
                        "gap_days":         int(gap // 86400),
                        "between_entries": [coc[i-1].get("timestamp"),
                                             coc[i].get("timestamp")],
                    },
                ))

    # CUST-005: SEALED but custody entries exist after the seal event. FATAL.
    if record.get("status") == "SEALED":
        sh = record.get("status_history") or []
        seal_event = next((e for e in sh if e.get("to_status") == "SEALED"), None)
        if seal_event:
            seal_ts = _parse_dt(seal_event.get("timestamp"))
            if seal_ts:
                later = [
                    e for e in coc
                    if (t := _parse_dt(e.get("timestamp"))) and t > seal_ts
                ]
                if later:
                    out.append(Finding(
                        "CUST-005", Severity.FATAL, Dimension.CONSISTENCY,
                        f"{len(later)} custody entry(ies) added AFTER status "
                        "was set to SEALED. Chain of custody is broken — "
                        "the record's evidentiary state has been altered "
                        "after sealing.",
                        {
                            "sealed_at":             seal_event.get("timestamp"),
                            "post_seal_entry_count": len(later),
                        },
                    ))

    # CUST-012: registry case_number drift.
    if db:
        eid = record.get("evidence_id")
        reg = (db.get("evidence") or {}).get(eid) or {}
        if reg:
            reg_case = reg.get("case_number")
            rec_case = (record.get("case_info") or {}).get("case_number")
            if reg_case and rec_case and reg_case != rec_case:
                out.append(Finding(
                    "CUST-012", Severity.HIGH, Dimension.CONSISTENCY,
                    "Registry case number does not match the record's case_info.",
                    {
                        "registry_case_number": reg_case,
                        "record_case_number":   rec_case,
                    },
                ))

    # ANOM-020: identical SHA-256 already in registry under a different ID.
    # Treated as consistency rather than integrity — it's a registry/registry
    # collision, not bytes-level corruption.
    sha256 = (record.get("hashes") or {}).get("sha256")
    if db and sha256:
        hashes_idx = db.get("hashes") or {}
        other_id = hashes_idx.get(sha256)
        if other_id and other_id != record.get("evidence_id"):
            out.append(Finding(
                "ANOM-020", Severity.MEDIUM, Dimension.CONSISTENCY,
                f"Identical SHA-256 already exists in registry under {other_id}. "
                "Same byte-content registered twice — confirm this is intentional.",
                {"duplicate_of": other_id, "sha256": sha256},
            ))

    return out


# ── INTEGRITY (registry/record agreement) ─────────────────────────────────────

def _check_registry_integrity(record: dict, db: Optional[dict]) -> list:
    """
    CUST-010: registry SHA-256 disagreeing with the record's SHA-256 is FATAL.
    This is the silent-replacement attack (T2) — somebody swapped the JSON
    log for one pointing at different bytes. The registry is the second
    source of truth; if they disagree, one of them is wrong.
    """
    out = []
    if not db:
        return out
    eid = record.get("evidence_id")
    reg = (db.get("evidence") or {}).get(eid) or {}
    if not reg:
        return out
    reg_hash = reg.get("sha256")
    rec_hash = (record.get("hashes") or {}).get("sha256")
    if reg_hash and rec_hash and reg_hash != rec_hash:
        out.append(Finding(
            "CUST-010", Severity.FATAL, Dimension.INTEGRITY,
            "Registry SHA-256 does not match the evidence record's SHA-256. "
            "Either the JSON log was silently replaced or the registry was "
            "edited out of step with the record — in either case the "
            "evidentiary chain is compromised.",
            {
                "registry_sha256": reg_hash,
                "record_sha256":   rec_hash,
            },
        ))
    return out


# ── CORROBORATION ─────────────────────────────────────────────────────────────

def _check_corroboration(record: dict, audit_file: Optional[Path]) -> list:
    """
    Independent attestations: witness present, audit-trail HMAC line exists,
    custody chain has multiple handlers, collection notes / location filled
    in. Each finding here is informative — corroboration is the lowest-weight
    dimension because evidence can stand on its own merits.
    """
    out = []

    # CORR-001: witness / co-signer present?
    if not record.get("witness"):
        out.append(Finding(
            "CORR-001", Severity.MEDIUM, Dimension.CORROBORATION,
            "No witness / co-signer recorded. Ingestion is single-attested.",
            {},
        ))

    # CORR-002: custody chain has only the initial intake — no transfers.
    coc = record.get("chain_of_custody") or []
    if len(coc) <= 1:
        out.append(Finding(
            "CORR-002", Severity.LOW, Dimension.CORROBORATION,
            "Chain of custody contains only the initial intake entry; "
            "no subsequent handlers have signed off.",
            {"custody_entry_count": len(coc)},
        ))

    # TRUST-002: collection notes empty.
    coll = record.get("collection") or {}
    if _looks_like_placeholder(coll.get("notes")):
        out.append(Finding(
            "TRUST-002", Severity.LOW, Dimension.CORROBORATION,
            "Collection notes are empty or placeholder. Context for how "
            "the evidence was collected is missing.",
            {"notes_preview": (coll.get("notes") or "")[:80]},
        ))

    # TRUST-003: collection location not specified.
    if _looks_like_placeholder(coll.get("collection_location")):
        out.append(Finding(
            "TRUST-003", Severity.LOW, Dimension.CORROBORATION,
            "Collection location not specified.",
            {"collection_location": coll.get("collection_location")},
        ))

    # CORR-100 / CORR-101: audit-trail cross-check.
    # The record claims it was logged at logged_at by an investigator.
    # The audit trail (HMAC-chained, hard to forge in-place) should contain
    # an EVIDENCE_LOGGED line referencing this evidence_id. If not, the
    # record exists without an attested ingestion event.
    if audit_file is not None:
        try:
            if audit_file.exists():
                text = audit_file.read_text(encoding="utf-8", errors="replace")
                eid = record.get("evidence_id") or ""
                matched_line = None
                for line in text.splitlines():
                    if "EVIDENCE_LOGGED" in line and eid and eid in line:
                        matched_line = line
                        break

                if eid and not matched_line:
                    out.append(Finding(
                        "CORR-100", Severity.HIGH, Dimension.CORROBORATION,
                        "No EVIDENCE_LOGGED entry for this evidence ID found "
                        "in the audit trail. Record exists but its ingestion "
                        "was never HMAC-attested — possible record fabrication "
                        "or audit log truncation.",
                        {"evidence_id": eid, "audit_trail": str(audit_file.name)},
                    ))
                elif matched_line:
                    audit_ts_str = matched_line.split(" | ", 1)[0].strip()
                    audit_ts  = _parse_dt(audit_ts_str)
                    logged_at = _parse_dt(record.get("logged_at"))
                    if audit_ts and logged_at:
                        delta = abs((audit_ts - logged_at).total_seconds())
                        # ─── CORR-101 — graded severity ─────────────────────
                        #
                        # The audit_ts and logged_at should be near-identical
                        # because they are both written by the same intake
                        # call. A delta is therefore an indicator of unusual
                        # operational conditions during ingestion, NOT an
                        # accusation of tampering. The thresholds reflect
                        # engineering tolerances rather than a single
                        # forensic standard:
                        #
                        #   ≤ 60s   no finding   — within typical clock-drift
                        #                          and ingestion-latency
                        #                          variance for a single host
                        #   ≤ 300s  LOW          — small drift; multi-host
                        #                          or distributed-system
                        #                          synchronisation variance
                        #   ≤ 900s  MEDIUM       — moderate drift; warrants
                        #                          a look at the audit trail
                        #   > 900s  HIGH         — substantial drift; the
                        #                          two timestamps should be
                        #                          near-identical and aren't
                        #
                        # The five-minute / fifteen-minute boundaries are a
                        # practical engineering threshold chosen to account
                        # for clock drift, ingestion latency, and
                        # distributed-system synchronisation variance —
                        # not a claim of any specific forensic standard.
                        # A reviewer is free to recalibrate them for the
                        # operational environment in use.
                        if delta <= 60:
                            severity = None
                        elif delta <= 300:
                            severity = Severity.LOW
                            tier_note = ("Within typical clock-drift / "
                                         "ingestion-latency tolerance, but "
                                         "non-zero. Worth confirming during "
                                         "review.")
                        elif delta <= 900:
                            severity = Severity.MEDIUM
                            tier_note = ("Beyond typical engineering "
                                         "tolerance. May indicate "
                                         "operational irregularity or "
                                         "evidence handling anomalies.")
                        else:
                            severity = Severity.HIGH
                            tier_note = ("Substantial discrepancy between "
                                         "audit-trail and record timestamps "
                                         "that should be near-identical. "
                                         "May indicate operational "
                                         "irregularity or potential "
                                         "evidence handling anomalies.")
                        if severity is not None:
                            out.append(Finding(
                                "CORR-101", severity, Dimension.CORROBORATION,
                                f"Audit-trail ingestion timestamp differs "
                                f"from record's logged_at by "
                                f"{_humanize_delta(delta)}. {tier_note}",
                                {
                                    "audit_timestamp":  audit_ts_str,
                                    "record_logged_at": record.get("logged_at"),
                                    "delta_seconds":    int(delta),
                                    "tier_threshold_seconds": {
                                        "none":    60,
                                        "low":     300,
                                        "medium":  900,
                                    },
                                },
                            ))
        except OSError:
            # Audit file unreadable — skip the corroboration check rather
            # than fail the whole analysis.
            pass

    return out


# ──────────────────────────────────────────────────────────────────────────────
# Scoring helpers (v2.1)
# ──────────────────────────────────────────────────────────────────────────────

def _aggregate_penalty(findings: list) -> float:
    """
    Aggregate the weighted penalty across all non-fatal findings with
    diminishing returns applied to repeated LOW / INFO findings within
    the same (dimension, severity) bucket. This prevents many cosmetic
    issues from collapsing the score in the way the original linear sum
    permitted, while leaving HIGH / MEDIUM / CRITICAL findings at their
    full weight — those are individually meaningful and each one should
    register.

    For each bucket of n LOW or INFO findings in the same dimension:

        effective_n = 1 + log₂(n)

    so n=1 → 1.00 (no change), n=2 → 2.00, n=3 → 2.58, n=10 → 4.32. For
    MEDIUM / HIGH / CRITICAL the effective count is simply n.

    The bucket penalty is ``severity.base_penalty × effective_n`` and
    is then scaled by the dimension's penalty multiplier (a HIGH-weight
    dimension still hits harder than a LOW-weight one).

    FATAL findings short-circuit upstream and are never aggregated here;
    they are filtered out defensively in case this function is called in
    a context where the short-circuit hasn't run.
    """
    # Bucket count of findings per (dimension, severity)
    buckets: dict = {}
    for f in findings:
        if f.severity == Severity.FATAL:
            # FATAL is handled by the short-circuit; never aggregated.
            continue
        key = (f.dimension, f.severity)
        buckets[key] = buckets.get(key, 0) + 1

    total = 0.0
    for (dim, sev), n in buckets.items():
        if sev in (Severity.LOW, Severity.INFO):
            # log₂(1) = 0 → effective_n = 1, so n=1 is unchanged
            effective_n = 1.0 + math.log2(n)
        else:
            effective_n = float(n)
        total += sev.base_penalty * effective_n * dim.penalty_multiplier
    return total


def _derive_confidence(classification: Classification,
                       findings: list,
                       score: int) -> tuple:
    """
    Derive the confidence band from classification AND finding distribution.

    The classification gives the base band; this function may adjust it
    DOWNWARD (never upward) when signals indicate that the headline score
    is less decisive than the band alone would suggest. Adjustment factors
    (any one triggers a single-step downgrade):

      high_finding_density   — three or more MEDIUM / HIGH / CRITICAL
                               findings indicate multiple substantive
                               concerns even when the score survives.
      wide_dimension_spread  — four or more dimensions affected by
                               non-INFO findings, i.e. problems are not
                               localized to one aspect of the record.
      borderline_score       — score within three points of the next-lower
                               classification threshold, suggesting the
                               assigned band is unstable.

    Confidence is never adjusted upward: the static classification → band
    mapping is the best-case interpretation of the score, and these signals
    can only weaken it. INVALID short-circuits to "Invalid" regardless.

    Returns
    -------
    (confidence_band, factor_list)
        confidence_band : one of "High", "Medium", "Low", "Very Low",
                          "Invalid"
        factor_list     : list of factor names that triggered (possibly
                          empty if no downgrade was applied)
    """
    if classification == Classification.INVALID:
        return "Invalid", []

    base = _CONFIDENCE_FROM_CLASS[classification.value]
    factors: list = []

    # Substantive findings (excludes LOW, INFO, FATAL — FATAL never reaches
    # here because INVALID short-circuited above).
    substantive = sum(
        1 for f in findings
        if f.severity in (Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL)
    )
    if substantive >= 3:
        factors.append("high_finding_density")

    # Dimensions touched by anything more substantive than INFO.
    dims_touched = {
        f.dimension for f in findings
        if f.severity != Severity.INFO
    }
    if len(dims_touched) >= 4:
        factors.append("wide_dimension_spread")

    # Score within three points of the next-lower band edge.
    # Thresholds match the classification bands (90/70/50).
    for threshold in (90, 70, 50):
        if threshold <= score < threshold + 3:
            factors.append("borderline_score")
            break

    if not factors:
        return base, factors

    # Single-step downgrade. Very Low is the floor.
    downgrade = {
        "High":     "Medium",
        "Medium":   "Low",
        "Low":      "Very Low",
        "Very Low": "Very Low",
    }
    return downgrade[base], factors


# ──────────────────────────────────────────────────────────────────────────────
# Main entry point
# ──────────────────────────────────────────────────────────────────────────────

def analyze_record(record: dict,
                   db: Optional[dict] = None,
                   audit_file: Optional[Path] = None) -> ReliabilityReport:
    """
    Run the full reliability analysis suite against an evidence record.

    Workflow (mirrors the eight-step forensic flow):
      1. Verify integrity            — _check_integrity_history,
                                       _check_registry_integrity
      2. Validate signature          — _check_authenticity (PROV-003/INT-101)
      3. Evaluate provenance         — _check_provenance
      4. Check timeline consistency  — _check_temporal_validity
      5. Compare evidence            — _check_corroboration (audit, witness)
      6. Detect anomalies            — _check_integrity_artifacts
      7. Score + classify            — fatal short-circuit OR weighted sum
                                       with diminishing returns for repeated
                                       LOW / INFO findings (v2.1)
      8. Derive confidence           — base band from classification with
                                       downward adjustment from finding
                                       distribution (v2.1)
      9. Generate explanation        — findings sorted, summary, dimensions,
                                       confidence_factors, limitations

    Arguments:
      record     — evidence record dict (as written to evidence_logs/*.json)
      db         — optional registry dict (enables cross-record checks)
      audit_file — optional Path to audit_trail.log (enables corroboration
                   check that the ingestion event was HMAC-attested)

    Returns a ReliabilityReport with score, classification, dimensions,
    findings, derived confidence band, and the fixed framework limitations.
    Fatal findings invalidate the record outright (score=0,
    classification=INVALID); non-fatal findings reduce the score via
    dimension-weighted penalties.
    """
    findings: list = []
    # The order here doesn't affect the score but does affect the order
    # checks are listed for debugging. Integrity first since it can short-
    # circuit the rest of the reasoning.
    findings += _check_integrity_history(record)
    findings += _check_registry_integrity(record, db)
    findings += _check_authenticity(record, db)
    findings += _check_provenance(record)
    findings += _check_consistency(record, db)
    findings += _check_temporal_validity(record)
    findings += _check_corroboration(record, audit_file)
    findings += _check_integrity_artifacts(record, db)

    # Fatal short-circuit. A fatal finding means the record is INVALID
    # regardless of how clean every other dimension looks. This is the
    # whole point of having a FATAL tier — preserving the difference
    # between "evidence is weak" and "bytes do not match".
    fatal_codes = [f.code for f in findings if f.severity == Severity.FATAL]

    if fatal_codes:
        score          = 0
        classification = Classification.INVALID
    else:
        # Weighted penalty with diminishing returns on repeated LOW/INFO
        # findings in the same dimension. Mean dimension multiplier is 1.0
        # by construction, so the dimension weighting itself doesn't inflate
        # or deflate overall harshness.
        total_penalty = _aggregate_penalty(findings)
        # int() truncates rather than rounds, which is the conservative
        # choice in a forensic context: a borderline record never benefits
        # from rounding up.
        score = max(0, int(100 - total_penalty))

        if   score >= 90: classification = Classification.RELIABLE
        elif score >= 70: classification = Classification.MODERATELY_RELIABLE
        elif score >= 50: classification = Classification.LOW_RELIABILITY
        else:             classification = Classification.QUESTIONABLE

    # Per-dimension subscore: unweighted, for diagnostics. Shows the
    # reviewer where the score is being dragged down, independent of
    # the weighting that produced the headline number.
    dim_findings: dict = {d: [] for d in Dimension}
    for f in findings:
        dim_findings[f.dimension].append(f)
    dimensions: dict = {}
    for d in Dimension:
        fs = dim_findings[d]
        # If any finding in this dimension is FATAL, the dimension's
        # subscore is 0 — anything else would understate the failure.
        if any(x.severity == Severity.FATAL for x in fs):
            subscore = 0
        else:
            penalty = sum(x.severity.base_penalty for x in fs)
            subscore = max(0, 100 - penalty)
        dimensions[d.value] = DimensionScore(
            name=d.value,
            subscore=subscore,
            weight=d.weight,
            principle=d.principle,
            finding_count=len(fs),
        )

    # Summary tallies — always include every severity even if zero so the
    # downstream JSON has a stable schema.
    summary = {s.value: 0 for s in Severity}
    for f in findings:
        summary[f.severity.value] += 1

    # Stable sort: severity (FATAL first), then dimension, then code.
    _sev_rank = {s.value: i for i, s in enumerate(Severity)}
    findings.sort(key=lambda f: (_sev_rank[f.severity.value],
                                  f.dimension.value, f.code))

    # Derived confidence band (v2.1): begins from the classification → band
    # mapping and may be adjusted downward by finding distribution. Factors
    # that triggered the adjustment are emitted in the report so a reviewer
    # can see the reasoning.
    confidence, confidence_factors = _derive_confidence(
        classification, findings, score
    )

    return ReliabilityReport(
        evidence_id=record.get("evidence_id", "UNKNOWN"),
        score=score,
        confidence=confidence,
        classification=classification.value,
        methodology_version=METHODOLOGY_VERSION,
        generated_at=_now_iso(),
        findings=findings,
        summary=summary,
        dimensions=dimensions,
        fatal_findings=fatal_codes,
        confidence_factors=confidence_factors,
        limitations=LIMITATIONS,
    )


# ──────────────────────────────────────────────────────────────────────────────
# Output formatters
# ──────────────────────────────────────────────────────────────────────────────

def format_report_text(report: ReliabilityReport) -> str:
    """
    Plain-text report block suitable for appending to the human-readable
    evidence_logs/*_report.txt file.
    """
    W    = 78
    hdiv = "=" * W
    div  = "-" * W

    nonzero = [f"{n} {sev}" for sev, n in report.summary.items() if n > 0]
    summary_line = ", ".join(nonzero) if nonzero else "none"

    # If confidence was adjusted downward by finding distribution, annotate
    # the band so a reader can see why it's lower than classification alone
    # would suggest.
    conf_factors = list(getattr(report, "confidence_factors", []) or [])
    if conf_factors:
        conf_line = (f"{report.confidence}  "
                     f"(adjusted: {', '.join(conf_factors)})")
    else:
        conf_line = report.confidence

    lines = [
        hdiv,
        "  EVIDENCE RELIABILITY ANALYSIS",
        hdiv,
        f"  Evidence ID         : {report.evidence_id}",
        f"  Reliability Score   : {report.score} / 100",
        f"  Classification      : {report.classification}",
        f"  Confidence Band     : {conf_line}",
        f"  Methodology Version : v{report.methodology_version}",
        f"  Generated At        : {report.generated_at}",
        "",
        f"  Findings ({len(report.findings)} total): {summary_line}",
    ]

    if report.fatal_findings:
        lines.append("")
        lines.append("  ** FATAL findings present — record is classified INVALID **")
        for code in report.fatal_findings:
            lines.append(f"     - {code}")

    lines.append("")
    lines.append(div)
    lines.append("  DIMENSION BREAKDOWN")
    lines.append(div)
    for name, ds in report.dimensions.items():
        lines.append(
            f"  {name:<20s}  subscore={ds.subscore:>3d}/100  "
            f"weight={ds.weight:.2f}  findings={ds.finding_count}"
        )
        lines.append(f"    └─ {ds.principle}")
    lines.append("")

    if not report.findings:
        lines += [div, "  No reliability concerns detected.", ""]
    else:
        # Group findings by dimension preserving Dimension enum order.
        by_dim: dict = {d.value: [] for d in Dimension}
        for f in report.findings:
            by_dim[f.dimension.value].append(f)

        for d in Dimension:
            fl = by_dim[d.value]
            if not fl:
                continue
            lines += [div, f"  {d.value}  ({d.principle})", div]
            for f in fl:
                lines.append(f"  [{f.severity.value:<8}] {f.code}  {f.message}")
                for k, v in f.evidence.items():
                    val_str = str(v)
                    if len(val_str) > 100:
                        val_str = val_str[:97] + "..."
                    lines.append(f"             {k} = {val_str}")
                lines.append("")

    # Framework limitations footer — travels with every emitted report so a
    # consumer reading the score sees its declared constraints alongside it.
    limitations = getattr(report, "limitations", LIMITATIONS) or LIMITATIONS
    lines.append(div)
    lines.append("  FRAMEWORK LIMITATIONS")
    lines.append(div)
    for i, statement in enumerate(limitations, 1):
        # Two-space hanging indent for wrapped continuations.
        prefix = f"  L{i}. "
        lines.append(f"{prefix}{statement}")
    lines += ["", hdiv, ""]
    return "\n".join(lines)


def format_report_rich(report: ReliabilityReport, console) -> None:
    """
    Pretty-print the report to a Rich console. Falls back to plain text if
    Rich's Panel is unavailable.
    """
    from rich.panel import Panel
    from rich.table import Table

    # Panel border colour reflects classification, not raw score.
    border_color = {
        "RELIABLE":            "green",
        "MODERATELY_RELIABLE": "yellow",
        "LOW_RELIABILITY":     "red",
        "QUESTIONABLE":        "red",
        "INVALID":             "bright_red",
    }.get(report.classification, "white")

    score_style = {
        "RELIABLE":            "bold green",
        "MODERATELY_RELIABLE": "bold yellow",
        "LOW_RELIABILITY":     "bold red",
        "QUESTIONABLE":        "bold red",
        "INVALID":             "bold white on red",
    }.get(report.classification, "white")

    if any(n > 0 for n in report.summary.values()):
        summary_str = "  ".join(
            f"[{Severity(sev).rich_style}]{n} {sev}[/]"
            for sev, n in report.summary.items() if n > 0
        )
    else:
        summary_str = "[green]none[/green]"

    conf_factors = list(getattr(report, "confidence_factors", []) or [])
    if conf_factors:
        confidence_str = (f"{report.confidence}  "
                          f"[dim](adjusted: {', '.join(conf_factors)})[/dim]")
    else:
        confidence_str = report.confidence

    header_lines = [
        f"[white]Evidence ID:[/white]     {report.evidence_id}",
        f"[white]Score:[/white]           [{score_style}]{report.score} / 100[/{score_style}]",
        f"[white]Classification:[/white]  [{score_style}]{report.classification}[/{score_style}]",
        f"[white]Confidence:[/white]      {confidence_str}",
        f"[white]Methodology:[/white]     v{report.methodology_version}",
        f"[white]Generated:[/white]       {report.generated_at}",
        "",
        f"[white]Findings ({len(report.findings)}):[/white] {summary_str}",
    ]
    if report.fatal_findings:
        header_lines.append("")
        header_lines.append(
            f"[bold white on red] FATAL findings — record is INVALID [/]"
        )
        for code in report.fatal_findings:
            header_lines.append(f"  [red]• {code}[/red]")

    console.print(Panel("\n".join(header_lines),
                        title="[bold cyan]Evidence Reliability Analysis[/bold cyan]",
                        border_style=border_color))

    # Dimension breakdown as a small table.
    table = Table(title="Dimension breakdown", show_lines=False, header_style="bold cyan")
    table.add_column("Dimension")
    table.add_column("Subscore", justify="right")
    table.add_column("Weight",   justify="right")
    table.add_column("Findings", justify="right")
    table.add_column("Forensic principle")
    for name, ds in report.dimensions.items():
        subscore_style = (
            "green" if ds.subscore >= 90
            else "yellow" if ds.subscore >= 70
            else "red"
        )
        table.add_row(
            name,
            f"[{subscore_style}]{ds.subscore}/100[/{subscore_style}]",
            f"{ds.weight:.2f}",
            str(ds.finding_count),
            ds.principle,
        )
    console.print(table)

    if not report.findings:
        console.print("\n[green][+] No reliability concerns detected.[/green]")
    else:
        by_dim: dict = {d.value: [] for d in Dimension}
        for f in report.findings:
            by_dim[f.dimension.value].append(f)

        for d in Dimension:
            fl = by_dim[d.value]
            if not fl:
                continue
            console.print(
                f"\n[bold cyan]── {d.value}[/bold cyan]  "
                f"[dim]({d.principle})[/dim]"
            )
            for f in fl:
                tag = f"[{f.severity.rich_style}][ {f.severity.value:<8} ][/]"
                console.print(f"  {tag} [white]{f.code}[/white]  {f.message}")
                for k, v in f.evidence.items():
                    val_str = str(v)
                    if len(val_str) > 100:
                        val_str = val_str[:97] + "..."
                    console.print(f"             [dim]{k}[/dim] = [dim]{val_str}[/dim]")

    # Framework limitations — always shown, end-of-report.
    limitations = getattr(report, "limitations", LIMITATIONS) or LIMITATIONS
    limit_body = "\n".join(f"L{i}. {s}" for i, s in enumerate(limitations, 1))
    console.print(Panel(
        limit_body,
        title="[bold cyan]Framework limitations[/bold cyan]",
        border_style="dim",
    ))
    console.print()
