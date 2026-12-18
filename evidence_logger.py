"""
╔══════════════════════════════════════════════════════════════════════════════╗
║         DIGITAL EVIDENCE CHAIN OF CUSTODY LOGGING SYSTEM  v11.0              ║
║         For Forensic & Legal Use — Python 3.9+                               ║
╚══════════════════════════════════════════════════════════════════════════════╝

─── THREAT MODEL (short form — see THREAT_MODEL.md for the full version) ────

  ASSETS (what we protect, in priority order):
    1. Integrity of evidence records  — hash + signature must detect tampering
    2. Integrity of the audit trail   — HMAC chain must detect forged entries
    3. Authenticity of the signer     — private key must not be forgeable
    4. Confidentiality of the PIN     — hashed at rest, never logged

  ATTACKERS WE DEFEND AGAINST:
    A. Local unprivileged user on the workstation — can read any world-readable
       file but not files owned by the investigator at mode 0o600.
    B. An investigator who later wants to retroactively alter or insert records
       (insider tampering) but does NOT have the private-key passphrase.
    C. A remote attacker who obtains a COPY of the evidence directory (e.g.,
       exfiltrated backup) but does not have live access to the workstation's
       env vars or OS keyring.

  ATTACKERS EXPLICITLY OUT OF SCOPE:
    • Root / Administrator on the workstation — they can read memory and bypass
      any user-space protection. This tool is not a defense against a
      compromised host.
    • An attacker who has BOTH the passphrase AND the private-key file — at
      that point they are indistinguishable from the legitimate investigator.
    • Physical-device timing / side-channel attacks on the bcrypt check.

  KEY SECURITY INVARIANTS (enforced in code):
    • Audit-trail HMAC key and private-key passphrase come from DIFFERENT
      sources (file vs. env/keyring/user) — one leak does not compromise both.
    • PIN check hard-fails and exits if bcrypt is absent — no silent bypass.
    • A timestamp is marked "legally_trusted: false" unless a real RFC 3161
      TSA confirmed it. Simulated mode requires explicit user confirmation.
    • Private-key encryption passphrase is never stored on disk alongside the
      key. Re-entry (or env / keyring) is required on every key load.

─── Security Hardening (v5 changes) ───────────────────────────────────────────
  • Signing algorithm upgraded from RSA-2048-PSS/SHA-256 to Ed25519 for new
    keys. Existing RSA keys continue to sign/verify for backward compatibility
  • Private-key passphrase now sourced INDEPENDENTLY of the audit HMAC key:
    1st env var EVD_KEY_PASSPHRASE, 2nd OS keyring, 3rd interactive getpass.
    Legacy HMAC-derived passphrase only used for one-time migration
  • Missing bcrypt now hard-exits on any sensitive command (was: silent bypass)
  • RFC 3161 simulated fallback requires explicit "YES" confirmation; records
    include a "legally_trusted" boolean; reports emit a banner when false
  • Added `EVD_TSA_CONFIRM_SIMULATED=1` to pre-confirm for automated pipelines

─── v4 Security Hardening (retained) ─────────────────────────────────────────
  • Constant-time PIN comparison (bcrypt.checkpw)
  • PIN complexity: ≥8 chars, ≥2 character classes
  • Path-traversal guard on all user-supplied paths
  • Atomic writes (temp-file + rename) for registry, config, logs, keys
  • Audit HMAC key kept in a persistent file. (v11: each line is also chained
    to the previous via a PREV field + SEQ number inside the MAC'd body, so
    deletion/reordering of whole lines is detectable — see the audit() block.)
  • TSA URL allowlist check before requests
  • 0o600 on private key and PIN hash
  • Input sanitization: length caps, pipe-char removal (audit delimiter safety)
  • Detached signature covers evidence_id + timestamp + sha256
  • JSON logs written atomically, mode 0o640
  • Exception messages never leak internal paths to untrusted output
  • MD5 kept only for legacy interop; flagged WEAK in output

─── v6 Security Hardening (incremental) ─────────────────────────────────────
  • Removed fake "memory-wiping" code. Python strings/bytes are immutable;
    `pin = "0" * len(pin)` didn't overwrite anything. See the HONEST
    DISCLAIMER block below — we no longer claim what we can't deliver.
  • Registry is now tamper-evident: evidence_registry.json.mac (HMAC-SHA512
    over canonical JSON) verified on every load, written on every save.
  • Audit trail + registry integrity verified on startup (configurable).
  • All file permissions centralized in FILE_MODES; _enforce_permissions()
    walks known files on every run so drift is corrected.
  • Audit trail append now goes through _secure_append(), which enforces
    0o600 before writing (was inheriting the process umask).
  • Rotating log handlers chmod their output files to 0o600 at creation.

─── v7 Changes (PDF metadata embedding) ─────────────────────────────────────
  • PAdES PDFs now carry a populated Document Information dictionary
    (/Title, /Author, /Subject, /Keywords, /Creator, /Producer,
    /CreationDate, /ModDate) AND an XMP metadata stream with Dublin Core,
    XMP Basic, Adobe PDF, and a custom forensic namespace (evd:).
  • The custom evd: namespace exposes evidenceId, schemaVersion, caseNumber,
    caseClassification, status, sha256, signatureAlgorithm, padesTarget-
    Level, tsaStatus, legallyTrusted, custodyEntryCount, hasWitness, etc.,
    so downstream tools can grep PDFs by case# / evidence-ID / hash without
    parsing the embedded JSON.
  • Metadata is written to the same incremental-update revision as the
    embedded attachments, BEFORE the PAdES signing pass — which means the
    metadata is covered by the same signature byte range that already
    protected attachments, with no new tamper surface introduced.
  • All record values flowing into Info entries and XMP elements are
    XML-escaped (control chars stripped, html.escape with quote=True) and
    length-capped per field.
  • schema_version on new records bumped from "5.0" to "7.0". (Note: v6
    records claimed "5.0" too — that was a drift bug from the v5→v6
    transition; "7.0" is the first accurate post-fix value.)

─── v8.0 Changes (Evidence Reliability Analysis Engine) ─────────────────────
  • New companion module evidence_reliability.py evaluates how *believable*
    a record is — separate from the cryptographic integrity check that
    `verify` performs. A record can be cryptographically INTACT but score
    poorly on reliability when EXIF / filesystem / audit timestamps don't
    agree, when the chain of custody is broken, or when the registry's
    SHA-256 doesn't match the record's own.
  • Five evaluation categories: CONSISTENCY (cross-source timestamp checks),
    PROVENANCE (TSA + signature), CORROBORATION (witness + audit-trail
    attestation), ANOMALY (anti-forensic indicators), TRUSTWORTHINESS
    (placeholder / missing fields).
  • Scoring is transparent: each finding has a fixed point weight
    (CRITICAL −30, HIGH −15, MEDIUM −7, LOW −3) subtracted from 100. A
    reviewer can audit *why* a score is what it is.
  • New CLI command `analyze <log>` runs the engine and persists the report
    to the record's `reliability_reports` array (append-only). The JSON log
    itself isn't re-signed, but every analysis emits a `RELIABILITY_ANALYZED`
    line into the HMAC-chained audit trail — that is the integrity anchor.
  • Auto-snapshot at intake (config `auto_reliability_check`, default on)
    captures a baseline reliability report BEFORE the PAdES signing pass,
    so the report ends up inside the same byte-range the PAdES signature
    covers.
  • New CORR-100 / CORR-101 findings cross-check that an `EVIDENCE_LOGGED`
    line for the record's evidence_id exists in audit_trail.log and that
    its timestamp matches the record's logged_at. This detects records
    whose ingestion was never HMAC-attested — i.e. forged records.

─── v9.0 Changes (Modular split + package reorganization) ───────────────────
  • The monolithic pades_evidence_pdf.py (~2,500 lines, three concerns
    mixed: ReportLab rendering, metadata embedding, PAdES signing) has
    been split into four single-purpose modules:
      - pdf/evidence_report_pdf.py    pure ReportLab body rendering
      - pdf/evidence_pdf_metadata.py  Info dict + XMP stamping
      - pdf/evidence_pades_sign.py    async PAdES B/B-T/B-LTA signing
      - pdf/pades_evidence_pdf.py     thin orchestrator wiring the above
    Each pipeline stage is independently testable and has its own CLI.
  • Flat top-level layout has been grouped into purpose-named packages:
      pdf/    PDF generation pipeline (the 4 modules above)
      core/   shared infrastructure — evidence_pki, evidence_reliability
      tests/  unit + integration tests
      tools/  diagnostic / inspection utilities
    evidence_logger.py stays at the project root.
  • BREAKING — import paths changed:
      `from pades_evidence_pdf import generate_pades_pdf`
        → `from pdf import generate_pades_pdf`
      `import evidence_pki`         → `from core import evidence_pki`
      `import evidence_reliability` → `from core import evidence_reliability`
    The on-disk JSON schema is unchanged (still schema_version "7.0"), so
    v7/v8-produced records load and verify against v9 code without any
    migration step.
  • pdf/__init__.py uses PEP 562 __getattr__ for lazy attribute loading
    of the four re-exported names (generate_pades_pdf, DEFAULT_TSA_URL,
    EVD_XMP_NAMESPACE, PKI_AVAILABLE), so `python -m pdf.<submodule>`
    runs without runpy's "already in sys.modules" RuntimeWarning.
  • Metadata helpers (pdf_date_string, xml_escape, build_info_dict_entries,
    build_xmp_packet) are now part of pdf.evidence_pdf_metadata's public
    surface. tests/test_metadata.py imports them directly instead of the
    v7 workaround that read the source text and exec'd between section
    markers.
  • PDF_PRODUCER bumped from "v7.0" to "v9.0"; PDF_CREATOR_TOOL updated
    from "evidence_logger.py + pades_evidence_pdf.py" to
    "evidence_logger.py + pdf.pades_evidence_pdf" to reflect the new
    package-qualified module path. These strings appear in every PAdES
    PDF's metadata — PDFs signed by v7/v8 code still carry their original
    values, which is correct (those PDFs were not produced by v9 code).

─── v10.0 Changes (Reliability engine v2.0) ─────────────────────────────────
  • The single 0–100 reliability score is now a weighted aggregate over six
    independent dimensions, each tied to an established forensic principle:
      INTEGRITY          0.30   Admissibility       (best-evidence rule)
      AUTHENTICITY       0.20   Non-repudiation     (signer accountability)
      PROVENANCE         0.20   Chain of custody    (handler traceability)
      CONSISTENCY        0.15   Internal coherence  (cross-source agreement)
      TEMPORAL_VALIDITY  0.10   Event reconstruction (timeline coherence)
      CORROBORATION      0.05   Completeness        (independent attestation)
    Each finding's penalty is multiplied by (weight / mean_weight), so an
    INTEGRITY finding hits harder than a CORROBORATION finding by exactly
    the weight ratio. Per-dimension subscores ship in the report so a
    reviewer can see *which* dimension dragged the score down.
  • New FATAL severity above CRITICAL. Any single FATAL finding short-
    circuits the weighted math and forces score = 0, classification =
    INVALID. The fatal set is currently:
      INT-100   prior integrity check recorded TAMPERED
      INT-101   prior integrity check recorded invalid signature
      CUST-001  chain of custody is empty
      CUST-005  custody entry added AFTER the record was sealed
      CUST-010  registry SHA-256 disagrees with record's own
      CONS-100  logged_at is in the future
      PROV-003  no signature on the record
    Everything else remains a graded penalty. Reliability v1 would happily
    emit "72/100, Medium confidence" for a record whose registry hash had
    been silently replaced — which is forensically absurd. v2 closes that.
  • Five-band classification (RELIABLE ≥90, MODERATELY_RELIABLE ≥70,
    LOW_RELIABILITY ≥50, QUESTIONABLE <50, INVALID = any FATAL). The
    legacy `confidence` string is still emitted, derived from the band.
    This is a DECISION-SUPPORT classification, not a proof of truth — it
    tells a reviewer where to look first, not what to conclude.
  • verify_integrity() now persists its result into
    record["integrity_checks"] and re-writes the JSON log. Tamper events
    therefore leave indelible scars: a single past TAMPERED verification
    will fire INT-100 on every subsequent reliability analysis. Atomic
    write; write failure is logged but does not mask the verification
    result itself.
  • `analyze` exits with status 3 when classification is INVALID,
    distinct from "engine unavailable" (status 2). Scripted forensic
    pipelines and CI can detect a structurally-broken record without
    parsing the report.
  • The audit line for RELIABILITY_ANALYZED now includes the
    classification, not just the numeric score — so a tampered record
    leaves a clear breadcrumb in the HMAC-chained trail.
  • Inline rendering in export_human_readable() now surfaces
    classification, a per-dimension breakdown table, and any fatal
    findings. Falls through silently for legacy v1 reports stored in
    older records (back-compat preserved).
  • Backwards compatible JSON. All v1 keys remain (score, confidence,
    findings[].category, summary, …); new keys are additive
    (classification, dimensions, fatal_findings, findings[].dimension).
    The Category enum is now an alias for Dimension. Existing v1 reports
    inside older records still load and render correctly.
  • PDF_PRODUCER bumped from "v9.0" to "v10.0" to keep the producer
    string consistent with the tool's headline version (per the v9.0
    convention). PDFs signed by older code retain their original
    producer values.
  • Intake-time ordering fix: the EVIDENCE_LOGGED audit line is now
    emitted BEFORE the auto-reliability snapshot. Previously the snapshot
    ran first, then PAdES signed, then EVIDENCE_LOGGED was written — so
    CORR-100 ("no audit attestation found") fired HIGH on every fresh
    intake and the score that got persisted into the record was ~5 points
    lower than what the user would see by running `analyze` standalone a
    moment later. Same data, different number. The reorder is safe: the
    audit line was never inside the PAdES byte-range, and PAdES signing
    never gated on it.

─── Memory hygiene — HONEST DISCLAIMER ──────────────────────────────────────

  In CPython:
    • `str` and `bytes` are immutable. `pin = "0" * len(pin)` does NOT
      overwrite the original object's bytes; it binds the name to a new
      object and leaves the old one on the heap until GC reclaims it.
    • `del` decrements a refcount; it does not erase memory.
    • Even `bytearray` — which IS mutable — does not defend against OS swap,
      core dumps, /proc/<pid>/mem, attached debuggers, or ptrace. And Python's
      internal buffers (readline, getpass, string interning) keep their own
      copies that user code cannot reach.

  So: secrets live in Python memory for the duration of the process and we
  rely on (a) the process terminating promptly after use, (b) the OS not
  being compromised (root is out of scope — see THREAT_MODEL.md), and (c)
  0o600 on the on-disk copies.

  If your threat model genuinely requires memory protection you need a
  hardware token / HSM / mlocked secure-memory library — that is a different
  system from this one.

─── Logging (v4, unchanged in v5/v6) ──────────────────────────────────────────
  • stdlib `logging` integrated alongside Rich console output
  • Rotating log handler (10 MB × 5 backups) for application-level logs
  • Structured JSON log records (severity, module, function, line number)
  • Separate security-event log (security_events.log) for PIN / key activity
  • Audit trail entries include session UUID for correlation
  • HMAC chain uses SHA-512
  • Log integrity verifier command (`verify-audit`)
  • Every registry mutation logged with before/after snapshot (diff)
"""
 
import os
import sys
import json
import hmac
import hashlib
import base64
import socket
import datetime
import argparse
import uuid
import shutil
import re
import wave
import getpass
import logging
import logging.handlers
import tempfile
import stat
import secrets
from pathlib import Path
from typing import Optional
 
# ── Optional deps ──────────────────────────────────────────────────────────────
try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa, padding, ed25519
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.exceptions import InvalidSignature
    CRYPTO_AVAILABLE = True
except ImportError:
    CRYPTO_AVAILABLE = False
 
try:
    import bcrypt
    BCRYPT_AVAILABLE = True
except ImportError:
    BCRYPT_AVAILABLE = False

try:
    import keyring as _keyring_lib
    KEYRING_AVAILABLE = True
except ImportError:
    KEYRING_AVAILABLE = False
 
try:
    import requests
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False
 
# asn1crypto's TSP parser lets us actually validate an RFC 3161 response
# (status granted + messageImprint matches our hash) instead of trusting an
# HTTP 200 blindly. Guarded so the CLI still runs if asn1crypto is absent.
try:
    from asn1crypto import tsp as _asn1_tsp
    ASN1_TSP_AVAILABLE = True
except ImportError:
    ASN1_TSP_AVAILABLE = False
 
try:
    from PIL import Image
    from PIL.ExifTags import TAGS, GPSTAGS
    PILLOW_AVAILABLE = True
except ImportError:
    PILLOW_AVAILABLE = False
 
PADES_AVAILABLE = False
try:
    from pdf import generate_pades_pdf
    PADES_AVAILABLE = True
except Exception:
    PADES_AVAILABLE = False

# Evidence Reliability Analysis Engine (v8.0) — optional, but enabled by default.
# Same guard pattern as PADES_AVAILABLE above: catch any failure during import so
# the rest of the CLI still works if the module is missing or broken.
RELIABILITY_AVAILABLE = False
try:
    from core import evidence_reliability as _reliability
    RELIABILITY_AVAILABLE = True
except Exception:
    RELIABILITY_AVAILABLE = False
 
try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.prompt import Prompt, Confirm
    from rich import box
    RICH_AVAILABLE = True
    console = Console()
except ImportError:
    RICH_AVAILABLE = False
 
# ── Directory layout ──────────────────────────────────────────────────────────
BASE_DIR    = Path(__file__).resolve().parent
INTAKE_DIR  = BASE_DIR / "intake"
LOG_DIR     = BASE_DIR / "evidence_logs"
KEY_DIR     = BASE_DIR / "keys"
CASES_DIR   = BASE_DIR / "cases"
DB_FILE     = BASE_DIR / "evidence_registry.json"
DB_MAC_FILE = BASE_DIR / "evidence_registry.json.mac"   # tamper-evident MAC sibling
CONFIG_FILE = BASE_DIR / "config.json"
AUDIT_FILE  = BASE_DIR / "audit_trail.log"
SEC_LOG     = BASE_DIR / "security_events.log"
APP_LOG     = BASE_DIR / "app.log"
PIN_FILE    = KEY_DIR  / "investigator_pin.hash"
PIN_LOCK_FILE = KEY_DIR / "pin_lockout.json"   # v11: persistent failed-attempt state
HMAC_KEY_FILE = KEY_DIR / "audit_hmac.key"   # persistent HMAC secret
 
# ── Constants ─────────────────────────────────────────────────────────────────
TSA_ALLOWLIST = {
    "http://timestamp.digicert.com",
    "http://timestamp.sectigo.com",
    "http://tsa.starfieldtech.com",
    "http://timestamp.apple.com/ts01",
}
TSA_URL = "http://timestamp.digicert.com"
 
SUPPORTED_EXTENSIONS = {".png", ".jpg", ".jpeg", ".wav"}
# Single source of truth for the on-disk record schema version. v11 reconciles
# the long-standing drift where log_evidence() wrote "8.0" while docs claimed
# "7.0". The current schema (with integrity_checks[] and reliability_reports[])
# is 8.0; this constant is the only place it is defined.
SCHEMA_VERSION = "8.0"
EVIDENCE_STATUSES    = ["ACTIVE", "ANALYZED", "RETURNED", "DESTROYED", "SEALED"]
STATUS_COLORS        = {
    "ACTIVE": "green", "ANALYZED": "cyan", "RETURNED": "yellow",
    "DESTROYED": "red", "SEALED": "magenta",
}
 
# Max lengths for metadata inputs (prevents log injection / oversized records)
_MAX_FIELD  = 256
_MAX_NOTE   = 2048
_MAX_PATH   = 4096
 
# Session UUID – ties all audit entries in one run together
SESSION_ID = str(uuid.uuid4())
 
BANNER = """
╔══════════════════════════════════════════════════════════════════════════════╗
║  ██████╗ ██╗ ██████╗ ██╗    ███████╗██╗   ██╗██╗██████╗ ███████╗███╗  ██╗    ║
║  ██╔══██╗██║██╔════╝ ██║    ██╔════╝██║   ██║██║██╔══██╗██╔════╝████╗ ██║    ║
║  ██║  ██║██║██║  ███╗██║    █████╗  ██║   ██║██║██║  ██║█████╗  ██╔██╗██║    ║
║  ██║  ██║██║██║   ██║██║    ██╔══╝  ╚██╗ ██╔╝██║██║  ██║██╔══╝  ██║╚████║    ║
║  ██████╔╝██║╚██████╔╝██║    ███████╗ ╚████╔╝ ██║██████╔╝███████╗██║ ╚███║    ║
║  ╚═════╝ ╚═╝ ╚═════╝ ╚═╝    ╚══════╝  ╚═══╝  ╚═╝╚═════╝ ╚══════╝╚═╝  ╚══╝    ║
║                                                                              ║
║         Chain of Custody • Digital Signature • RFC 3161 Timestamp  v11.0     ║
╚══════════════════════════════════════════════════════════════════════════════╝
"""
 
# ── Logging setup ─────────────────────────────────────────────────────────────
 
def _setup_logging() -> None:
    """
    Configure two rotating file handlers:
      • app.log          – INFO+ for general application activity
      • security_events.log – WARNING+ for all security-relevant events
    Both emit structured JSON lines for easy parsing.
    """
    class JsonFormatter(logging.Formatter):
        def format(self, record: logging.LogRecord) -> str:
            doc = {
                "ts":       datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
                "level":    record.levelname,
                "session":  SESSION_ID,
                "module":   record.module,
                "func":     record.funcName,
                "line":     record.lineno,
                "message":  record.getMessage(),
            }
            if record.exc_info:
                doc["exc"] = self.formatException(record.exc_info)
            return json.dumps(doc, ensure_ascii=False)
 
    fmt = JsonFormatter()
    root = logging.getLogger("evd")
    root.setLevel(logging.DEBUG)
 
    # App rotating log
    try:
        ah = logging.handlers.RotatingFileHandler(
            APP_LOG, maxBytes=10 * 1024 * 1024, backupCount=5, encoding="utf-8"
        )
        ah.setLevel(logging.INFO)
        ah.setFormatter(fmt)
        root.addHandler(ah)
        # Enforce permissions at creation (mode must match FILE_MODES["app_log"]
        # defined later in the file). _enforce_permissions() corrects drift.
        if APP_LOG.exists():
            try:
                os.chmod(APP_LOG, 0o640)
            except OSError:
                pass
    except OSError:
        pass  # directory may not exist yet; ensured later in ensure_folders()

    # Security-events log (separate file, WARNING+)
    try:
        sh = logging.handlers.RotatingFileHandler(
            SEC_LOG, maxBytes=5 * 1024 * 1024, backupCount=10, encoding="utf-8"
        )
        sh.setLevel(logging.WARNING)
        sh.setFormatter(fmt)
        root.addHandler(sh)
        if SEC_LOG.exists():
            try:
                os.chmod(SEC_LOG, 0o600)
            except OSError:
                pass
    except OSError:
        pass
 
_setup_logging()
_log = logging.getLogger("evd")
 
# ── Input sanitisation ────────────────────────────────────────────────────────
 
def _sanitize(value: str, max_len: int = _MAX_FIELD, label: str = "field") -> str:
    """Strip control characters, limit length, and reject pipe characters
    (which would poison the audit trail format)."""
    if not isinstance(value, str):
        value = str(value)
    # Remove ASCII control chars (but allow tab & newline in notes)
    value = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", value)
    # Reject pipe – it's our audit-trail delimiter
    value = value.replace("|", "/")
    if len(value) > max_len:
        value = value[:max_len]
        _log.warning("Input truncated to %d chars for field '%s'", max_len, label)
    return value
 
def _validate_safe_path(user_path: str, allowed_roots: tuple) -> Path:
    """
    Resolve the path and reject anything that escapes the allowed root
    directories (path-traversal guard).  Raises ValueError on violation.
    """
    p = Path(user_path).resolve()
    for root in allowed_roots:
        try:
            p.relative_to(Path(root).resolve())
            return p
        except ValueError:
            continue
    raise ValueError(f"Path '{user_path}' is outside allowed directories")
 
# ── Utilities ─────────────────────────────────────────────────────────────────
 
def cprint(msg, style=""):
    if RICH_AVAILABLE:
        console.print(msg, style=style)
    else:
        print(re.sub(r"\[/?[^\]]+\]", "", msg))
 
def now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")
 
def get_machine_info() -> dict:
    return {
        "hostname":       socket.gethostname(),
        "platform":       sys.platform,
        "python_version": sys.version.split()[0],
        "session_id":     SESSION_ID,
    }
 
def prompt(label: str, default: str = "") -> str:
    if RICH_AVAILABLE:
        raw = Prompt.ask(f"  [cyan]{label}[/cyan]", default=default)
    else:
        val = input(f"  {label} [{default}]: ").strip()
        raw = val if val else default
    return _sanitize(raw, label=label)

def prompt_note(label: str, default: str = "") -> str:
    """Like prompt() but allows up to _MAX_NOTE characters (for free-text note fields)."""
    if RICH_AVAILABLE:
        raw = Prompt.ask(f"  [cyan]{label}[/cyan]", default=default)
    else:
        val = input(f"  {label} [{default}]: ").strip()
        raw = val if val else default
    return _sanitize(raw, max_len=_MAX_NOTE, label=label)


# ── --from-record spec support (v9.1) ─────────────────────────────────────────
#
# When the user passes --from-record FILE on the command line, we load a JSON
# spec and route every interactive prompt through `_spec_value()` below. If the
# requested field is present in the spec, we return its value (still subject to
# the same validators); if the field is absent, we exit with a clear error
# listing what's missing. Spec-driven mode is strict on purpose: partial
# automation that silently leaves fields blank is worse than no automation.
#
# Spec format (all sections optional; supply only the ones your command needs):
#
#   {
#     "case_info":    {"case_number": "...", "case_name": "...",
#                      "court_agency": "...", "jurisdiction": "...",
#                      "classification": "UNCLASSIFIED"},
#     "investigator": {"name": "...", "badge_id": "...", "rank_title": "...",
#                      "agency": "...", "email": "...", "phone": "..."},
#     "witness":      null,           # or a dict with same fields + statement
#     "collection":   {"collection_location": "...", "collection_method": "...",
#                      "device_make_model": "...", "device_serial": "...",
#                      "notes": "..."}
#   }
#
# Threading is done via a module-global `_ACTIVE_SPEC` that gets populated in
# `main()` right after argparse, and the four collect_*() helpers below read
# from it. Global state is normally a smell, but the scope here is well-bounded
# (one command per process) and the alternative — adding `spec=` parameters to
# every prompt function and the four collect_*'s — would touch a much larger
# surface for the same effect.

_ACTIVE_SPEC: Optional[dict] = None


def _load_record_spec(path: str) -> dict:
    """
    Load a --from-record JSON spec, validate it's a dict, and return it.
    Errors are fatal — there's no scenario where partial loading would help.
    """
    p = Path(path)
    if not p.exists():
        cprint(f"[bold red]ERROR: --from-record file not found: {p}[/bold red]")
        sys.exit(1)
    try:
        with open(p, "r", encoding="utf-8") as fh:
            spec = json.load(fh)
    except json.JSONDecodeError as exc:
        cprint(f"[bold red]ERROR: --from-record is not valid JSON: {exc}[/bold red]")
        sys.exit(1)
    if not isinstance(spec, dict):
        cprint("[bold red]ERROR: --from-record top-level must be a JSON object.[/bold red]")
        sys.exit(1)
    return spec


def _spec_value(section: str, key: str, label: str) -> Optional[str]:
    """
    Return the spec-supplied value for ``section.key``, or None if no spec
    is active (caller should prompt as usual).

    On active spec with a missing required field: error out with a precise
    location pointer so the user can fix the spec file.
    """
    if _ACTIVE_SPEC is None:
        return None
    sect = _ACTIVE_SPEC.get(section)
    if not isinstance(sect, dict) or key not in sect:
        cprint(f"[bold red]ERROR: --from-record missing required field: "
               f"{section}.{key}  ({label})[/bold red]")
        sys.exit(1)
    val = sect[key]
    if val is None:
        return ""   # treat explicit JSON null as empty string
    return str(val)
 
def _atomic_write(path: Path, data: str, *, mode: int = 0o600) -> None:
    """Write *data* to *path* atomically via a sibling temp file."""
    tmp_fd, tmp_path = tempfile.mkstemp(dir=path.parent, prefix=".tmp_")
    try:
        with os.fdopen(tmp_fd, "w", encoding="utf-8") as fh:
            fh.write(data)
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
 
def _atomic_write_bytes(path: Path, data: bytes, *, mode: int = 0o600) -> None:
    tmp_fd, tmp_path = tempfile.mkstemp(dir=path.parent, prefix=".tmp_")
    try:
        with os.fdopen(tmp_fd, "wb") as fh:
            fh.write(data)
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise

# ── File permissions (central policy) ─────────────────────────────────────────
#
# Every write site in this codebase should pick its mode from FILE_MODES, not
# hard-code a literal. _enforce_permissions() walks the known paths on every
# run and chmods anything that has drifted — catches files created under a
# different umask, or by an older version of this script that used a weaker
# default.

FILE_MODES = {
    # Secrets — owner read/write only.
    "private_key":        0o600,   # keys/private_key.pem
    "hmac_key":           0o600,   # keys/audit_hmac.key
    "pin_hash":           0o600,   # keys/investigator_pin.hash
    # Integrity-critical append-only logs — owner only.
    "audit_trail":        0o600,   # audit_trail.log
    "security_log":       0o600,   # security_events.log (+ rotated *.1..N)
    "app_log":            0o640,   # app.log (+ rotated *.1..N)
    # Public material — world-readable so verifiers can use it.
    "public_key":         0o644,   # keys/public_key.pem
    # Operational data — owner + group read.
    "config":             0o640,   # config.json
    "registry":           0o640,   # evidence_registry.json
    "registry_mac":       0o640,   # evidence_registry.json.mac
    "evidence_json":      0o640,   # evidence_logs/EVD-*.json
    "evidence_txt":       0o640,   # evidence_logs/EVD-*_report.txt
    "evidence_pdf":       0o640,   # evidence_logs/EVD-*_pades.pdf
    "case_manifest":      0o640,   # cases/<case>/manifest.json + manifest_report.txt
}

def _secure_append(path: Path, line: str, *, mode: int = 0o600) -> None:
    """
    Append a line to *path* and enforce *mode* regardless of umask.
    Replaces raw `open(path, "a")` calls on the audit trail — those inherited
    the process umask and left audit_trail.log world-readable on most systems.
    """
    # Touch first so chmod has a target even when the file is brand new.
    if not path.exists():
        path.touch(mode=mode, exist_ok=True)
    os.chmod(path, mode)
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(line)

def _enforce_permissions(*, quiet: bool = False) -> int:
    """
    Walk every file this program owns and chmod it to its policy mode.
    Returns the number of files whose mode was changed (for logging).
    Safe to call every startup — cheap, and catches umask drift.
    """
    fixed = 0
    mapping: list[tuple[Path, int]] = [
        (KEY_DIR / "private_key.pem",       FILE_MODES["private_key"]),
        (KEY_DIR / "pades_rsa.pem",          FILE_MODES["private_key"]),
        (KEY_DIR / "public_key.pem",        FILE_MODES["public_key"]),
        (HMAC_KEY_FILE,                     FILE_MODES["hmac_key"]),
        (PIN_FILE,                          FILE_MODES["pin_hash"]),
        (PIN_LOCK_FILE,                     FILE_MODES["pin_hash"]),
        (CONFIG_FILE,                       FILE_MODES["config"]),
        (DB_FILE,                           FILE_MODES["registry"]),
        (DB_MAC_FILE,                       FILE_MODES["registry_mac"]),
        (AUDIT_FILE,                        FILE_MODES["audit_trail"]),
        (APP_LOG,                           FILE_MODES["app_log"]),
        (SEC_LOG,                           FILE_MODES["security_log"]),
    ]
    # Include rotated log backups (app.log.1 … .N, security_events.log.1 …)
    for base, target in ((APP_LOG, FILE_MODES["app_log"]),
                         (SEC_LOG, FILE_MODES["security_log"])):
        for i in range(1, 11):
            mapping.append((base.with_name(f"{base.name}.{i}"), target))
    # Per-case manifests and per-evidence logs — walk the directories.
    if LOG_DIR.exists():
        for p in LOG_DIR.iterdir():
            if p.suffix == ".json":
                mapping.append((p, FILE_MODES["evidence_json"]))
            elif p.suffix == ".txt":
                mapping.append((p, FILE_MODES["evidence_txt"]))
            elif p.suffix == ".pdf":
                mapping.append((p, FILE_MODES["evidence_pdf"]))
    if CASES_DIR.exists():
        for case_sub in CASES_DIR.iterdir():
            if case_sub.is_dir():
                m = case_sub / "manifest.json"
                if m.exists():
                    mapping.append((m, FILE_MODES["case_manifest"]))

    for path, target_mode in mapping:
        try:
            if not path.exists():
                continue
            current = stat.S_IMODE(path.stat().st_mode)
            if current != target_mode:
                os.chmod(path, target_mode)
                fixed += 1
                if not quiet:
                    _log.warning("Permission drift corrected: %s (0o%o -> 0o%o)",
                                 path.name, current, target_mode)
        except OSError as exc:
            _log.warning("Could not chmod %s: %s", path.name, type(exc).__name__)
    if fixed and not quiet:
        _log.info("Permission enforcement: fixed %d file(s)", fixed)
    return fixed
 
def ensure_folders() -> None:
    for d in (INTAKE_DIR, LOG_DIR, KEY_DIR, CASES_DIR):
        d.mkdir(parents=True, exist_ok=True)
    readme = INTAKE_DIR / "DROP_FILES_HERE.txt"
    if not readme.exists():
        readme.write_text(
            "Drop .png .jpg .jpeg .wav files here, then run:\n"
            "  python evidence_logger.py intake\n",
            encoding="utf-8",
        )
    # Re-attach log handlers now that directories exist
    _setup_logging()
    _log.info("Folders ensured")
 
# ── HMAC key for audit trail ──────────────────────────────────────────────────
#
# SECURITY INVARIANT: this key protects ONLY the audit-trail HMAC chain.
# It must NOT be used to derive the private-key passphrase, which has a separate
# and independent source (env var, OS keyring, or interactive prompt — see
# _key_passphrase below). Keeping the two secrets distinct means a leak of the
# on-disk HMAC key does not also enable forgery of digital signatures.

_HMAC_KEY_CACHE: Optional[bytes] = None

def _load_or_create_hmac_key() -> bytes:
    """
    Load a persistent 32-byte random HMAC key from disk, creating it if absent.
    Cached in-process so repeated audit() calls don't re-read the file.
    """
    global _HMAC_KEY_CACHE
    if _HMAC_KEY_CACHE is not None:
        return _HMAC_KEY_CACHE
    KEY_DIR.mkdir(parents=True, exist_ok=True)
    if HMAC_KEY_FILE.exists():
        key = HMAC_KEY_FILE.read_bytes()
        if len(key) == 32:
            _HMAC_KEY_CACHE = key
            return key
        _log.warning("HMAC key file corrupt; regenerating")
    key = secrets.token_bytes(32)
    _atomic_write_bytes(HMAC_KEY_FILE, key, mode=0o600)
    _log.warning("New audit HMAC key generated at %s", HMAC_KEY_FILE)
    _HMAC_KEY_CACHE = key
    return key
 
# ── Audit Trail ───────────────────────────────────────────────────────────────
#
# v11: the audit trail is now a TRUE keyed-MAC CHAIN, not a set of independent
# per-line MACs. Each line's HMAC-SHA512 is computed over a body that includes
# (a) a monotonically increasing SEQ number and (b) the PREV field carrying the
# *previous* line's MAC. This binds every line to its predecessor, so deleting
# or reordering whole lines — which independent per-line MACs could NOT detect —
# now breaks the chain at verification time. The genesis line links to a fixed
# sentinel so the first entry is anchored too.
#
# Concurrency note: this is a single-operator workstation tool; audit() reads
# the current tail and appends. It is not safe against two processes writing the
# same trail simultaneously (the threat model assumes one investigator per
# workstation). A multi-writer deployment would need an external append-only
# log sink — see THREAT_MODEL.md future-work.

_AUDIT_GENESIS_MAC = "GENESIS"
_AUDIT_SEQ_RE = re.compile(r" \| SEQ:(\d+) \| ")

def _read_last_audit_entry() -> tuple[str, int]:
    """
    Return (prev_mac, prev_seq) from the last HMAC-bearing line of the audit
    trail, or (_AUDIT_GENESIS_MAC, 0) if the trail is empty / unreadable / has
    only legacy unchained lines without a SEQ number.
    """
    if not AUDIT_FILE.exists():
        return _AUDIT_GENESIS_MAC, 0
    try:
        lines = AUDIT_FILE.read_text(encoding="utf-8").splitlines()
    except Exception:
        return _AUDIT_GENESIS_MAC, 0
    for line in reversed(lines):
        if " | HMAC-SHA512:" in line:
            _body, _, mac = line.rpartition(" | HMAC-SHA512:")
            m = _AUDIT_SEQ_RE.search(line)
            seq = int(m.group(1)) if m else 0
            return mac.strip(), seq
    return _AUDIT_GENESIS_MAC, 0

def audit(action: str, details: str, operator: str = "SYSTEM") -> None:
    action  = _sanitize(action,  max_len=64,   label="audit_action")
    details = _sanitize(details, max_len=1024,  label="audit_details")
    operator = _sanitize(operator, max_len=128, label="audit_operator")
 
    hmac_key = _load_or_create_hmac_key()
    prev_mac, prev_seq = _read_last_audit_entry()
    seq = prev_seq + 1
    # SEQ and PREV are inside the MAC'd body, so tampering with either — or
    # deleting/reordering a line — is detectable at verification time.
    body = (f"{now_iso()} | SEQ:{seq} | {operator} | {action} | {details} "
            f"| SID:{SESSION_ID} | PREV:{prev_mac}")
    mac  = hmac.new(hmac_key, body.encode("utf-8"), hashlib.sha512).hexdigest()
    line = f"{body} | HMAC-SHA512:{mac}\n"
 
    try:
        _secure_append(AUDIT_FILE, line, mode=FILE_MODES["audit_trail"])
    except OSError as exc:
        _log.error("Failed to write audit trail: %s", exc)
 
    _log.info("AUDIT | %s | %s | %s", operator, action, details)
 
    # Mirror security events to security log
    if action in {
        "PIN_SET", "PIN_VERIFIED", "PIN_LOCKOUT", "PIN_FAILED",
        "KEY_GENERATED", "INTEGRITY_CHECK", "ENTRY_DELETED",
        "CONFIG_UPDATED", "TRANSFER_BLOCKED",
    }:
        _log.warning("SECURITY_EVENT | %s | %s | %s", operator, action, details)
 
# ── Audit Trail Verification ──────────────────────────────────────────────────

def verify_audit_trail(*, quiet: bool = False) -> tuple[int, int, int]:
    """
    Walk the audit trail and verify (a) each line's HMAC-SHA512 and (b) the
    chain linkage — that each chained line's SEQ is the running counter and its
    PREV field equals the previous line's stored MAC. A broken link means a
    whole line was deleted or reordered, which a per-line MAC alone could not
    catch. Returns (ok_count, fail_count, skipped).

    Legacy unchained lines (HMAC present but no SEQ/PREV — written by ≤v10) are
    still MAC-verified for content but are not subject to the linkage check, so
    a trail that transitions from the old format to the new one verifies cleanly
    from the transition point onward.
    """
    if not AUDIT_FILE.exists():
        if not quiet:
            cprint("[yellow]No audit trail found.[/yellow]")
        return 0, 0, 0
    hmac_key = _load_or_create_hmac_key()
    lines = AUDIT_FILE.read_text(encoding="utf-8").splitlines()
    ok = fail = skipped = 0
    expected_prev = _AUDIT_GENESIS_MAC
    expected_seq  = 0
    for i, line in enumerate(lines, 1):
        if " | HMAC-SHA512:" not in line:
            skipped += 1
            if not quiet:
                cprint(f"[yellow]Line {i}: missing HMAC (old-format entry)[/yellow]")
            continue
        body, _, stored_mac = line.rpartition(" | HMAC-SHA512:")
        stored_mac = stored_mac.strip()
        expected = hmac.new(hmac_key, body.encode("utf-8"), hashlib.sha512).hexdigest()
        mac_ok = hmac.compare_digest(expected, stored_mac)

        # Chain-linkage check — only for the v11 chained format.
        chained = (" | PREV:" in body) and (" | SEQ:" in body)
        link_ok = True
        link_reason = ""
        if chained:
            expected_seq += 1
            m_seq = _AUDIT_SEQ_RE.search(body)
            seq_val = int(m_seq.group(1)) if m_seq else -1
            prev_val = body.rpartition(" | PREV:")[2].strip()
            if seq_val != expected_seq:
                link_ok = False
                link_reason = f"SEQ {seq_val} != expected {expected_seq} (line deleted/reordered)"
            elif prev_val != expected_prev:
                link_ok = False
                link_reason = "PREV link does not match prior line's MAC (chain broken)"

        if mac_ok and link_ok:
            ok += 1
        else:
            fail += 1
            if not quiet:
                if not mac_ok:
                    cprint(f"[bold red]TAMPERED line {i}:[/bold red] {line[:80]}...")
                else:
                    cprint(f"[bold red]BROKEN CHAIN line {i}:[/bold red] {link_reason}")

        # Advance the running predecessor MAC regardless, so a single bad line
        # is reported once rather than cascading every subsequent line.
        expected_prev = stored_mac
    if not quiet:
        cprint(f"\n[green]Verified {ok} entries OK.[/green]  "
               f"[red]{fail} FAILED.[/red]  "
               f"[yellow]{skipped} skipped (legacy).[/yellow]")
    _log.warning("AUDIT_VERIFY | ok=%d fail=%d skipped=%d total=%d",
                 ok, fail, skipped, ok + fail + skipped)
    return ok, fail, skipped

def startup_integrity_check(cfg: dict) -> bool:
    """
    Run at the start of every CLI invocation when auto_verify_on_startup is on.
    Returns True if everything passes, False if any check fails.

    Failures are loud but non-fatal — the caller proceeds, because forcing an
    abort would lock the user out of the very tool they need to investigate
    what went wrong. For scripted environments that should abort on any
    failure, check the return value in main().
    """
    if not cfg.get("auto_verify_on_startup", True):
        return True

    all_ok = True

    # Audit trail
    ok, fail, _skipped = verify_audit_trail(quiet=True)
    if fail > 0:
        cprint(f"[bold red][!] Startup integrity: audit trail has {fail} tampered line(s).[/bold red]")
        _log.critical("Startup integrity: audit trail has %d tampered lines", fail)
        audit("STARTUP_INTEGRITY_FAIL", f"audit_trail: {fail} tampered of {ok+fail}")
        all_ok = False

    # Registry
    reg_ok, reason = verify_registry_integrity()
    if not reg_ok and reason != "NO_MAC_FILE":
        cprint(f"[bold red][!] Startup integrity: registry MAC verification FAILED ({reason}).[/bold red]")
        _log.critical("Startup integrity: registry MAC failed (%s)", reason)
        audit("STARTUP_INTEGRITY_FAIL", f"registry: {reason}")
        all_ok = False

    if all_ok:
        _log.info("Startup integrity check: OK")
    return all_ok
 
# ── Config ────────────────────────────────────────────────────────────────────
 
DEFAULT_CONFIG: dict = {
    "agency_name":              "",
    "agency_address":           "",
    "default_jurisdiction":     "",
    "default_classification":   "UNCLASSIFIED",
    "default_collection_method":"Direct",
    "require_witness":          False,
    "max_pin_attempts":         5,
    "tsa_url":                  TSA_URL,
    "tsa_allowlist":            sorted(TSA_ALLOWLIST),
    # v6: automated integrity checks
    "auto_verify_on_startup":   True,   # verify audit trail + registry MAC at startup
    "enforce_permissions_on_startup": True,  # chmod drift correction at startup
    # v8.0: reliability analysis engine
    "auto_reliability_check":   True,   # run reliability analysis at intake
}
 
def load_config() -> dict:
    if CONFIG_FILE.exists():
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as fh:
                return {**DEFAULT_CONFIG, **json.load(fh)}
        except Exception as exc:
            _log.error("Config load failed: %s", exc)
    return dict(DEFAULT_CONFIG)
 
def save_config(cfg: dict) -> None:
    _atomic_write(CONFIG_FILE, json.dumps(cfg, indent=2), mode=0o640)
    _log.info("Configuration saved")
 
# Allowed classification levels — anything else is rejected
VALID_CLASSIFICATIONS = {
    "UNCLASSIFIED", "RESTRICTED", "CONFIDENTIAL", "SECRET", "TOP SECRET",
}
 
# Allowed collection methods
VALID_COLLECTION_METHODS = {
    "Direct", "Remote", "Field Acquisition", "Lab Acquisition",
    "Network Capture", "Cloud Extraction", "Physical Imaging", "Other",
}

# Allowed custody-transfer actions
VALID_TRANSFER_ACTIONS = {
    "TRANSFERRED", "ANALYZED", "RETURNED", "SUBMITTED",
}
 
def _validate_name_field(value: str, label: str, max_len: int = 128) -> str:
    """
    Agency names, addresses, jurisdictions: allow letters, digits, spaces,
    and common punctuation (comma, period, hyphen, apostrophe, slash, ampersand).
    Reject anything else so special characters cannot poison downstream records.
    """
    value = _sanitize(value, max_len=max_len, label=label)
    cleaned = re.sub(r"[^\w\s,.\'\-/&()#@]", "", value, flags=re.UNICODE)
    if cleaned != value:
        removed = set(value) - set(cleaned)
        cprint(f"[yellow][!] Removed disallowed characters from {label}: {removed}[/yellow]")
        _log.warning("Config field '%s' had disallowed chars stripped: %s", label, removed)
    return cleaned.strip()
 
 
def _sanitize_email(value: str) -> str:
    """
    Sanitize an email field: strip whitespace, enforce RFC 5321 max length,
    and allow only characters valid in an email address.  Non-conforming input
    is stripped and flagged; the record is never silently poisoned.
    """
    value = _sanitize(value, max_len=254, label="email")
    cleaned = re.sub(r"[^\w.+\-@]", "", value, flags=re.ASCII)
    if cleaned != value:
        cprint("[yellow][!] Removed disallowed characters from email field.[/yellow]")
        _log.warning("Email field had disallowed chars stripped")
    return cleaned.strip()


def _sanitize_phone(value: str) -> str:
    value = _sanitize(value, max_len=32, label="phone")
    # Only allow characters that legitimately appear in phone numbers
    cleaned = re.sub(r"[^\d\s+\-(). ]", "", value)
    return cleaned.strip()


def _prompt_phone(label: str = "Phone") -> str:
    """
    Prompt for a phone number, re-prompting if stripping leaves nothing.
    An empty/blank entry is accepted (field is optional).
    """
    while True:
        raw = prompt(label)
        if not raw:                        # blank → optional field, accept
            return ""
        cleaned = _sanitize_phone(raw)
        if cleaned:
            if cleaned != raw.strip():
                cprint(f"[yellow][!] Phone normalised to: {cleaned}[/yellow]")
                _log.warning("Phone field had disallowed chars stripped: %r → %r", raw, cleaned)
            return cleaned
        cprint("[red]  Invalid phone number — only digits, spaces, +, -, (, ), and . are allowed.[/red]")


def _prompt_email(label: str = "Email") -> str:
    """
    Prompt for an email address, re-prompting if it contains obviously invalid
    characters.  An empty/blank entry is accepted (field is optional).
    """
    while True:
        raw = prompt(label)
        if not raw:                        # blank → optional field, accept
            return ""
        cleaned = _sanitize_email(raw)
        if cleaned != raw.strip():
            cprint(f"[yellow][!] Email normalised to: {cleaned}[/yellow]")
        # Basic structural check: must contain exactly one @ with text on both sides
        if "@" in cleaned and cleaned.index("@") > 0 and cleaned.index("@") < len(cleaned) - 1:
            return cleaned
        cprint("[red]  Invalid email — must contain '@' with local-part and domain (e.g. user@example.com).[/red]")


def _prompt_choice(label: str, choices: set, default: str) -> str:
    """Prompt until the user enters a value from the allowed set."""
    choices_sorted = sorted(choices)
    cprint(f"  [dim]Allowed values: {', '.join(choices_sorted)}[/dim]")
    while True:
        val = prompt(label, default)
        if val.upper() in {c.upper() for c in choices}:
            # Return the canonical casing from the set
            return next(c for c in choices if c.upper() == val.upper())
        cprint(f"[red]  Invalid value. Choose from: {', '.join(choices_sorted)}[/red]")
 
 
def run_config_setup() -> None:
    cfg = load_config()
    cprint("\n[bold yellow]── CONFIGURATION SETUP ──────────────────────────────────────────────[/bold yellow]")
 
    cfg["agency_name"] = _validate_name_field(
        prompt("Agency Name", cfg["agency_name"]), "agency_name", max_len=128)
 
    cfg["agency_address"] = _validate_name_field(
        prompt("Agency Address", cfg["agency_address"]), "agency_address", max_len=256)
 
    cfg["default_jurisdiction"] = _validate_name_field(
        prompt("Default Jurisdiction", cfg["default_jurisdiction"]), "default_jurisdiction", max_len=128)
 
    cfg["default_classification"] = _prompt_choice(
        "Default Classification", VALID_CLASSIFICATIONS,
        cfg.get("default_classification", "UNCLASSIFIED"))
 
    cfg["default_collection_method"] = _prompt_choice(
        "Default Collection Method", VALID_COLLECTION_METHODS,
        cfg.get("default_collection_method", "Direct"))
 
    rw = prompt("Require witness? (yes/no)", "yes" if cfg["require_witness"] else "no")
    cfg["require_witness"] = rw.strip().lower().startswith("y")
 
    tsa = _sanitize(prompt("TSA URL", cfg["tsa_url"]), max_len=256, label="tsa_url")
    if tsa not in TSA_ALLOWLIST:
        cprint(f"[red][!] \'{tsa}\' is not in the TSA allowlist. Using default.[/red]")
        cprint(f"  [dim]Allowed TSA URLs:[/dim]")
        for u in sorted(TSA_ALLOWLIST):
            cprint(f"  [dim]  {u}[/dim]")
        _log.warning("Rejected non-allowlisted TSA URL: %s", tsa)
    else:
        cfg["tsa_url"] = tsa
 
    max_att = prompt("Max PIN attempts (1-10)", str(cfg.get("max_pin_attempts", 5)))
    try:
        max_att_int = int(max_att)
        if 1 <= max_att_int <= 10:
            cfg["max_pin_attempts"] = max_att_int
        else:
            cprint("[yellow][!] Must be 1-10. Keeping current value.[/yellow]")
    except ValueError:
        cprint("[yellow][!] Not a number. Keeping current value.[/yellow]")
 
    save_config(cfg)
    audit("CONFIG_UPDATED", "Configuration updated via setup-config")
    cprint("\n[green][+] Configuration saved.[/green]")
 
# ── Investigator PIN ──────────────────────────────────────────────────────────
 
def _pin_meets_complexity(pin: str) -> tuple[bool, str]:
    """Returns (ok, reason).  Enforces length >= 8 and at least two character classes."""
    if len(pin) < 8:
        return False, "PIN must be at least 8 characters."
    classes = sum([
        bool(re.search(r"[A-Z]", pin)),
        bool(re.search(r"[a-z]", pin)),
        bool(re.search(r"\d",    pin)),
        bool(re.search(r"[^A-Za-z\d]", pin)),
    ])
    if classes < 2:
        return False, "PIN must contain at least 2 character classes (upper, lower, digit, symbol)."
    return True, ""
 
def pin_is_set() -> bool:
    """Whether a PIN hash file is present on disk. Does NOT consider bcrypt
    availability — callers that need both must check _require_bcrypt_or_exit()."""
    return PIN_FILE.exists()

def _require_bcrypt_or_exit() -> None:
    """
    Sensitive operations must not proceed without bcrypt. Earlier versions
    silently bypassed PIN checks when bcrypt was absent — that behaviour has
    been removed. If bcrypt is missing, this function emits a loud warning,
    records an audit event, and exits with a non-zero status.
    """
    if BCRYPT_AVAILABLE:
        return
    cprint("\n[bold red]╔══════════════════════════════════════════════════════════════════════╗[/bold red]")
    cprint("[bold red]║  FATAL: bcrypt is required for PIN protection but is NOT installed. ║[/bold red]")
    cprint("[bold red]║  Sensitive operations refuse to run without it — no silent bypass.  ║[/bold red]")
    cprint("[bold red]║                                                                      ║[/bold red]")
    cprint("[bold red]║  Install it with:    pip install bcrypt                              ║[/bold red]")
    cprint("[bold red]╚══════════════════════════════════════════════════════════════════════╝[/bold red]")
    _log.critical("Operation refused: bcrypt not installed")
    try:
        audit("BCRYPT_MISSING", "Sensitive command refused — bcrypt not installed")
    except Exception:
        pass
    sys.exit(2)

def setup_pin() -> None:
    _require_bcrypt_or_exit()
    cprint("\n[bold yellow]── SET INVESTIGATOR PIN ─────────────────────────────────────────────[/bold yellow]")
    while True:
        pin  = getpass.getpass("  New PIN (min 8 chars, 2+ char classes): ")
        ok, reason = _pin_meets_complexity(pin)
        if not ok:
            cprint(f"[red]  {reason}[/red]")
            continue
        pin2 = getpass.getpass("  Confirm PIN: ")
        if pin == pin2:
            break
        cprint("[red]  PINs do not match.[/red]")
    KEY_DIR.mkdir(parents=True, exist_ok=True)
    hashed = bcrypt.hashpw(pin.encode("utf-8"), bcrypt.gensalt(rounds=12))
    # NOTE: we do not attempt to "wipe" `pin` from memory — see the
    # Memory hygiene disclaimer at the top of this file. `pin` goes out of
    # scope when this function returns; that is all we can honestly promise.
    _atomic_write_bytes(PIN_FILE, hashed, mode=0o600)
    _clear_pin_lockout()   # a freshly-set PIN starts with a clean attempt counter
    audit("PIN_SET", "Investigator PIN set or changed")
    cprint("[green][+] PIN set successfully.[/green]")
 
# v11: PIN lockout now PERSISTS across process restarts. Previously the attempt
# counter lived only in the in-process loop, so re-running the command reset it
# — an attacker could retry indefinitely, five guesses per invocation. State is
# kept in a 0o600 JSON file: a running failed-attempt count and, once the limit
# is hit, a `locked_until` epoch. While locked, every sensitive command refuses
# until the cooldown elapses; the count then resets. A correct PIN clears it.
# (bcrypt's per-guess cost remains the real brute-force defence; this stops the
# trivial "just run it again" bypass.)
_PIN_LOCKOUT_COOLDOWN_SEC = 15 * 60   # 15 minutes after the limit is reached

def _load_pin_lockout() -> dict:
    if not PIN_LOCK_FILE.exists():
        return {"failed": 0, "locked_until": 0}
    try:
        with open(PIN_LOCK_FILE, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return {"failed": int(data.get("failed", 0)),
                "locked_until": float(data.get("locked_until", 0))}
    except Exception:
        return {"failed": 0, "locked_until": 0}

def _save_pin_lockout(failed: int, locked_until: float) -> None:
    try:
        _atomic_write(PIN_LOCK_FILE,
                      json.dumps({"failed": failed, "locked_until": locked_until,
                                  "updated_at": now_iso()}, indent=2),
                      mode=0o600)
    except OSError as exc:
        _log.error("Could not persist PIN lockout state: %s", type(exc).__name__)

def _clear_pin_lockout() -> None:
    try:
        if PIN_LOCK_FILE.exists():
            PIN_LOCK_FILE.unlink()
    except OSError:
        _save_pin_lockout(0, 0)

def _pin_lockout_remaining() -> int:
    """Seconds remaining on an active lockout, or 0 if not locked."""
    st = _load_pin_lockout()
    import time as _time
    remaining = int(st.get("locked_until", 0) - _time.time())
    return max(0, remaining)

def verify_pin(cfg: dict) -> bool:
    _require_bcrypt_or_exit()
    if not pin_is_set():
        cprint("\n[bold red]FATAL: No investigator PIN is set.[/bold red]")
        cprint("       Run:  python evidence_logger.py setup-pin")
        _log.critical("Operation refused: PIN not set")
        audit("PIN_NOT_SET", "Sensitive command refused — PIN not configured")
        sys.exit(2)

    import time as _time
    stored   = PIN_FILE.read_bytes()
    max_att  = max(1, int(cfg.get("max_pin_attempts", 5)))

    # Persistent lockout gate — checked BEFORE any guess is accepted, so a
    # process restart cannot reset the counter.
    state = _load_pin_lockout()
    remaining = int(state.get("locked_until", 0) - _time.time())
    if remaining > 0:
        mins = (remaining + 59) // 60
        cprint(f"[bold red]PIN entry is locked. Try again in ~{mins} minute(s).[/bold red]")
        audit("PIN_LOCKED", f"Refused during active lockout ({remaining}s remaining)")
        return False
    if state.get("locked_until", 0) and remaining <= 0:
        # Cooldown elapsed — reset the counter for a fresh window.
        state = {"failed": 0, "locked_until": 0}
        _clear_pin_lockout()

    failed_so_far = int(state.get("failed", 0))

    def _register_failure(context: str) -> None:
        nonlocal failed_so_far
        failed_so_far += 1
        if failed_so_far >= max_att:
            locked_until = _time.time() + _PIN_LOCKOUT_COOLDOWN_SEC
            _save_pin_lockout(failed_so_far, locked_until)
            audit("PIN_LOCKOUT",
                  f"Locked out after {failed_so_far} cumulative failed attempts ({context})")
        else:
            _save_pin_lockout(failed_so_far, 0)
            audit("PIN_FAILED", f"Wrong PIN ({context}); {failed_so_far}/{max_att} cumulative")

    # Non-interactive PIN source for batch automation (--from-record use case).
    # If EVD_PIN is set, try it ONCE — no retries, no fallback to prompting.
    env_pin = os.environ.get("EVD_PIN")
    if env_pin:
        if bcrypt.checkpw(env_pin.encode("utf-8"), stored):
            _clear_pin_lockout()
            audit("PIN_VERIFIED", "Correct PIN from EVD_PIN env var")
            return True
        _register_failure("EVD_PIN env var")
        cprint("[bold red]EVD_PIN env var is set but does not match.[/bold red]")
        if failed_so_far >= max_att:
            cprint("[bold red]Attempt limit reached — PIN entry is now locked.[/bold red]")
        return False

    # Interactive: keep prompting until the CUMULATIVE (cross-run) limit is hit.
    while failed_so_far < max_att:
        shown = failed_so_far + 1
        pin = getpass.getpass(f"  Investigator PIN ({shown}/{max_att}): ")
        # Constant-time comparison via bcrypt (timing-safe by design).
        if bcrypt.checkpw(pin.encode("utf-8"), stored):
            _clear_pin_lockout()
            audit("PIN_VERIFIED", f"Correct PIN (cumulative attempt {shown})")
            return True
        _register_failure("interactive")
        if failed_so_far < max_att:
            cprint("[red]  Incorrect PIN.[/red]")
    cprint("[bold red]Too many failed attempts. Access denied — "
           f"locked for ~{_PIN_LOCKOUT_COOLDOWN_SEC // 60} minutes.[/bold red]")
    return False
 
# ── Key Management ────────────────────────────────────────────────────────────
#
# Passphrase source policy (v5):
#   The private-key encryption passphrase MUST come from a source that is
#   independent of the audit HMAC key on disk. Resolution order:
#       1) environment variable  EVD_KEY_PASSPHRASE   (for automation / CI)
#       2) OS keyring             service="evidence_logger"
#                                 username="private_key_passphrase"
#       3) interactive getpass   (optionally saved to keyring on request)
#   _legacy_hmac_passphrase() is retained solely to decrypt keys generated by
#   v4 or earlier, and is used only during one-time migration in ensure_keypair.

_KEYRING_SERVICE  = "evidence_logger"
_KEYRING_USERNAME = "private_key_passphrase"
_PASSPHRASE_CACHE: Optional[bytes] = None

def _key_passphrase() -> bytes:
    """
    Obtain the private-key passphrase from an independent source.
    Cached per-process to avoid re-prompting on the same run.
    """
    global _PASSPHRASE_CACHE
    if _PASSPHRASE_CACHE is not None:
        return _PASSPHRASE_CACHE

    # 1) Environment variable
    env = os.environ.get("EVD_KEY_PASSPHRASE")
    if env:
        _log.info("Key passphrase sourced from EVD_KEY_PASSPHRASE env var")
        _PASSPHRASE_CACHE = env.encode("utf-8")
        return _PASSPHRASE_CACHE

    # 2) OS keyring
    if KEYRING_AVAILABLE:
        try:
            stored = _keyring_lib.get_password(_KEYRING_SERVICE, _KEYRING_USERNAME)
            if stored:
                _log.info("Key passphrase sourced from OS keyring")
                _PASSPHRASE_CACHE = stored.encode("utf-8")
                return _PASSPHRASE_CACHE
        except Exception as exc:
            _log.warning("Keyring read failed: %s", type(exc).__name__)

    # 3) Interactive prompt
    cprint("\n[bold yellow]── PRIVATE-KEY PASSPHRASE ──────────────────────────────────────────[/bold yellow]")
    cprint("  [dim]This passphrase protects the evidence signing key.[/dim]")
    cprint("  [dim]It is kept separate from the audit HMAC key by design.[/dim]")
    if not KEYRING_AVAILABLE:
        cprint("  [dim]Tip: install `keyring` or set EVD_KEY_PASSPHRASE to avoid retyping.[/dim]")
    while True:
        pp = getpass.getpass("  Private-key passphrase (min 12 chars): ")
        if len(pp) < 12:
            cprint("[red]  Too short. Minimum 12 characters.[/red]")
            continue
        break
    # Offer to cache to OS keyring
    if KEYRING_AVAILABLE:
        ans = input("  Save passphrase to OS keyring for future runs? (y/N): ").strip().lower()
        if ans in ("y", "yes"):
            try:
                _keyring_lib.set_password(_KEYRING_SERVICE, _KEYRING_USERNAME, pp)
                cprint("[green]  Saved to OS keyring.[/green]")
                _log.info("Key passphrase saved to OS keyring")
            except Exception as exc:
                cprint(f"[yellow]  Could not save to keyring ({type(exc).__name__}). Will re-prompt next run.[/yellow]")
                _log.warning("Keyring write failed: %s", type(exc).__name__)
    _PASSPHRASE_CACHE = pp.encode("utf-8")
    # No memory wipe — see the disclaimer at top-of-file. `pp` goes out of
    # scope on return. The cached bytes object persists intentionally for the
    # duration of the process so we don't re-prompt.
    return _PASSPHRASE_CACHE

def _legacy_hmac_passphrase() -> bytes:
    """
    LEGACY — retained only to decrypt private keys generated by v4 and earlier,
    whose passphrase was derived from the audit HMAC key. Used exactly once per
    install during migration; never used to create new keys.
    """
    hmac_key = _load_or_create_hmac_key()
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(), length=32, iterations=100_000,
        salt=b"evd-priv-key-v4-",
        backend=default_backend(),
    )
    return base64.urlsafe_b64encode(kdf.derive(hmac_key))
 
def _key_algorithm(pk) -> str:
    """Return 'ed25519' or 'rsa' for a loaded private/public key object."""
    if isinstance(pk, ed25519.Ed25519PrivateKey) or isinstance(pk, ed25519.Ed25519PublicKey):
        return "ed25519"
    return "rsa"

def ensure_keypair():
    """
    Ensure a signing keypair exists on disk and return it loaded.

    v5 policy:
      • New keys are Ed25519 (fast, short, modern).
      • Existing RSA-2048 keys continue to work for sign/verify — we detect the
        algorithm on load and the signing code dispatches accordingly. This
        preserves the ability to verify historical records without forcing
        re-signing.
      • Private-key passphrase comes from _key_passphrase() (env / keyring /
        prompt). If that fails, we attempt _legacy_hmac_passphrase() once as a
        migration step and, on success, re-encrypt the key under the new
        passphrase.
    """
    if not CRYPTO_AVAILABLE:
        return None, None
    KEY_DIR.mkdir(parents=True, exist_ok=True)
    priv_path = KEY_DIR / "private_key.pem"
    pub_path  = KEY_DIR / "public_key.pem"

    if not priv_path.exists():
        cprint("[*] Generating Ed25519 keypair…", "yellow")
        _log.info("Generating new Ed25519 keypair")
        passphrase = _key_passphrase()
        pk = ed25519.Ed25519PrivateKey.generate()
        priv_bytes = pk.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(passphrase),
        )
        _atomic_write_bytes(priv_path, priv_bytes, mode=0o600)
        pub_bytes = pk.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        _atomic_write_bytes(pub_path, pub_bytes, mode=0o644)
        os.chmod(priv_path, stat.S_IRUSR | stat.S_IWUSR)
        audit("KEY_GENERATED", "Ed25519 keypair generated with encrypted PEM")
        cprint(f"[+] Keypair saved to {KEY_DIR}/", "green")

    # Load the existing key — try the current passphrase first.
    priv_raw   = priv_path.read_bytes()
    passphrase = _key_passphrase()
    pk = None
    try:
        pk = serialization.load_pem_private_key(priv_raw, passphrase, default_backend())
    except Exception as exc_new:
        _log.warning("Private-key load with new passphrase failed (%s); trying legacy migration",
                     type(exc_new).__name__)
        # Legacy migration path — v4 keys were encrypted with an HMAC-derived
        # passphrase. If that works, re-encrypt under the new passphrase.
        try:
            legacy_pp = _legacy_hmac_passphrase()
            pk = serialization.load_pem_private_key(priv_raw, legacy_pp, default_backend())
            _log.warning("Legacy v4 key loaded; re-encrypting under new passphrase")
            new_bytes = pk.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.BestAvailableEncryption(passphrase),
            )
            _atomic_write_bytes(priv_path, new_bytes, mode=0o600)
            os.chmod(priv_path, stat.S_IRUSR | stat.S_IWUSR)
            audit("KEY_MIGRATED",
                  "Legacy v4 key re-encrypted under independent passphrase")
            cprint("[green][+] Legacy key migrated to independent passphrase.[/green]")
            del legacy_pp
        except Exception as exc_legacy:
            _log.error("Private-key load failed under both new and legacy passphrase: %s / %s",
                       type(exc_new).__name__, type(exc_legacy).__name__)
            cprint("[red][ERROR] Cannot load private key. Passphrase incorrect or key corrupt.[/red]")
            return None, None

    try:
        pub = serialization.load_pem_public_key(pub_path.read_bytes(), default_backend())
    except Exception as exc:
        _log.error("Public key load failed: %s", type(exc).__name__)
        return None, None

    _log.info("Keypair loaded (algorithm=%s)", _key_algorithm(pk))
    return pk, pub
 
# ── PAdES signing credential export ──────────────────────────────────────────
 
def _ensure_pades_rsa_keypair() -> Optional[object]:
    """
    PAdES requires a signing algorithm that PDF readers can verify. Ed25519
    is not widely supported by PDF infrastructure (Adobe, etc.), so we keep
    a *separate* RSA-2048 keypair specifically for PAdES and leave the
    primary Ed25519 key for record signing.

    The RSA key is created on first use, stored encrypted under the same
    passphrase as the primary key, and lives at keys/pades_rsa.pem.

    Returns the loaded RSA private key, or None if crypto is unavailable.
    """
    if not CRYPTO_AVAILABLE:
        return None
    KEY_DIR.mkdir(parents=True, exist_ok=True)
    pades_priv = KEY_DIR / "pades_rsa.pem"
    passphrase = _key_passphrase()

    if not pades_priv.exists():
        cprint("[*] Generating RSA-2048 keypair for PAdES signing…", "yellow")
        _log.info("Generating PAdES RSA-2048 keypair")
        pk = rsa.generate_private_key(65537, 2048, default_backend())
        priv_bytes = pk.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(passphrase),
        )
        _atomic_write_bytes(pades_priv, priv_bytes, mode=FILE_MODES["private_key"])
        os.chmod(pades_priv, stat.S_IRUSR | stat.S_IWUSR)
        audit("PADES_KEY_GENERATED", "RSA-2048 keypair generated for PAdES signing")
        return pk

    try:
        return serialization.load_pem_private_key(
            pades_priv.read_bytes(), passphrase, default_backend()
        )
    except Exception as exc:
        _log.error("PAdES RSA key load failed: %s", type(exc).__name__)
        return None

def _export_signing_pem() -> tuple[Optional[bytes], Optional[bytes]]:
    """
    Produce (key_pem, cert_pem) for pyHanko's PAdES signer.

    Uses the separate RSA-2048 keypair (_ensure_pades_rsa_keypair) rather than
    the primary Ed25519 key, because pyHanko / CMS / PDF readers do not
    reliably support Ed25519. The cert is self-signed and bound to the RSA key.

    The unencrypted PEM bytes are returned only in memory and are never
    written to disk.
    """
    if not CRYPTO_AVAILABLE:
        return None, None

    pk = _ensure_pades_rsa_keypair()
    if pk is None:
        _log.warning("PAdES export: could not obtain RSA signing key")
        return None, None

    # Export unencrypted PEM — in memory only, never written to disk
    key_pem_plain = pk.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )

    try:
        import datetime as _dt
        from cryptography import x509 as _x509
        from cryptography.x509.oid import NameOID as _NameOID, ExtendedKeyUsageOID as _EKUOID
        from cryptography.x509.oid import ObjectIdentifier as _OID
        now = _dt.datetime.now(_dt.timezone.utc)
        cfg = load_config()
        cn  = cfg.get("agency_name") or "Digital Evidence System"
        org = cfg.get("agency_address") or "Forensic Lab"
        subject = issuer = _x509.Name([
            _x509.NameAttribute(_NameOID.COMMON_NAME,       cn[:64]),
            _x509.NameAttribute(_NameOID.ORGANIZATION_NAME, org[:64]),
        ])
        # Prefer id-kp-documentSigning (OID 1.3.6.1.5.5.7.3.36), fall back to
        # EMAIL_PROTECTION for cryptography < 42.
        try:
            doc_signing_oid = _EKUOID.DOCUMENT_SIGNING
        except AttributeError:
            doc_signing_oid = _OID("1.3.6.1.5.5.7.3.36")
        cert = (
            _x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(pk.public_key())
            .serial_number(_x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now.replace(year=now.year + 10))
            .add_extension(
                _x509.BasicConstraints(ca=False, path_length=None), critical=True
            )
            .add_extension(
                _x509.KeyUsage(
                    digital_signature=True, content_commitment=True,
                    key_cert_sign=False, crl_sign=False,
                    key_encipherment=False, data_encipherment=False,
                    key_agreement=False, encipher_only=False, decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                _x509.ExtendedKeyUsage([doc_signing_oid]), critical=False,
            )
            .add_extension(
                _x509.SubjectKeyIdentifier.from_public_key(pk.public_key()),
                critical=False,
            )
            .sign(pk, hashes.SHA256(), default_backend())
        )
        cert_pem = cert.public_bytes(serialization.Encoding.PEM)
        _log.info("PAdES export: RSA-2048 signing cert generated")
        return key_pem_plain, cert_pem
    except Exception:
        _log.exception("PAdES export: cert generation failed")
        return key_pem_plain, None
 
# ── Hashing ───────────────────────────────────────────────────────────────────
 
def compute_hashes(file_path: str) -> dict:
    sha256 = hashlib.sha256()
    sha512 = hashlib.sha512()
    md5    = hashlib.md5()   # kept for legacy interop; flagged WEAK in output
    size   = 0
    with open(file_path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            sha256.update(chunk)
            sha512.update(chunk)
            md5.update(chunk)
            size += len(chunk)
    _log.info("Hashes computed for %s (size=%d)", Path(file_path).name, size)
    return {
        "sha256":      sha256.hexdigest(),
        "sha512":      sha512.hexdigest(),
        "md5":         md5.hexdigest(),
        "md5_warning": "MD5 is cryptographically WEAK; provided for legacy compatibility only",
        "size_bytes":  size,
    }
 
# ── Signature ─────────────────────────────────────────────────────────────────

SIG_ALG_ED25519 = "Ed25519 (payload: evidence_id|logged_at|sha256)"
SIG_ALG_RSA_PSS = "RSA-2048-PSS / SHA-256 (payload: evidence_id|logged_at|sha256)"

def _build_sign_payload(evidence_id: str, timestamp: str, sha256_hex: str) -> bytes:
    """Combine evidence_id + timestamp + hash so the signature covers the full record identity."""
    return f"{evidence_id}|{timestamp}|{sha256_hex}".encode("utf-8")

def sign_record(private_key, evidence_id: str, timestamp: str, sha256_hex: str) -> tuple[str, str]:
    """
    Return (signature_b64, algorithm_string). Dispatches by key type:
      • Ed25519 — raw EdDSA, no padding, no hash parameter
      • RSA     — PSS with SHA-256 (v4 behaviour, kept for legacy keys)
    """
    if not CRYPTO_AVAILABLE or private_key is None:
        return "SIGNATURE_UNAVAILABLE", "NONE"
    payload = _build_sign_payload(evidence_id, timestamp, sha256_hex)
    if isinstance(private_key, ed25519.Ed25519PrivateKey):
        sig = private_key.sign(payload)
        return base64.b64encode(sig).decode(), SIG_ALG_ED25519
    # RSA fallback (legacy keys)
    sig = private_key.sign(
        payload,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )
    return base64.b64encode(sig).decode(), SIG_ALG_RSA_PSS

def verify_signature(public_key, evidence_id: str, timestamp: str, sha256_hex: str, sig_b64: str) -> bool:
    """Dispatches by public-key type — matches whichever algorithm was used to sign."""
    if not CRYPTO_AVAILABLE or public_key is None:
        return False
    try:
        payload = _build_sign_payload(evidence_id, timestamp, sha256_hex)
        sig = base64.b64decode(sig_b64)
        if isinstance(public_key, ed25519.Ed25519PublicKey):
            public_key.verify(sig, payload)
            return True
        # RSA
        public_key.verify(
            sig, payload,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
        return True
    except InvalidSignature:
        return False
    except Exception as exc:
        _log.warning("Signature verification error: %s", type(exc).__name__)
        return False
 
# ── RFC 3161 Timestamp ────────────────────────────────────────────────────────
 
def build_rfc3161_request(sha256_hex: str) -> bytes:
    hb  = bytes.fromhex(sha256_hex)
    oid = bytes([0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x01])
    def tlv(tag, c):
        if len(c) < 0x80:   return bytes([tag, len(c)]) + c
        elif len(c) < 0x100: return bytes([tag, 0x81, len(c)]) + c
        else:                return bytes([tag, 0x82, len(c) >> 8, len(c) & 0xFF]) + c
    mi = tlv(0x30, tlv(0x30, oid + bytes([0x05,0x00])) + tlv(0x04, hb))
    nc = tlv(0x02, int.from_bytes(secrets.token_bytes(8), "big").to_bytes(8, "big"))
    return tlv(0x30, bytes([0x02,0x01,0x01]) + mi + nc + bytes([0x01,0x01,0xFF]))
 
def _confirm_tsa_simulation(sha256_hex: str, reason: str) -> bool:
    """
    Require explicit, typed confirmation before falling back to a locally
    simulated timestamp. A simulated timestamp has NO legal weight — the user
    must acknowledge that before it gets embedded in a record.

    Returns True if simulation is authorised, False if the user declines or
    input is unavailable. In non-interactive contexts, set the environment
    variable EVD_TSA_CONFIRM_SIMULATED=1 to pre-authorise (CI / automation).
    """
    if os.environ.get("EVD_TSA_CONFIRM_SIMULATED") == "1":
        _log.warning("TSA simulation pre-authorised via EVD_TSA_CONFIRM_SIMULATED=1")
        return True
    cprint("")
    cprint("[bold red]╔══════════════════════════════════════════════════════════════════════╗[/bold red]")
    cprint("[bold red]║  WARNING — RFC 3161 TIMESTAMP AUTHORITY UNAVAILABLE                  ║[/bold red]")
    cprint("[bold red]║                                                                      ║[/bold red]")
    cprint("[bold red]║  This record can only receive a LOCALLY SIMULATED timestamp.        ║[/bold red]")
    cprint("[bold red]║  A simulated timestamp is NOT legally trusted and has NO evidentiary║[/bold red]")
    cprint("[bold red]║  weight in court. It proves nothing about WHEN the evidence existed.║[/bold red]")
    cprint("[bold red]╚══════════════════════════════════════════════════════════════════════╝[/bold red]")
    cprint(f"  [dim]Reason TSA was not used: {reason}[/dim]")
    cprint(f"  [dim]Hash being timestamped: {sha256_hex[:32]}…[/dim]")
    cprint("")
    try:
        answer = input("  Type 'YES' (all caps) to accept a simulated timestamp, anything else to abort: ").strip()
    except EOFError:
        return False
    if answer == "YES":
        _log.warning("User accepted simulated TSA fallback")
        audit("TSA_SIMULATED_ACCEPTED", f"User accepted simulated timestamp (reason={reason})")
        return True
    _log.warning("User declined simulated TSA fallback")
    audit("TSA_SIMULATED_DECLINED", f"User declined simulated timestamp (reason={reason})")
    return False

def _validate_tsa_token(raw: bytes, expected_sha256_hex: str) -> tuple[bool, str, Optional[str]]:
    """
    Validate an RFC 3161 TimeStampResp at the application layer.

    Returns (trusted, note, serial_number).

    Checks performed:
      • PKIStatus is 'granted' or 'granted_with_mods'
      • the TSTInfo messageImprint hash algorithm is SHA-256
      • the messageImprint hashed_message equals the hash we asked to stamp

    What this does NOT do: verify the TSA's *signature* and certificate chain.
    That heavier validation is performed by pyHanko + the ValidationContext
    during the PAdES B-T / B-LTA signing pass. So a token that passes the
    checks here is "the right hash, accepted by the TSA", and the PAdES pass is
    what cryptographically proves it was the TSA that said so. We only set
    legally_trusted=True when these checks pass — never on a bare HTTP 200.
    """
    if not ASN1_TSP_AVAILABLE:
        return False, "asn1crypto unavailable — cannot validate token", None
    try:
        resp = _asn1_tsp.TimeStampResp.load(raw)
        status = resp["status"]["status"].native
        if status not in ("granted", "granted_with_mods"):
            return False, f"TSA PKIStatus={status} (not granted)", None
        token = resp["time_stamp_token"]
        tst = token["content"]["encap_content_info"]["content"].parsed
        serial = str(tst["serial_number"].native)
        mi = tst["message_imprint"]
        algo = mi["hash_algorithm"]["algorithm"].native
        hashed = mi["hashed_message"].native
        if algo != "sha256":
            return False, f"TSA imprint algorithm {algo} != sha256", serial
        if hashed != bytes.fromhex(expected_sha256_hex):
            return False, "TSA messageImprint does not match evidence hash", serial
        return True, "RFC 3161 token validated (granted; imprint matches)", serial
    except Exception as exc:
        return False, f"TSA token parse/validate failed ({type(exc).__name__})", None

def request_rfc3161_timestamp(sha256_hex: str, tsa_url: str = TSA_URL) -> dict:
    """
    Request an RFC 3161 timestamp from a trusted TSA. Falls back to a locally
    simulated timestamp ONLY if the user explicitly confirms (see
    _confirm_tsa_simulation).

    The returned dict always includes a `legally_trusted` boolean:
      • True  — RFC 3161 token signed by a real TSA (status=VERIFIED)
      • False — local simulation, or TSA declined / aborted
    Every consumer (report, PDF, registry) MUST inspect this flag and clearly
    mark non-trusted records.
    """
    r = {
        "type": None, "tsa_url": None, "timestamp": now_iso(),
        "token_b64": None, "serial_number": None, "status": "pending",
        "raw_response_b64": None, "legally_trusted": False,
        "trust_note": "",
    }

    # Allowlist check
    if tsa_url not in TSA_ALLOWLIST:
        _log.warning("Rejected non-allowlisted TSA URL: %s", tsa_url)
        tsa_url = TSA_URL  # fall back to default

    fallback_reason = ""
    if REQUESTS_AVAILABLE:
        try:
            resp = requests.post(
                tsa_url,
                data=build_rfc3161_request(sha256_hex),
                headers={"Content-Type": "application/timestamp-query"},
                timeout=10,
                allow_redirects=False,   # don't follow redirects to untrusted targets
            )
            if resp.status_code == 200 and resp.content:
                raw = resp.content
                trusted, note, serial = _validate_tsa_token(raw, sha256_hex)
                if trusted:
                    r.update({
                        "type":              "RFC3161_REAL",
                        "tsa_url":           tsa_url,
                        "raw_response_b64":  base64.b64encode(raw).decode(),
                        "token_b64":         base64.b64encode(raw).decode(),
                        "serial_number":     serial or "unknown",
                        "status":            "VERIFIED",
                        "legally_trusted":   True,
                        "trust_note":        f"RFC 3161 token issued by {tsa_url} — {note}",
                    })
                    _log.info("RFC3161 timestamp obtained and validated from %s", tsa_url)
                    return r
                # TSA responded but the token did not validate. Do NOT mark it
                # trusted and do NOT silently embed an unverified token — treat
                # it as a TSA failure and require explicit simulated-fallback
                # consent below.
                fallback_reason = f"TSA token failed validation: {note}"
                _log.warning("TSA responded but token failed validation: %s", note)
            else:
                fallback_reason = f"TSA HTTP status {resp.status_code}"
        except Exception as exc:
            # Never expose raw exception text to console output (may contain paths)
            fallback_reason = f"TSA unreachable ({type(exc).__name__})"
            _log.warning("TSA request failed (%s)", type(exc).__name__)
    else:
        fallback_reason = "requests library not installed"

    # Simulation requires explicit user confirmation.
    if not _confirm_tsa_simulation(sha256_hex, fallback_reason):
        r.update({
            "type":            "TSA_ABORTED",
            "tsa_url":         None,
            "status":          "NO_TIMESTAMP",
            "legally_trusted": False,
            "trust_note":      f"No timestamp obtained; user declined simulated fallback ({fallback_reason})",
        })
        _log.warning("TSA aborted by user; record will have no timestamp token")
        return r

    ts_data = {
        "tsa":            "LOCAL_SIMULATED_TSA_v1",
        "hash_alg":       "SHA-256",
        "hashed_message": sha256_hex,
        "timestamp":      now_iso(),
        "nonce":          base64.b64encode(secrets.token_bytes(16)).decode(),
        "serial":         str(uuid.uuid4().int)[:16],
    }
    r.update({
        "type":            "RFC3161_SIMULATED",
        "tsa_url":         "LOCAL_SIMULATION",
        "token_b64":       base64.b64encode(json.dumps(ts_data).encode()).decode(),
        "serial_number":   ts_data["serial"],
        "status":          "SIMULATED",
        "legally_trusted": False,
        "trust_note":      f"LOCAL SIMULATION — NOT A LEGALLY TRUSTED TIMESTAMP ({fallback_reason})",
    })
    _log.warning("RFC3161 simulation used — record is NOT legally trusted")
    return r
 
# ── Registry ──────────────────────────────────────────────────────────────────
#
# Tamper-evidence (v6): we keep an HMAC-SHA512 of the canonical JSON bytes
# (sorted keys, 2-space indent — same format as the registry itself) in a
# sibling `.mac` file. Every save refreshes both. Every load verifies the MAC
# and fails LOUDLY if it doesn't match, so a local attacker who edits the
# registry directly cannot do so silently.
#
# The MAC key is the same persistent secret used by the audit trail
# (_load_or_create_hmac_key). Sharing the key is acceptable here — both files
# defend against the same threat (local tampering) and a separate key would
# create two places to leak from without reducing the attack surface. If you
# want independence, move both keys behind the OS keyring (documented in
# THREAT_MODEL.md §5).

def _canonical_registry_bytes(db: dict) -> bytes:
    """Deterministic JSON serialization so the HMAC is reproducible."""
    return json.dumps(db, indent=2, sort_keys=True, ensure_ascii=False).encode("utf-8")

def _compute_registry_mac(db: dict) -> str:
    key = _load_or_create_hmac_key()
    return hmac.new(key, _canonical_registry_bytes(db), hashlib.sha512).hexdigest()

def _write_registry_mac(db: dict) -> None:
    mac = _compute_registry_mac(db)
    payload = json.dumps({
        "algorithm": "HMAC-SHA512",
        "created_at": now_iso(),
        "session": SESSION_ID,
        "mac": mac,
    }, indent=2)
    _atomic_write(DB_MAC_FILE, payload, mode=FILE_MODES["registry_mac"])

def _read_registry_mac() -> Optional[str]:
    if not DB_MAC_FILE.exists():
        return None
    try:
        with open(DB_MAC_FILE, "r", encoding="utf-8") as fh:
            return json.load(fh).get("mac")
    except Exception as exc:
        _log.warning("Registry MAC file unreadable: %s", type(exc).__name__)
        return None

def verify_registry_integrity(db: Optional[dict] = None) -> tuple[bool, str]:
    """
    Returns (ok, reason). ok=True means the on-disk registry matches its MAC.
    If *db* is None, the registry is loaded fresh from disk without MAC
    verification (for the caller's inspection). Prefer load_registry() for
    normal use — it verifies as part of the load.
    """
    if not DB_FILE.exists():
        return True, "No registry on disk yet — nothing to verify."
    if db is None:
        try:
            with open(DB_FILE, "r", encoding="utf-8") as fh:
                db = json.load(fh)
        except Exception as exc:
            return False, f"Registry unreadable ({type(exc).__name__})"
    stored = _read_registry_mac()
    if stored is None:
        # Grandfather case: registry exists but no MAC file yet (first run
        # after v6 upgrade). Not tampered, but not verified either.
        return False, "NO_MAC_FILE"
    expected = _compute_registry_mac(db)
    if hmac.compare_digest(stored, expected):
        return True, "OK"
    return False, "MAC_MISMATCH"

def load_registry() -> dict:
    """
    Load the registry with MAC verification. On mismatch:
      • logs CRITICAL
      • emits audit event REGISTRY_TAMPER_DETECTED
      • prints a loud warning to the console
      • still returns the JSON so the caller can triage — we do NOT silently
        reset the registry, because that would destroy evidence.
    First-run / post-upgrade state (registry exists, MAC doesn't) is handled
    by refreshing the MAC file after a one-time warning.
    """
    if not DB_FILE.exists():
        empty = {"evidence": {}, "hashes": {}, "version": "6.0"}
        # Establish an initial MAC so tampering is detectable from the start.
        _write_registry_mac(empty)
        return empty

    try:
        with open(DB_FILE, "r", encoding="utf-8") as fh:
            db = json.load(fh)
    except Exception as exc:
        _log.error("Registry load failed: %s", type(exc).__name__)
        return {"evidence": {}, "hashes": {}, "version": "6.0"}

    ok, reason = verify_registry_integrity(db)
    if ok:
        return db
    if reason == "NO_MAC_FILE":
        cprint("[yellow][!] Registry has no MAC file (first run under v6 or "
               "upgraded from older version). Establishing MAC now.[/yellow]")
        _log.warning("Registry MAC missing — establishing on first v6 load")
        _write_registry_mac(db)
        audit("REGISTRY_MAC_INITIALIZED",
              "No MAC file present on load; created one for existing registry")
        return db
    # MAC_MISMATCH or unreadable MAC — this is the bad path.
    cprint("[bold red]╔══════════════════════════════════════════════════════════════════════╗[/bold red]")
    cprint("[bold red]║  REGISTRY TAMPER DETECTED                                            ║[/bold red]")
    cprint("[bold red]║  evidence_registry.json does NOT match its HMAC. The file has been  ║[/bold red]")
    cprint("[bold red]║  modified outside this tool. DO NOT trust the contents until you've ║[/bold red]")
    cprint("[bold red]║  investigated. See audit_trail.log and security_events.log.         ║[/bold red]")
    cprint("[bold red]╚══════════════════════════════════════════════════════════════════════╝[/bold red]")
    _log.critical("Registry MAC verification FAILED: %s", reason)
    audit("REGISTRY_TAMPER_DETECTED", f"MAC mismatch on load ({reason})")
    return db

def save_registry(db: dict) -> None:
    """Write the registry atomically and refresh its MAC in the same operation."""
    _atomic_write(DB_FILE, json.dumps(db, indent=2, sort_keys=True),
                  mode=FILE_MODES["registry"])
    # Re-read from disk so the MAC covers exactly the bytes that landed on
    # disk (the in-memory `db` can differ slightly from what json.dumps
    # serialized if someone passes non-standard types).
    try:
        with open(DB_FILE, "r", encoding="utf-8") as fh:
            disk_db = json.load(fh)
        _write_registry_mac(disk_db)
    except Exception as exc:
        _log.error("Registry saved but MAC refresh failed: %s", type(exc).__name__)
 
def check_duplicate(db: dict, sha256: str) -> Optional[str]:
    return db["hashes"].get(sha256)
 
def register_to_db(db: dict, evidence_id: str, record: dict) -> None:
    before = dict(db["evidence"].get(evidence_id, {}))
    db["evidence"][evidence_id] = {
        "file_name":    record["file"]["name"],
        "sha256":       record["hashes"]["sha256"],
        "logged_at":    record["chain_of_custody"][0]["timestamp"],
        "investigator": record["chain_of_custody"][0]["handler"],
        "case_number":  record["case_info"]["case_number"],
        "status":       record.get("status", "ACTIVE"),
    }
    db["hashes"][record["hashes"]["sha256"]] = evidence_id
    save_registry(db)
    _log.info("Registry: registered %s (was: %s)", evidence_id, "new" if not before else "updated")
 
def update_registry_field(db: dict, evidence_id: str, field: str, value: str) -> None:
    if evidence_id in db["evidence"]:
        old = db["evidence"][evidence_id].get(field)
        db["evidence"][evidence_id][field] = value
        save_registry(db)
        _log.info("Registry: %s.%s changed from '%s' to '%s'", evidence_id, field, old, value)
 
# ── File Metadata Scanning ────────────────────────────────────────────────────
 
def _dms_to_decimal(dms, ref) -> Optional[float]:
    try:
        d, m, s = [float(x) for x in dms]
        dec = d + m / 60 + s / 3600
        return round(-dec if ref in ("S", "W") else dec, 7)
    except Exception:
        return None
 
def scan_image_metadata(file_path: str) -> dict:
    r = {
        "scan_status": "NOT_SCANNED", "camera_make": None, "camera_model": None,
        "lens_model": None, "date_taken": None, "gps_latitude": None,
        "gps_longitude": None, "gps_altitude_m": None, "gps_location_str": None,
        "image_width": None, "image_height": None, "color_space": None,
        "software": None, "flash": None, "focal_length_mm": None,
        "exposure_time": None, "iso_speed": None, "orientation": None,
        "raw_exif_count": 0,
    }
    if not PILLOW_AVAILABLE:
        r["scan_status"] = "PILLOW_NOT_INSTALLED"
        return r
    try:
        img = Image.open(file_path)
        r["image_width"], r["image_height"] = img.size
        r["color_space"] = img.mode
        exif_raw = img._getexif() if hasattr(img, "_getexif") else None
        if not exif_raw:
            r["scan_status"] = "NO_EXIF"
            return r
        exif = {TAGS.get(k, k): v for k, v in exif_raw.items()}
        r["raw_exif_count"]  = len(exif)
        r["camera_make"]     = str(exif.get("Make",  "")).strip() or None
        r["camera_model"]    = str(exif.get("Model", "")).strip() or None
        r["lens_model"]      = str(exif.get("LensModel", "")).strip() or None
        r["software"]        = str(exif.get("Software", "")).strip() or None
        r["orientation"]     = str(exif.get("Orientation", "")).strip() or None
        dt = exif.get("DateTimeOriginal") or exif.get("DateTime")
        r["date_taken"]      = str(dt).strip() if dt else None
        fl = exif.get("FocalLength")
        r["focal_length_mm"] = float(fl) if fl else None
        exp = exif.get("ExposureTime")
        r["exposure_time"]   = str(exp) if exp else None
        iso = exif.get("ISOSpeedRatings") or exif.get("PhotographicSensitivity")
        r["iso_speed"]       = int(iso) if iso else None
        fv = exif.get("Flash")
        r["flash"]           = f"0x{fv:02X}" if fv is not None else None
        gps_raw = exif.get("GPSInfo")
        if gps_raw:
            gps = {GPSTAGS.get(k, k): v for k, v in gps_raw.items()}
            lat = _dms_to_decimal(gps.get("GPSLatitude", []), gps.get("GPSLatitudeRef", "N"))
            lon = _dms_to_decimal(gps.get("GPSLongitude", []), gps.get("GPSLongitudeRef", "E"))
            r["gps_latitude"]  = lat
            r["gps_longitude"] = lon
            if lat and lon:
                r["gps_location_str"] = f"{lat:.6f}, {lon:.6f}"
            alt = gps.get("GPSAltitude")
            r["gps_altitude_m"] = round(float(alt), 2) if alt else None
        r["scan_status"] = "OK"
        _log.info("Image EXIF scan OK for %s", Path(file_path).name)
    except Exception as exc:
        r["scan_status"] = "ERROR"   # never expose path or internal detail
        _log.error("Image EXIF scan error: %s", exc)
    return r
 
def scan_audio_metadata(file_path: str) -> dict:
    r = {
        "scan_status": "NOT_SCANNED", "channels": None, "channel_description": None,
        "sample_rate_hz": None, "bit_depth": None, "num_frames": None,
        "duration_seconds": None, "duration_str": None,
    }
    try:
        with wave.open(file_path, "rb") as wf:
            ch, sr, sw, nf = wf.getnchannels(), wf.getframerate(), wf.getsampwidth(), wf.getnframes()
        dur = nf / sr if sr else 0
        r.update({
            "channels":            ch,
            "channel_description": {1: "Mono", 2: "Stereo"}.get(ch, f"{ch}-ch"),
            "sample_rate_hz":      sr,
            "bit_depth":           sw * 8,
            "num_frames":          nf,
            "duration_seconds":    round(dur, 3),
            "duration_str":        f"{int(dur // 60)}m {dur % 60:.2f}s",
            "scan_status":         "OK",
        })
        _log.info("Audio WAV scan OK for %s", Path(file_path).name)
    except Exception as exc:
        r["scan_status"] = "ERROR"
        _log.error("Audio WAV scan error: %s", exc)
    return r
 
def scan_file_system_metadata(file_path: str) -> dict:
    try:
        st = os.stat(file_path)
        fmt = lambda ts: datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).isoformat().replace("+00:00", "Z")
        return {
            "fs_created":    fmt(st.st_ctime),
            "fs_modified":   fmt(st.st_mtime),
            "fs_accessed":   fmt(st.st_atime),
            "fs_size_bytes": st.st_size,
            "fs_inode":      st.st_ino,
        }
    except OSError as exc:
        _log.error("FS metadata scan error: %s", type(exc).__name__)
        return {"fs_scan_error": "OS error reading file attributes"}
 
def auto_scan_file(file_path: str) -> dict:
    ext = Path(file_path).suffix.lower()
    r   = {
        "collection_datetime_utc": now_iso(),
        "collection_machine":      socket.gethostname(),
        "file_system":             scan_file_system_metadata(file_path),
    }
    if ext in {".jpg", ".jpeg", ".png"}:
        r["image_exif"] = scan_image_metadata(file_path)
    elif ext == ".wav":
        r["audio_wav"]  = scan_audio_metadata(file_path)
    return r
 
def display_scan_results(scan: dict) -> None:
    if not RICH_AVAILABLE:
        cprint("\n  [AUTO-SCAN]")
        cprint(json.dumps(scan, indent=2))
        return
    console.print("\n[bold cyan]── AUTO-SCAN RESULTS ────────────────────────────────────────────────[/bold cyan]")
    fs = scan.get("file_system", {})
    t = Table(box=box.SIMPLE, show_header=False, padding=(0, 2))
    t.add_column("F", style="dim"); t.add_column("V", style="white")
    t.add_row("Logged At (UTC)", scan.get("collection_datetime_utc", "—"))
    t.add_row("Machine",         scan.get("collection_machine", "—"))
    t.add_row("File Created",    fs.get("fs_created", "—"))
    t.add_row("File Modified",   fs.get("fs_modified", "—"))
    console.print(Panel(t, title="[yellow]File System[/yellow]", border_style="dim"))
    exif = scan.get("image_exif")
    if exif:
        st  = exif.get("scan_status", "?")
        col = "green" if st == "OK" else "red"
        t2  = Table(box=box.SIMPLE, show_header=False, padding=(0, 2))
        t2.add_column("F", style="dim"); t2.add_column("V", style="white")
        t2.add_row("Status",    f"[{col}]{st}[/{col}]")
        t2.add_row("Camera",    f"{exif.get('camera_make') or '—'} {exif.get('camera_model') or ''}")
        t2.add_row("Date Taken", exif.get("date_taken") or "—")
        t2.add_row("Resolution", f"{exif.get('image_width')}x{exif.get('image_height')}" if exif.get("image_width") else "—")
        t2.add_row("GPS",       f"[green]{exif.get('gps_location_str')}[/green]" if exif.get("gps_location_str") else "[dim]No GPS[/dim]")
        console.print(Panel(t2, title="[yellow]Image EXIF[/yellow]", border_style="dim"))
    audio = scan.get("audio_wav")
    if audio:
        st  = audio.get("scan_status", "?")
        col = "green" if st == "OK" else "red"
        t3  = Table(box=box.SIMPLE, show_header=False, padding=(0, 2))
        t3.add_column("F", style="dim"); t3.add_column("V", style="white")
        t3.add_row("Status",     f"[{col}]{st}[/{col}]")
        t3.add_row("Channels",   f"{audio.get('channels')} ({audio.get('channel_description', '—')})")
        t3.add_row("Rate/Depth", f"{audio.get('sample_rate_hz'):,} Hz / {audio.get('bit_depth')} bit" if audio.get("sample_rate_hz") else "—")
        t3.add_row("Duration",   audio.get("duration_str") or "—")
        console.print(Panel(t3, title="[yellow]Audio WAV[/yellow]", border_style="dim"))
 
# ── Metadata Prompts ──────────────────────────────────────────────────────────
 
def collect_case_info(cfg: dict) -> dict:
    """
    Collect case information either interactively or from --from-record spec.
    When a spec is active, all fields under "case_info" must be present; the
    values still flow through the same validators as interactive input.
    """
    if _ACTIVE_SPEC is None:
        cprint("\n[bold yellow]── CASE INFORMATION ─────────────────────────────────────────────────[/bold yellow]")
        return {
            "case_number":    _validate_name_field(prompt("Case Number"),                                          "case_number"),
            "case_name":      _validate_name_field(prompt("Case Name / Title"),                                    "case_name"),
            "court_agency":   _validate_name_field(prompt("Court / Agency",  cfg.get("agency_name", "")),         "court_agency"),
            "jurisdiction":   _validate_name_field(prompt("Jurisdiction",    cfg.get("default_jurisdiction", "")), "jurisdiction"),
            "classification": _prompt_choice("Classification", VALID_CLASSIFICATIONS,
                                             cfg.get("default_classification", "UNCLASSIFIED")),
        }
    # Spec-driven path — same validators, no prompting.
    classification = _spec_value("case_info", "classification", "Classification")
    if classification not in VALID_CLASSIFICATIONS:
        allowed = ", ".join(sorted(VALID_CLASSIFICATIONS))
        cprint(f"[bold red]ERROR: case_info.classification must be one of "
               f"({allowed}); got {classification!r}[/bold red]")
        sys.exit(1)
    return {
        "case_number":    _validate_name_field(_spec_value("case_info", "case_number",  "Case Number"),       "case_number"),
        "case_name":      _validate_name_field(_spec_value("case_info", "case_name",    "Case Name"),         "case_name"),
        "court_agency":   _validate_name_field(_spec_value("case_info", "court_agency", "Court / Agency"),    "court_agency"),
        "jurisdiction":   _validate_name_field(_spec_value("case_info", "jurisdiction", "Jurisdiction"),      "jurisdiction"),
        "classification": classification,
    }
 
def collect_investigator() -> dict:
    if _ACTIVE_SPEC is None:
        cprint("\n[bold yellow]── LEAD INVESTIGATOR ────────────────────────────────────────────────[/bold yellow]")
        return {
            "name":       _validate_name_field(prompt("Investigator Name"),    "investigator_name"),
            "badge_id":   _sanitize(prompt("Badge / ID Number"),               max_len=64,  label="badge_id"),
            "rank_title": _validate_name_field(prompt("Rank / Title"),         "rank_title"),
            "agency":     _validate_name_field(prompt("Agency / Department"),  "agency"),
            "email":      _prompt_email("Email"),
            "phone":      _prompt_phone("Phone"),
        }
    # Spec-driven path — apply the same sanitisers + structural checks the
    # interactive prompts would, but error out (don't re-prompt) on bad input.
    email_raw = _spec_value("investigator", "email", "Email")
    if email_raw:
        email_clean = _sanitize_email(email_raw)
        if not ("@" in email_clean
                and 0 < email_clean.index("@") < len(email_clean) - 1):
            cprint(f"[bold red]ERROR: investigator.email invalid: {email_raw!r} "
                   "(must contain '@' with local-part and domain)[/bold red]")
            sys.exit(1)
    else:
        email_clean = ""
    phone_raw = _spec_value("investigator", "phone", "Phone")
    if phone_raw:
        phone_clean = _sanitize_phone(phone_raw)
        if not phone_clean:
            cprint(f"[bold red]ERROR: investigator.phone invalid: {phone_raw!r} "
                   "(only digits, spaces, +, -, (, ), . allowed)[/bold red]")
            sys.exit(1)
    else:
        phone_clean = ""
    return {
        "name":       _validate_name_field(_spec_value("investigator", "name",       "Investigator Name"), "investigator_name"),
        "badge_id":   _sanitize(_spec_value("investigator", "badge_id",   "Badge / ID Number"), max_len=64, label="badge_id"),
        "rank_title": _validate_name_field(_spec_value("investigator", "rank_title", "Rank / Title"),      "rank_title"),
        "agency":     _validate_name_field(_spec_value("investigator", "agency",     "Agency / Department"), "agency"),
        "email":      email_clean,
        "phone":      phone_clean,
    }
 
def collect_witness(cfg: dict) -> Optional[dict]:
    require = cfg.get("require_witness", False)
    if _ACTIVE_SPEC is None:
        cprint("\n[bold yellow]── WITNESS / CO-SIGNER " + ("(required)" if require else "(optional)") + " ──────────────────────────[/bold yellow]")
        if not require:
            ans = prompt("Add a witness / co-signer? (y/N)", "n").strip().lower()
            if ans != "y":
                return None
        return {
            "name":       _validate_name_field(prompt("Witness Name"),         "witness_name"),
            "badge_id":   _sanitize(prompt("Witness Badge / ID"),              max_len=64,  label="witness_badge_id"),
            "rank_title": _validate_name_field(prompt("Witness Rank / Title"), "witness_rank_title"),
            "agency":     _validate_name_field(prompt("Witness Agency"),       "witness_agency"),
            "signed_at":  now_iso(),
            "statement":  prompt_note("Witness Statement / Notes"),
        }
    # Spec-driven path. JSON null or missing "witness" section → no witness
    # (unless `require_witness` is set in cfg, in which case we error out).
    wit = _ACTIVE_SPEC.get("witness")
    if wit is None:
        if require:
            cprint("[bold red]ERROR: cfg requires a witness but --from-record "
                   "has witness: null. Provide a witness object.[/bold red]")
            sys.exit(1)
        return None
    if not isinstance(wit, dict):
        cprint("[bold red]ERROR: --from-record 'witness' must be null or an object.[/bold red]")
        sys.exit(1)
    def _w(key, label):
        if key not in wit:
            cprint(f"[bold red]ERROR: --from-record witness.{key} ({label}) is required.[/bold red]")
            sys.exit(1)
        return wit[key]
    return {
        "name":       _validate_name_field(_w("name", "Witness Name"),           "witness_name"),
        "badge_id":   _sanitize(_w("badge_id", "Witness Badge / ID"),            max_len=64, label="witness_badge_id"),
        "rank_title": _validate_name_field(_w("rank_title", "Witness Rank / Title"), "witness_rank_title"),
        "agency":     _validate_name_field(_w("agency", "Witness Agency"),       "witness_agency"),
        "signed_at":  now_iso(),
        "statement":  _sanitize(wit.get("statement", ""), max_len=_MAX_NOTE, label="witness_statement"),
    }
 
def collect_collection_details(scan: dict, cfg: dict) -> dict:
    exif       = scan.get("image_exif", {})
    auto_dev   = f"{exif.get('camera_make') or ''} {exif.get('camera_model') or ''}".strip()
    auto_loc   = exif.get("gps_location_str") or ""
    if _ACTIVE_SPEC is None:
        cprint("\n[bold yellow]── COLLECTION DETAILS ───────────────────────────────────────────────[/bold yellow]")
        if auto_dev: cprint(f"  [dim]Auto-detected device: {auto_dev}[/dim]")
        if auto_loc: cprint(f"  [dim]Auto-detected GPS: {auto_loc}[/dim]")
        return {
            "collection_date":          datetime.date.today().isoformat(),
            "collection_datetime_utc":  scan.get("collection_datetime_utc"),
            "collection_location":      _validate_name_field(prompt("Collection Location", auto_loc),   "collection_location", max_len=256),
            "collection_method":        _prompt_choice("Collection Method", VALID_COLLECTION_METHODS,
                                                       cfg.get("default_collection_method", "Direct")),
            "device_make_model":        _validate_name_field(prompt("Source Device Make/Model", auto_dev), "device_make_model"),
            "device_serial":            _sanitize(prompt("Source Device Serial #"), max_len=128, label="device_serial"),
            "notes":                    prompt_note("Collection Notes"),
        }
    # Spec-driven path. Same validators; classifier-style fields raise on bad input.
    method = _spec_value("collection", "collection_method", "Collection Method")
    if method not in VALID_COLLECTION_METHODS:
        allowed = ", ".join(sorted(VALID_COLLECTION_METHODS))
        cprint(f"[bold red]ERROR: collection.collection_method must be one of "
               f"({allowed}); got {method!r}[/bold red]")
        sys.exit(1)
    return {
        "collection_date":          datetime.date.today().isoformat(),
        "collection_datetime_utc":  scan.get("collection_datetime_utc"),
        "collection_location":      _validate_name_field(
            _spec_value("collection", "collection_location", "Collection Location"),
            "collection_location", max_len=256),
        "collection_method":        method,
        "device_make_model":        _validate_name_field(
            _spec_value("collection", "device_make_model", "Source Device Make/Model"),
            "device_make_model"),
        "device_serial":            _sanitize(
            _spec_value("collection", "device_serial",     "Source Device Serial #"),
            max_len=128, label="device_serial"),
        "notes":                    _sanitize(
            _spec_value("collection", "notes",             "Collection Notes"),
            max_len=_MAX_NOTE, label="collection_notes"),
    }
 
# ── Duplicate Resolution ──────────────────────────────────────────────────────
 
def delete_evidence_entry(evidence_id: str, db: dict) -> None:
    entry = db["evidence"].get(evidence_id)
    if not entry:
        cprint(f"[red]Entry not found: {evidence_id}[/red]")
        return
    for f in LOG_DIR.iterdir():
        if f.name.startswith(evidence_id):
            try:
                f.unlink()
                cprint(f"  [dim]Removed: {f.name}[/dim]")
                _log.info("Deleted log file: %s", f.name)
            except OSError:
                cprint(f"[red]  Cannot delete {f.name}[/red]")
    db["evidence"].pop(evidence_id, None)
    db["hashes"].pop(entry.get("sha256", ""), None)
    save_registry(db)
    audit("ENTRY_DELETED", f"Deleted {evidence_id}")
    cprint(f"[green][+] Deleted entry {evidence_id}[/green]")
 
def handle_duplicate(dup_id: str, db: dict) -> str:
    entry = db["evidence"].get(dup_id, {})
    if RICH_AVAILABLE:
        console.print(Panel(
            f"[bold red]DUPLICATE FILE DETECTED[/bold red]\n\n"
            f"  Evidence ID   : [yellow]{dup_id}[/yellow]\n"
            f"  File          : {entry.get('file_name', '—')}\n"
            f"  Case #        : {entry.get('case_number', '—')}\n"
            f"  Investigator  : {entry.get('investigator', '—')}\n"
            f"  Status        : {entry.get('status', '—')}\n"
            f"  Logged At     : {entry.get('logged_at', '—')}\n"
            f"  SHA-256       : [dim]{entry.get('sha256', '—')}[/dim]",
            title="Duplicate", border_style="red"))
        console.print(
            "\n  [bold cyan][1][/bold cyan] Delete old entry + logs, log this file fresh\n"
            "  [bold cyan][2][/bold cyan] Keep old entry, create a second entry alongside it\n"
            "  [bold cyan][3][/bold cyan] Abort — do not log this file\n")
        choice = Prompt.ask("  Choose", choices=["1", "2", "3"], default="3")
    else:
        print(f"\nDUPLICATE: {dup_id} | {entry.get('file_name')} | {entry.get('logged_at')}")
        print("  [1] Delete old  [2] Keep both  [3] Abort")
        choice = input("  Choose [1/2/3]: ").strip() or "3"
    if choice == "1":
        confirmed = Confirm.ask(f"  [red]Permanently delete {dup_id} and its log files?[/red]") \
                    if RICH_AVAILABLE else input(f"  Delete {dup_id}? (y/N): ").strip().lower() == "y"
        return "delete_old" if confirmed else "abort"
    elif choice == "2":
        cprint("[yellow][!] Creating second entry for same file.[/yellow]")
        return "keep_both"
    return "abort"
 
# ── Custody Entry ─────────────────────────────────────────────────────────────
 
def build_custody_entry(action: str, handler: str, badge: str, agency: str, notes: str) -> dict:
    return {
        "timestamp": now_iso(),
        "action":    action,
        "handler":   handler,
        "badge_id":  badge,
        "agency":    agency,
        "notes":     notes,
        "machine":   get_machine_info(),
    }
 
# ── Tamper Detection ──────────────────────────────────────────────────────────
 
def verify_integrity(log_path: str, public_key) -> dict:
    record, log_path = _load_log_record(log_path)

    fp = record["file"]["original_path"]
    if not Path(fp).exists():
        # File may have been moved to intake/processed/ after logging — check there
        file_name = Path(fp).name
        evidence_id = record["evidence_id"]
        fallbacks = [
            INTAKE_DIR / "processed" / file_name,
            INTAKE_DIR / "processed" / f"{Path(fp).stem}_{evidence_id}{Path(fp).suffix}",
            INTAKE_DIR / file_name,
            BASE_DIR / file_name,
        ]
        resolved = next((str(p) for p in fallbacks if p.exists()), None)
        if resolved:
            _log.info("Integrity check: original path gone, found file at %s", resolved)
            fp = resolved
        else:
            _log.warning("Integrity check: source file not found for %s", record["evidence_id"])
            return {"status": "FILE_NOT_FOUND", "detail": "Source file has been moved or deleted"}
 
    cur    = compute_hashes(fp)
    stored = record["hashes"]["sha256"]
    tampered = cur["sha256"] != stored
 
    sig_valid = False
    if public_key and record.get("signature") not in (None, "SIGNATURE_UNAVAILABLE"):
        sig_valid = verify_signature(
            public_key,
            record["evidence_id"],
            record["logged_at"],
            stored,
            record.get("signature", ""),
        )
 
    result = {
        "status":          "TAMPERED" if tampered else "INTACT",
        "stored_sha256":   stored,
        "current_sha256":  cur["sha256"],
        "hash_match":      not tampered,
        "signature_valid": sig_valid,
        "checked_at":      now_iso(),
    }
    # Persist the check into the record's integrity_checks history so the
    # reliability engine (INT-100 / INT-101) can reason over the chain of
    # verifications. This converts every verify call into a positive
    # attestation that *at this time, the bytes matched the signed hash*.
    # We do this on a best-effort basis — a write failure here must not
    # mask the verification result itself.
    try:
        record.setdefault("integrity_checks", []).append(result)
        _atomic_write(Path(log_path), json.dumps(record, indent=2),
                      mode=FILE_MODES["evidence_json"])
    except OSError as exc:
        _log.warning("Could not persist integrity_check entry to %s: %s",
                     log_path, type(exc).__name__)

    audit("INTEGRITY_CHECK", f"{record['evidence_id']} — {'TAMPERED' if tampered else 'INTACT'}")
    _log.warning("Integrity check: %s is %s", record["evidence_id"], result["status"])
    return result
 
# ── Human-Readable Report ─────────────────────────────────────────────────────
 
def export_human_readable(record: dict, out_path: str) -> None:
    W = 78; hdiv = "=" * W; div = "-" * W
    ts = record.get("timestamp", {}) or {}
    legally_trusted = bool(ts.get("legally_trusted", False))

    lines = [hdiv]
    # Prominent top-of-report banner if the timestamp is not legally trusted.
    if not legally_trusted:
        lines += [
            "!" * W,
            "  WARNING: NOT LEGALLY TRUSTED TIMESTAMP".center(W),
            "  This record does not carry a valid RFC 3161 timestamp.".center(W),
            "  It has NO evidentiary weight as to the time of creation.".center(W),
            "!" * W,
        ]
    lines += [
        "  DIGITAL EVIDENCE — CHAIN OF CUSTODY REPORT".center(W),
        f"  Schema Version   : {record.get('schema_version', 'UNKNOWN')}",
        hdiv,
        f"  Evidence ID      : {record['evidence_id']}",
        f"  Status           : {record.get('status', 'ACTIVE')}",
        f"  Case Number      : {record['case_info']['case_number']}",
        f"  Case Name        : {record['case_info']['case_name']}",
        f"  Court/Agency     : {record['case_info']['court_agency']}",
        f"  Classification   : {record['case_info']['classification']}",
        f"  Logged At (UTC)  : {record['chain_of_custody'][0]['timestamp']}",
        "",
        div, "  FILE INFORMATION", div,
        f"  File Name        : {record['file']['name']}",
        f"  File Type        : {record['file']['type']}",
        f"  Size             : {record['file']['size_bytes']:,} bytes",
        f"  Original Path    : {record['file']['original_path']}",
        "",
        div, "  CRYPTOGRAPHIC HASHES", div,
        f"  SHA-256          : {record['hashes']['sha256']}",
        f"  SHA-512          : {record['hashes']['sha512']}",
        f"  MD5 (WEAK)       : {record['hashes']['md5']}  [LEGACY ONLY]",
        "",
        div, "  DIGITAL SIGNATURE", div,
        f"  Algorithm        : {record.get('signature_algorithm', 'UNKNOWN')}",
        f"  Signature (b64)  : {record['signature'][:72]}...",
        "",
        div, "  RFC 3161 TIMESTAMP", div,
        f"  Legally Trusted  : {'YES' if legally_trusted else 'NO — NOT A LEGALLY TRUSTED TIMESTAMP'}",
        f"  TSA URL          : {ts.get('tsa_url', '—')}",
        f"  Type             : {ts.get('type', '—')}",
        f"  Status           : {ts.get('status', '—')}",
        f"  Timestamp        : {ts.get('timestamp', '—')}",
        f"  Serial           : {ts.get('serial_number', '—')}",
        f"  Trust Note       : {ts.get('trust_note', '—')}",
        "",
    ]
    witness = record.get("witness")
    if witness:
        lines += [
            div, "  WITNESS / CO-SIGNER", div,
            f"  Name             : {witness['name']}",
            f"  Badge / ID       : {witness['badge_id']}",
            f"  Rank / Title     : {witness['rank_title']}",
            f"  Agency           : {witness['agency']}",
            f"  Signed At        : {witness['signed_at']}",
            f"  Statement        : {witness['statement']}",
            "",
        ]
    lines += [div, "  CHAIN OF CUSTODY", div]
    for i, e in enumerate(record["chain_of_custody"], 1):
        lines += [
            f"  Entry #{i}",
            f"    Action    : {e['action']}",
            f"    Handler   : {e['handler']} (Badge: {e['badge_id']})",
            f"    Agency    : {e['agency']}",
            f"    Timestamp : {e['timestamp']}",
            f"    Notes     : {e['notes']}",
            f"    Machine   : {e['machine']['hostname']} ({e['machine']['platform']}) — Session: {e['machine'].get('session_id', '—')}",
            "",
        ]
    for n in record.get("notes_history", []):
        lines += [div, "  NOTES HISTORY", div,
                  f"  [{n['timestamp']}]  {n['author']} ({n['badge_id']})",
                  f"    {n['note']}", ""]
    for s in record.get("status_history", []):
        lines += [div, "  STATUS HISTORY", div,
                  f"  [{s['timestamp']}]  {s['from_status']} -> {s['to_status']}",
                  f"    Reason: {s['reason']}", ""]
    scan = record.get("auto_scan", {})
    if scan:
        fs = scan.get("file_system", {})
        lines += [
            div, "  AUTO-SCANNED METADATA", div,
            f"  Logged At (UTC)  : {scan.get('collection_datetime_utc', '—')}",
            f"  Machine          : {scan.get('collection_machine', '—')}",
            f"  File Created     : {fs.get('fs_created', '—')}",
            f"  File Modified    : {fs.get('fs_modified', '—')}",
            "",
        ]

    # v8.0: append all reliability snapshots (most recent last).
    rel_reports = record.get("reliability_reports") or []
    for rep_d in rel_reports:
        nonzero = [f"{n} {sev}" for sev, n in (rep_d.get("summary") or {}).items()
                   if n > 0]
        summary_line = ", ".join(nonzero) if nonzero else "none"
        method_ver = str(rep_d.get("methodology_version", "—"))
        is_v2      = method_ver.startswith("2")
        classification = rep_d.get("classification")  # v2 only
        fatal_codes    = rep_d.get("fatal_findings") or []  # v2 only

        lines += [
            div, "  RELIABILITY ANALYSIS", div,
            f"  Generated At         : {rep_d.get('generated_at', '—')}",
            f"  Methodology Version  : v{method_ver}",
            f"  Reliability Score    : {rep_d.get('score', '—')} / 100",
            f"  Confidence           : {rep_d.get('confidence', '—')}",
        ]
        if classification:
            tag = "  *** INVALID ***" if classification == "INVALID" else ""
            lines.append(f"  Classification       : {classification}{tag}")
        if fatal_codes:
            lines.append(f"  Fatal Findings       : {', '.join(fatal_codes)}")
        lines.append(
            f"  Findings             : {len(rep_d.get('findings') or [])} "
            f"({summary_line})"
        )
        lines.append("")

        # v2: dimension breakdown table (skipped silently for legacy v1 reports).
        dims = rep_d.get("dimensions") or {}
        if is_v2 and dims:
            lines.append("  DIMENSION BREAKDOWN")
            lines.append(f"  {'Dimension':<20}{'Weight':>8}{'Subscore':>10}{'Findings':>10}  Principle")
            # Preserve declared dimension order if present in the dict, otherwise sort.
            for dname, d in dims.items():
                w   = d.get("weight", 0)
                sub = d.get("subscore", "—")
                fc  = d.get("finding_count", 0)
                pr  = d.get("principle", "—")
                lines.append(f"  {dname:<20}{w:>8.2f}{sub:>10}{fc:>10}  {pr}")
            lines.append("")

        for f in rep_d.get("findings") or []:
            sev  = f.get("severity", "?")
            code = f.get("code",     "?")
            # v2 emits "dimension"; v1 emits "category"; prefer v2 label when present.
            cat  = f.get("dimension") or f.get("category", "?")
            msg  = f.get("message",  "")
            lines.append(f"    [{sev:<8}] {code} ({cat})  {msg}")
            for k, v in (f.get("evidence") or {}).items():
                val_str = str(v)
                if len(val_str) > 100:
                    val_str = val_str[:97] + "..."
                lines.append(f"               {k} = {val_str}")
        lines.append("")

    lines += [hdiv, "  This report is generated automatically. Verify hashes independently.", hdiv, ""]
    _atomic_write(Path(out_path), "\n".join(lines), mode=0o640)
 
# ── Evidence Status ───────────────────────────────────────────────────────────
 
def set_evidence_status(log_path: str, db: dict) -> None:
    record, log_path = _load_log_record(log_path)
    eid     = record["evidence_id"]
    current = record.get("status", "ACTIVE")
    cprint(f"\n[bold cyan]{eid}[/bold cyan] — [yellow]{record['file']['name']}[/yellow]")
    cprint(f"  Current status: [bold]{current}[/bold]\n")
    if RICH_AVAILABLE:
        for i, s in enumerate(EVIDENCE_STATUSES, 1):
            col = STATUS_COLORS.get(s, "white")
            cprint(f"  [bold cyan][{i}][/bold cyan] [{col}]{s}[/{col}]{'  <-- current' if s == current else ''}")
        choice = Prompt.ask("\n  New status", choices=[str(i) for i in range(1, len(EVIDENCE_STATUSES) + 1)])
    else:
        for i, s in enumerate(EVIDENCE_STATUSES, 1):
            print(f"  [{i}] {s}" + ("  <-- current" if s == current else ""))
        choice = input("  New status number: ").strip()
    new_status = EVIDENCE_STATUSES[int(choice) - 1]
    reason     = prompt("Reason / Notes for status change")
    record["status"] = new_status
    record.setdefault("status_history", []).append({
        "timestamp":   now_iso(),
        "from_status": current,
        "to_status":   new_status,
        "reason":      reason,
        "machine":     get_machine_info(),
    })
    _atomic_write(Path(log_path), json.dumps(record, indent=2), mode=FILE_MODES["evidence_json"])
    export_human_readable(record, log_path.replace(".json", "_report.txt"))
    update_registry_field(db, eid, "status", new_status)
    audit("STATUS_CHANGED", f"{eid}: {current} -> {new_status} | {reason}")
    cprint(f"\n[green][+] Status: [bold]{current}[/bold] -> [bold]{new_status}[/bold][/green]")

# ── Notes ─────────────────────────────────────────────────────────────────────

def add_note(log_path: str) -> None:
    record, log_path = _load_log_record(log_path)
    eid    = record["evidence_id"]
    cprint(f"\n[bold cyan]Adding note to:[/bold cyan] {eid} — {record['file']['name']}")
    author = prompt("Your Name")
    badge  = prompt("Your Badge / ID")
    note   = prompt_note("Note")
    record.setdefault("notes_history", []).append({
        "timestamp": now_iso(),
        "author":    author,
        "badge_id":  badge,
        "note":      note,
        "machine":   get_machine_info(),
    })
    _atomic_write(Path(log_path), json.dumps(record, indent=2), mode=FILE_MODES["evidence_json"])
    export_human_readable(record, log_path.replace(".json", "_report.txt"))
    audit("NOTE_ADDED", f"{eid} — by {author} ({badge})")
    cprint(f"[green][+] Note added. Total notes: {len(record['notes_history'])}[/green]")
 
# ── Case Bundling ─────────────────────────────────────────────────────────────
 
def bundle_case(case_number: str, db: dict) -> None:
    cn      = case_number.strip().upper()
    matches = {eid: e for eid, e in db["evidence"].items()
               if e.get("case_number", "").strip().upper() == cn}
    if not matches:
        cprint(f"[red]No evidence found for case: {case_number}[/red]")
        return
    safe     = re.sub(r"[^a-zA-Z0-9_-]", "_", case_number)
    case_dir = CASES_DIR / safe
    case_dir.mkdir(parents=True, exist_ok=True)
    cprint(f"\n[bold green]Bundling {len(matches)} item(s) for case:[/bold green] [yellow]{case_number}[/yellow]")
    manifest = {
        "case_number": case_number,
        "bundled_at":  now_iso(),
        "bundled_by":  socket.gethostname(),
        "session_id":  SESSION_ID,
        "total_items": len(matches),
        "items":       [],
    }
    for eid, entry in matches.items():
        copied = []
        for f in LOG_DIR.iterdir():
            if f.name.startswith(eid):
                shutil.copy2(str(f), str(case_dir / f.name))
                copied.append(f.name)
                cprint(f"  [dim]Copied: {f.name}[/dim]")
        manifest["items"].append({
            "evidence_id":  eid,
            "file_name":    entry["file_name"],
            "investigator": entry["investigator"],
            "logged_at":    entry["logged_at"],
            "status":       entry.get("status", "ACTIVE"),
            "sha256":       entry["sha256"],
            "log_files":    copied,
        })
    _atomic_write(case_dir / "manifest.json", json.dumps(manifest, indent=2), mode=0o640)

    # Human-readable companion to manifest.json. A prosecutor or clerk should be
    # able to read the bundle contents without parsing JSON. Same facts as the
    # manifest, formatted as a plain-text cover sheet.
    lines = []
    lines.append("=" * 70)
    lines.append("DIGITAL EVIDENCE CASE BUNDLE — MANIFEST REPORT")
    lines.append("=" * 70)
    lines.append(f"Case number    : {case_number}")
    lines.append(f"Bundled at     : {manifest['bundled_at']}")
    lines.append(f"Bundled by host: {manifest['bundled_by']}")
    lines.append(f"Session ID     : {manifest['session_id']}")
    lines.append(f"Total items    : {manifest['total_items']}")
    lines.append("=" * 70)
    lines.append("")
    for i, item in enumerate(manifest["items"], 1):
        lines.append(f"ITEM {i} of {manifest['total_items']}")
        lines.append(f"  Evidence ID  : {item['evidence_id']}")
        lines.append(f"  File name    : {item['file_name']}")
        lines.append(f"  Investigator : {item['investigator']}")
        lines.append(f"  Logged at    : {item['logged_at']}")
        lines.append(f"  Status       : {item['status']}")
        lines.append(f"  SHA-256      : {item['sha256']}")
        lines.append(f"  Bundled files: {', '.join(item['log_files']) or '(none found)'}")
        lines.append("")
    lines.append("-" * 70)
    lines.append("Verify any item with:  python evidence_logger.py verify <EVIDENCE_ID>")
    lines.append("SHA-256 values above must match the corresponding JSON record.")
    lines.append("-" * 70)
    _atomic_write(case_dir / "manifest_report.txt", "\n".join(lines) + "\n", mode=0o640)

    audit("CASE_BUNDLED", f"Case {case_number} — {len(matches)} items -> cases/{safe}/")
    cprint(f"\n[green][+] Bundle:[/green] [white]cases/{safe}/[/white]  "
           f"({len(matches) * 2} log files + manifest.json + manifest_report.txt)")
 
# ── Core Log Function ─────────────────────────────────────────────────────────
 
def log_evidence(file_path: str, private_key, public_key, db: dict, cfg: dict) -> dict:
    # Path validation
    try:
        path = _validate_safe_path(file_path, allowed_roots=(BASE_DIR, INTAKE_DIR, "/tmp"))
    except ValueError:
        cprint("[red][ERROR] Supplied path is outside allowed directories.[/red]")
        _log.warning("Path-traversal attempt rejected: %s", file_path[:200])
        sys.exit(1)
 
    if not path.exists():
        cprint("[red][ERROR] File not found.[/red]")
        sys.exit(1)
    if path.suffix.lower() not in SUPPORTED_EXTENSIONS:
        cprint(f"[red][ERROR] Unsupported file type: {path.suffix}[/red]")
        sys.exit(1)
 
    cprint(f"\n[bold green]Processing:[/bold green] [white]{path.name}[/white]")
    cprint("  [dim]Scanning file metadata…[/dim]")
    scan = auto_scan_file(str(path))
    display_scan_results(scan)
 
    cprint("  [dim]Computing hashes…[/dim]")
    file_hashes = compute_hashes(str(path))
 
    dup_id = check_duplicate(db, file_hashes["sha256"])
    if dup_id:
        action = handle_duplicate(dup_id, db)
        if action == "abort":
            cprint("[yellow]Aborted.[/yellow]")
            sys.exit(0)
        elif action == "delete_old":
            delete_evidence_entry(dup_id, db)
            dup_id = None
 
    case_info    = collect_case_info(cfg)
    investigator = collect_investigator()
    witness      = collect_witness(cfg)
    collection   = collect_collection_details(scan, cfg)
 
    evidence_id = "EVD-" + str(uuid.uuid4()).upper()[:13]
    logged_at   = now_iso()
 
    cprint("  [dim]Signing record…[/dim]")
    signature, signature_algorithm = sign_record(private_key, evidence_id, logged_at, file_hashes["sha256"])

    cprint("  [dim]Requesting RFC 3161 timestamp…[/dim]")
    ts = request_rfc3161_timestamp(file_hashes["sha256"], cfg.get("tsa_url", TSA_URL))

    custody_entry = build_custody_entry(
        "INITIAL_INTAKE",
        f"{investigator['name']} ({investigator['rank_title']})",
        investigator["badge_id"],
        investigator["agency"],
        collection["notes"] or "Evidence logged at intake.",
    )

    record = {
        "schema_version":       SCHEMA_VERSION,
        "evidence_id":          evidence_id,
        "logged_at":            logged_at,
        "status":               "ACTIVE",
        "status_history":       [],
        "duplicate_of":         dup_id,
        "case_info":            case_info,
        "investigator":         investigator,
        "witness":              witness,
        "collection":           collection,
        "file": {
            "name":         path.name,
            "type":         path.suffix.lower(),
            "size_bytes":   file_hashes["size_bytes"],
            "original_path": str(path),
        },
        "hashes":                file_hashes,
        "auto_scan":             scan,
        "signature":             signature,
        "signature_algorithm":   signature_algorithm,
        "timestamp":             ts,
        "chain_of_custody":      [custody_entry],
        "notes_history":         [],
        "integrity_checks":      [],
    }
 
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    safe_name = re.sub(r"[^a-zA-Z0-9_-]", "_", path.stem)
    log_file  = LOG_DIR / f"{evidence_id}_{safe_name}.json"
    txt_file  = LOG_DIR / f"{evidence_id}_{safe_name}_report.txt"
 
    _atomic_write(log_file, json.dumps(record, indent=2), mode=0o640)
    export_human_readable(record, str(txt_file))
    register_to_db(db, evidence_id, record)

    # v10.0: emit EVIDENCE_LOGGED to the audit trail BEFORE running the
    # reliability auto-snapshot below. Reliability v2.0's CORR-100 check
    # greps the audit trail for an EVIDENCE_LOGGED line matching this
    # evidence_id; if we emit it later (as v8.0–v9.1 did, just before this
    # function returned) the intake-time snapshot fires a HIGH false-positive
    # on every fresh record — "no audit attestation found" — that vanishes
    # the moment the user later runs `analyze` standalone. Same record, same
    # data on disk, different score; confusing and unjustified.
    #
    # By the time we get here, the record has been hashed, signed, JSON-
    # written, txt-mirrored, and registered — that is exactly what
    # EVIDENCE_LOGGED already attested. Nothing semantic changes by moving
    # the audit line a few statements earlier. PAdES signing was never gated
    # on this audit line, and the line is not part of the PAdES byte-range
    # (audit_trail.log lives outside the PDF), so this reorder is purely a
    # fix for the snapshot-timing false positive.
    audit(
        "EVIDENCE_LOGGED",
        f"{evidence_id} | {path.name} | SHA256:{file_hashes['sha256'][:16]}… "
        f"| Case:{case_info['case_number']} | By:{investigator['name']}",
    )

    # v8.0: run the reliability engine while the record is still fresh in
    # memory. The report is appended to record["reliability_reports"] and the
    # JSON log is re-written so the snapshot is captured before PAdES signing.
    # This means the reliability data ends up inside the PAdES byte-range
    # too — same protection envelope as the rest of the record.
    if cfg.get("auto_reliability_check", True) and RELIABILITY_AVAILABLE:
        cprint("  [dim]Running reliability analysis…[/dim]")
        rel_report = _run_reliability_analysis(
            record, db, persist=True, log_path=log_file, quiet=True,
        )
        if rel_report is not None:
            # Refresh the txt report so the reliability section appears.
            export_human_readable(record, str(txt_file))
            # One-line summary on the console — full detail via `analyze`.
            score_color = (
                "green"  if rel_report.confidence == "High"
                else "yellow" if rel_report.confidence == "Medium"
                else "red"
            )
            high_count = (rel_report.summary.get("CRITICAL", 0) +
                          rel_report.summary.get("HIGH", 0))
            cprint(
                f"  [bold]Reliability:[/bold] "
                f"[{score_color}]{rel_report.score}/100 "
                f"({rel_report.confidence})[/{score_color}]"
                + (f"  [red]— {high_count} HIGH/CRITICAL finding(s)[/red]"
                   if high_count else "")
            )
 
    if PADES_AVAILABLE:
        pdf_file = LOG_DIR / f"{evidence_id}_{safe_name}_pades.pdf"
        # NOTE ON CREDENTIALS:
        # The evidence_logger Ed25519 key signs the JSON record payload
        # (evidence_id | logged_at | sha256). That is a DIFFERENT signature
        # from the PAdES signature on the PDF. We deliberately do NOT pass
        # our Ed25519 key as the PAdES signing key — it has no cert chain,
        # so using it would cap the PDF at PAdES-B forever.
        #
        # Instead we let generate_pades_pdf() use its demo-CA path: a
        # persistent 3-tier CA under keys/ca/ issues a leaf for this
        # investigator (cached + reused across runs). That chain is what
        # enables PAdES-B-LTA when a TSA is reachable.
        try:
            generate_pades_pdf(
                record,
                log_file,
                txt_file,
                str(path),
                output_path=pdf_file,
                signer_name=investigator.get("name", "Digital Evidence System"),
                location=investigator.get("agency", "Forensic Lab"),
                # Explicit kwargs for clarity — these are also the defaults:
                use_demo_ca=True,
                tsa_url=cfg.get("tsa_url") or "http://timestamp.digicert.com",
            )
        except Exception as _pades_exc:
            # Surface the real cause — previous versions only logged the
            # exception type, which hid the useful detail. We still avoid
            # leaking file paths to the console, but the full traceback
            # goes into app.log.
            cprint(f"[yellow][!] PAdES PDF generation failed: "
                   f"{type(_pades_exc).__name__}: {_pades_exc}[/yellow]")
            cprint("[yellow]    JSON/TXT logs are intact. See app.log for the full traceback.[/yellow]")
            _log.exception("PAdES generation error")
    else:
        _log.info("PAdES PDF skipped — pades_evidence_pdf module not available")

    # NOTE: EVIDENCE_LOGGED is audited earlier in this function (right after
    # register_to_db) — see the v10.0 comment block above for the rationale.
    _log.info("Evidence logged: %s for case %s", evidence_id, case_info["case_number"])
 
    return {
        "evidence_id":      evidence_id,
        "log_json":         str(log_file),
        "log_txt":          str(txt_file),
        "hashes":           file_hashes,
        "ts_status":        ts["status"],
        "legally_trusted":  bool(ts.get("legally_trusted", False)),
        "signature":        signature[:32] + "...",
        "signature_alg":    signature_algorithm,
        "duplicate_of":     dup_id,
        "witness":          witness["name"] if witness else None,
    }
 
# ── Reliability Analysis ──────────────────────────────────────────────────────
#
# Companion to verify_integrity(). Where verify checks *the bytes still match
# the signed hash*, reliability evaluates whether the record's story hangs
# together: timestamps consistent across sources, custody chain continuous,
# trusted timestamp present, audit-trail attestation present, etc.
#
# A record can pass `verify` (signature valid, hash matches) but score poorly
# on reliability — e.g. when EXIF dates contradict filesystem timestamps. The
# signature only proves the *record* hasn't been touched; reliability
# evaluates whether the *evidence* is internally credible.

def _run_reliability_analysis(record: dict, db: dict, *,
                              persist: bool = True,
                              log_path: Optional[Path] = None,
                              quiet: bool = False):
    """
    Run the reliability engine over *record* and (by default) append the
    report to record["reliability_reports"]. Returns the ReliabilityReport
    dataclass, or None if the engine is unavailable.

    When *persist* is True and *log_path* is given, the record is re-written
    to disk so the new report is captured immediately. The audit trail is
    appended either way — that is what cryptographically anchors the analysis
    event, since the JSON file itself isn't re-signed.
    """
    if not RELIABILITY_AVAILABLE:
        if not quiet:
            cprint("[yellow][!] Reliability engine not available — "
                   "evidence_reliability module failed to import.[/yellow]")
        return None

    audit_path = AUDIT_FILE if AUDIT_FILE.exists() else None
    try:
        report = _reliability.analyze_record(record, db=db, audit_file=audit_path)
    except Exception as exc:
        cprint(f"[red][!] Reliability analysis failed: "
               f"{type(exc).__name__}[/red]")
        _log.exception("Reliability analysis error")
        return None

    if persist:
        record.setdefault("reliability_reports", []).append(report.to_dict())
        if log_path is not None:
            try:
                _atomic_write(Path(log_path), json.dumps(record, indent=2),
                              mode=FILE_MODES["evidence_json"])
            except OSError as exc:
                _log.warning("Could not persist reliability report to %s: %s",
                             log_path, type(exc).__name__)

    # Always audit the analysis event so the report is anchored to the HMAC
    # chain even if persist=False or the JSON write fails. Classification
    # (v2) is included in the audit string so a tampered/invalid record
    # leaves a clear breadcrumb in the audit trail, not just a number.
    classification = getattr(report, "classification", None)
    cls_suffix = f" | classification={classification}" if classification else ""
    audit(
        "RELIABILITY_ANALYZED",
        f"{record.get('evidence_id', 'UNKNOWN')} | score={report.score}/100 | "
        f"confidence={report.confidence} | findings={len(report.findings)}"
        f"{cls_suffix}",
    )
    return report


def run_reliability_command(log_arg: str, db: dict, *, as_json: bool = False) -> None:
    """
    Handler for the `analyze` subcommand. Loads the evidence record at
    *log_arg*, runs the engine, prints the report (Rich or plain text), and
    persists the report into the JSON log file.
    """
    if not RELIABILITY_AVAILABLE:
        cprint("[red][ERROR] Reliability engine unavailable — "
               "evidence_reliability.py module failed to import.[/red]")
        sys.exit(2)

    record, log_path = _load_log_record(log_arg)
    report = _run_reliability_analysis(record, db,
                                       persist=True,
                                       log_path=Path(log_path),
                                       quiet=False)
    if report is None:
        sys.exit(2)

    # Refresh the txt report so the new reliability section is included.
    txt_path = log_path.replace(".json", "_report.txt")
    try:
        export_human_readable(record, txt_path)
    except Exception:
        _log.exception("Could not refresh human-readable report")

    if as_json:
        # Machine-readable output — no Rich, no decoration.
        print(json.dumps(report.to_dict(), indent=2))
    elif RICH_AVAILABLE:
        _reliability.format_report_rich(report, console)
    else:
        print(_reliability.format_report_text(report))

    # Non-zero exit on INVALID so scripted pipelines and CI can detect a
    # tampered or structurally-broken record without parsing the report.
    # The engine ran successfully — the *evidence* failed — so we use exit
    # code 3 (distinct from "engine unavailable" = 2).
    if getattr(report, "classification", None) == "INVALID":
        sys.exit(3)


# ── Custody Transfer ──────────────────────────────────────────────────────────
 
def add_custody_transfer(log_path: str) -> None:
    record, log_path = _load_log_record(log_path)
    if record.get("status") == "SEALED":
        cprint("[bold red]Evidence is SEALED. Transfers are not permitted.[/bold red]")
        audit("TRANSFER_BLOCKED", f"{record['evidence_id']} — SEALED")
        return
    cprint(f"\n[bold cyan]Adding transfer:[/bold cyan] {record['evidence_id']}")
    cprint("\n[bold yellow]── NEW HANDLER ───────────────────────────────────────────────────────[/bold yellow]")
    name   = prompt("Handler Name")
    badge  = prompt("Badge / ID")
    agency = prompt("Agency")
    action = _prompt_choice("Action", VALID_TRANSFER_ACTIONS, "TRANSFERRED")
    notes  = prompt_note("Transfer Notes")
    record["chain_of_custody"].append(build_custody_entry(action, name, badge, agency, notes))
    _atomic_write(Path(log_path), json.dumps(record, indent=2), mode=FILE_MODES["evidence_json"])
    export_human_readable(record, log_path.replace(".json", "_report.txt"))
    audit("CUSTODY_TRANSFER", f"{record['evidence_id']} | {action} | to:{name} ({badge}) @ {agency}")
    cprint(f"[green][+] Transfer recorded. Entries: {len(record['chain_of_custody'])}[/green]")
 
# ── Intake ────────────────────────────────────────────────────────────────────
 
def scan_intake_folder() -> list:
    if not INTAKE_DIR.exists():
        return []
    return sorted([f for f in INTAKE_DIR.iterdir()
                   if f.is_file() and f.suffix.lower() in SUPPORTED_EXTENSIONS])
 
def _archive_processed_file(original_path: str, evidence_id: str) -> Optional[Path]:
    """
    If *original_path* sits inside INTAKE_DIR, move it to INTAKE_DIR/processed/
    and return the new path. If the file is elsewhere, leave it in place and
    return None — we don't move files the user stored outside our workspace.
    Handles filename collisions by suffixing with the evidence_id.
    """
    src = Path(original_path).resolve()
    intake_resolved = INTAKE_DIR.resolve()
    # Only move files that live inside intake/ (but not already inside processed/).
    try:
        src.relative_to(intake_resolved)
    except ValueError:
        return None
    processed_dir = (intake_resolved / "processed").resolve()
    try:
        src.relative_to(processed_dir)
        return None  # already in processed/
    except ValueError:
        pass
    processed_dir.mkdir(exist_ok=True)
    dest = processed_dir / src.name
    if dest.exists():
        dest = processed_dir / f"{src.stem}_{evidence_id}{src.suffix}"
    try:
        shutil.move(str(src), str(dest))
        cprint(f"[dim]  Moved to intake/processed/{dest.name}[/dim]")
        _log.info("Archived %s to %s", src.name, dest)
        return dest
    except OSError as exc:
        _log.warning("Could not archive %s: %s", src.name, type(exc).__name__)
        return None

def run_intake(private_key, public_key, db: dict, cfg: dict) -> None:
    files = scan_intake_folder()
    if not files:
        cprint(f"\n[yellow]No supported files in [bold]{INTAKE_DIR}[/bold][/yellow]")
        cprint("[dim]Drop .png / .jpg / .wav files into intake/ and run again.[/dim]")
        return
    # --from-record skips the file-selection prompt: process every file using
    # the same spec. (One spec = one case, applied to all queued evidence.)
    if _ACTIVE_SPEC is not None:
        cprint(f"\n[bold cyan][from-record] Processing all {len(files)} file(s) in intake/[/bold cyan]")
        choice = "all"
    elif RICH_AVAILABLE:
        table = Table(title="Pending Files in intake/", box=box.SIMPLE_HEAD,
                      header_style="bold cyan", border_style="dim")
        table.add_column("#", style="dim", width=4)
        table.add_column("Filename", style="white")
        table.add_column("Type", style="cyan", width=7)
        table.add_column("Size", style="yellow", width=12)
        for i, f in enumerate(files, 1):
            sz = f.stat().st_size
            table.add_row(str(i), f.name, f.suffix.lower(),
                          f"{sz / 1024:.1f} KB" if sz < 1e6 else f"{sz / 1e6:.2f} MB")
        console.print(table)
        choice = Prompt.ask("\n  Log which file? (number / all / q)", default="all")
    else:
        for i, f in enumerate(files, 1):
            print(f"  [{i}] {f.name}")
        choice = input("  Log which? (number/all/q): ").strip().lower() or "all"
    if choice.lower() == "q":
        return
    if choice.lower() == "all":
        targets = files
    else:
        try:
            idx = int(choice) - 1
            targets = [files[idx]] if 0 <= idx < len(files) else []
        except ValueError:
            cprint("[red]Invalid input.[/red]")
            return
    for fp in targets:
        cprint(f"\n[bold green]Logging:[/bold green] [white]{fp.name}[/white]")
        result = log_evidence(str(fp), private_key, public_key, db, cfg)
        print_summary(result)
        _archive_processed_file(str(fp), result["evidence_id"])
 
# ── Print Summary ─────────────────────────────────────────────────────────────
 
def print_summary(result: dict) -> None:
    if not RICH_AVAILABLE:
        print("\n── EVIDENCE LOGGED ──")
        for k, v in result.items():
            print(f"  {k:18s}: {v}")
        if not result.get("legally_trusted", False):
            print("  !! WARNING: TIMESTAMP IS NOT LEGALLY TRUSTED !!")
        return
    table = Table(title="Evidence Successfully Logged", box=box.DOUBLE_EDGE,
                  border_style="green", header_style="bold cyan", show_lines=True)
    table.add_column("Field", style="bold white", min_width=20)
    table.add_column("Value", style="yellow")
    table.add_row("Evidence ID",   result["evidence_id"])
    table.add_row("SHA-256",       result["hashes"]["sha256"])
    table.add_row("SHA-512",       result["hashes"]["sha512"][:64] + "…")
    table.add_row("MD5 (WEAK)",    result["hashes"]["md5"] + "  ⚠ legacy only")
    table.add_row("Size",          f"{result['hashes']['size_bytes']:,} bytes")
    table.add_row("Signature Alg", result.get("signature_alg", "—"))
    table.add_row("Signature",     result["signature"])
    table.add_row("TSA Status",    result["ts_status"])
    trust = result.get("legally_trusted", False)
    trust_cell = "[green]YES[/green]" if trust else "[bold red]NO — NOT LEGALLY TRUSTED[/bold red]"
    table.add_row("Legally Trusted", trust_cell)
    table.add_row("Witness",       result["witness"] or "—")
    table.add_row("Log (JSON)",    result["log_json"])
    table.add_row("Report (TXT)",  result["log_txt"])
    if result["duplicate_of"]:
        table.add_row("[red]Duplicate Of[/red]", result["duplicate_of"])
    console.print(table)
    if not trust:
        console.print(Panel(
            "[bold red]This record carries a simulated (or absent) RFC 3161 timestamp.\n"
            "It is NOT legally trusted and has NO evidentiary weight as to the time of creation.[/bold red]",
            title="⚠  NOT LEGALLY TRUSTED TIMESTAMP  ⚠",
            border_style="red",
        ))
 
# ── List Registry ─────────────────────────────────────────────────────────────
 
def list_registry(db: dict, filter_case=None, filter_status=None) -> None:
    items = list(db["evidence"].items())
    if filter_case:   items = [(e, v) for e, v in items if filter_case.upper() in v.get("case_number", "").upper()]
    if filter_status: items = [(e, v) for e, v in items if v.get("status", "") == filter_status.upper()]
    if not items:
        cprint("[yellow]No matching evidence.[/yellow]")
        return
    if not RICH_AVAILABLE:
        for eid, e in items:
            print(f"{eid} | {e.get('status', '?'):10} | {e['file_name']} | {e['investigator']} | {e['logged_at']}")
        return
    table = Table(title="Evidence Registry", box=box.MINIMAL_DOUBLE_HEAD,
                  header_style="bold cyan", border_style="dim")
    table.add_column("Evidence ID", style="yellow")
    table.add_column("Status", style="white")
    table.add_column("File", style="white")
    table.add_column("Case #", style="cyan")
    table.add_column("Investigator", style="green")
    table.add_column("Logged At", style="dim")
    for eid, e in items:
        st = e.get("status", "ACTIVE")
        sc = STATUS_COLORS.get(st, "white")
        table.add_row(eid, f"[{sc}]{st}[/{sc}]", e["file_name"],
                      e.get("case_number", "—"), e["investigator"], e["logged_at"])
    console.print(table)
 
# ── Audit Trail Viewer ────────────────────────────────────────────────────────
 
def view_audit_trail(last_n: int = 30) -> None:
    if not AUDIT_FILE.exists():
        cprint("[yellow]No audit trail found.[/yellow]")
        return
    lines = AUDIT_FILE.read_text(encoding="utf-8").splitlines()
    shown = lines[-last_n:] if last_n else lines
    if not RICH_AVAILABLE:
        for line in shown:
            print(line)
        return
    table = Table(
        title=f"Audit Trail (last {len(shown)} of {len(lines)} entries)",
        box=box.SIMPLE_HEAD, header_style="bold cyan", border_style="dim", show_lines=False)
    table.add_column("Timestamp",  style="dim",    width=22)
    table.add_column("Operator",   style="cyan",   width=18)
    table.add_column("Action",     style="yellow", width=22)
    table.add_column("Details",    style="white")
    table.add_column("Session",    style="dim",    width=12)
    for line in shown:
        parts = line.split(" | ")
        if len(parts) >= 4:
            detail  = parts[3].split(" | SID:")[0] if " | SID:" in parts[3] else parts[3]
            detail  = detail.split(" | HMAC-SHA512:")[0]
            sid     = ""
            if " | SID:" in line:
                sid_part = line.split(" | SID:")[1]
                sid = sid_part.split(" | ")[0][:8] + "…"
            table.add_row(parts[0], parts[1], parts[2], detail, sid)
        else:
            table.add_row("", "", "", line, "")
    console.print(table)
 
# ── Path Resolvers ────────────────────────────────────────────────────────────
 
def resolve_file_arg(a: str) -> str:
    p = Path(a)
    if p.exists():
        return str(p.resolve())
    ip = INTAKE_DIR / a
    if ip.exists():
        return str(ip.resolve())
    return str(p.resolve())
 
def resolve_log_arg(a: str) -> str:
    """
    Resolve a user-supplied log-path argument. Tries, in order:
      1. The path as given (absolute or relative to cwd).
      2. Inside LOG_DIR (evidence_logs/).
      3. If the user seems to have passed an evidence ID like EVD-XXXX or
         just a stem, we try to match any file in LOG_DIR that starts with it.
    Returns the first hit (absolute path) or the original as-given path.
    """
    p = Path(a)
    if p.exists():
        return str(p.resolve())
    lp = LOG_DIR / a
    if lp.exists():
        return str(lp.resolve())
    # Heuristic: match by stem / evidence ID prefix
    if LOG_DIR.exists():
        stem = Path(a).stem
        hits = [f for f in LOG_DIR.iterdir()
                if f.suffix == ".json" and f.name.startswith(stem)]
        if len(hits) == 1:
            return str(hits[0].resolve())
    return str(p.resolve())

def _load_log_record(user_input: str) -> tuple[dict, str]:
    """
    Resolve, validate, and load an evidence log JSON. Exits with a clear
    message (no stack trace) on any failure. Returns (record, resolved_path).

    This is the single entry point for every command that takes a "log"
    argument — transfer, status, note, verify — so the user can't trip over
    the "I passed a PNG and got a UnicodeDecodeError" problem.
    """
    resolved = resolve_log_arg(user_input)
    path = Path(resolved)

    if not path.exists():
        cprint(f"[bold red][ERROR] No log file found at:[/bold red] {user_input}")
        cprint("")
        cprint("  This command expects a path to an evidence log JSON")
        cprint("  (from the [cyan]evidence_logs/[/cyan] directory), not the original evidence file.")
        cprint("")
        cprint("  To find the log for a piece of evidence, run:")
        cprint("    [cyan]python evidence_logger.py list[/cyan]")
        cprint("  then pass the matching [cyan]evidence_logs/EVD-XXXX_*.json[/cyan] path.")
        sys.exit(1)

    if path.suffix.lower() != ".json":
        cprint(f"[bold red][ERROR] Not an evidence log JSON:[/bold red] {path.name}")
        cprint("")
        cprint(f"  You passed a [yellow]{path.suffix}[/yellow] file. This command needs a .json log")
        cprint("  file from the [cyan]evidence_logs/[/cyan] directory.")
        cprint("")
        cprint("  Did you mean to pass the evidence log instead of the original file?")
        cprint("  Run [cyan]python evidence_logger.py list[/cyan] to see available logs.")
        sys.exit(1)

    try:
        with open(path, "r", encoding="utf-8") as fh:
            record = json.load(fh)
    except UnicodeDecodeError:
        cprint(f"[bold red][ERROR] File is not valid UTF-8 JSON:[/bold red] {path.name}")
        cprint("  This does not look like an evidence log. Check the path.")
        sys.exit(1)
    except json.JSONDecodeError as exc:
        cprint(f"[bold red][ERROR] Log file is not valid JSON:[/bold red] {path.name}")
        cprint(f"  {type(exc).__name__}: {exc.msg} (line {exc.lineno}, col {exc.colno})")
        sys.exit(1)
    except OSError as exc:
        cprint(f"[bold red][ERROR] Cannot read log file:[/bold red] {type(exc).__name__}")
        sys.exit(1)

    # Sanity check — does it look like one of our records?
    required = ("evidence_id", "chain_of_custody", "hashes")
    missing = [k for k in required if k not in record]
    if missing:
        cprint(f"[bold red][ERROR] File is JSON but not an evidence log.[/bold red]")
        cprint(f"  Missing required fields: {', '.join(missing)}")
        cprint(f"  File: {path.name}")
        sys.exit(1)

    return record, str(path)
 
# ── Main CLI ──────────────────────────────────────────────────────────────────
 
def main() -> None:
    if RICH_AVAILABLE:
        console.print(BANNER, style="bold cyan")
    else:
        print(BANNER)
 
    ensure_folders()
    cfg = load_config()

    # v6: enforce file permissions early — catches umask drift from prior runs.
    if cfg.get("enforce_permissions_on_startup", True):
        try:
            _enforce_permissions()
        except Exception as exc:
            _log.warning("Permission enforcement failed: %s", type(exc).__name__)

    # Warn about missing optional dependencies
    missing = []
    if not CRYPTO_AVAILABLE:  missing.append("cryptography")
    if not BCRYPT_AVAILABLE:  missing.append("bcrypt")
    if not REQUESTS_AVAILABLE: missing.append("requests")
    if not PILLOW_AVAILABLE:  missing.append("Pillow")
    if not PADES_AVAILABLE:   missing.append("pades_evidence_pdf")
    if not RELIABILITY_AVAILABLE: missing.append("evidence_reliability")
    if missing:
        cprint(f"[yellow][WARN] Optional packages not installed: {', '.join(missing)}[/yellow]")
        _log.warning("Missing optional packages: %s", missing)

    parser = argparse.ArgumentParser(
        description="Digital Evidence Chain of Custody Logging System v11.0",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    pi = sub.add_parser("intake",       help="Scan intake/ and log pending files")
    pi.add_argument("--from-record", default=None, metavar="FILE",
                    help="Use a JSON spec file to fill the form non-interactively. "
                         "All files in intake/ are processed with the same spec. "
                         "See docs for the spec schema.")
    pl = sub.add_parser("log",     help="Log a specific evidence file")
    pl.add_argument("file")
    pl.add_argument("--from-record", default=None, metavar="FILE",
                    help="Use a JSON spec file to fill the form non-interactively. "
                         "See docs for the spec schema.")
    pv = sub.add_parser("verify",  help="Verify file integrity")
    pv.add_argument("log")
    pt = sub.add_parser("transfer", help="Add custody transfer")
    pt.add_argument("log")
    ps = sub.add_parser("status",  help="Update evidence status")
    ps.add_argument("log")
    pn = sub.add_parser("note",    help="Append a note to an evidence record")
    pn.add_argument("log")
    pb = sub.add_parser("bundle",  help="Bundle all evidence for a case")
    pb.add_argument("case")
    pli = sub.add_parser("list",   help="List registered evidence")
    pli.add_argument("--case",   default=None)
    pli.add_argument("--status", choices=EVIDENCE_STATUSES, default=None)
    pa = sub.add_parser("audit",   help="View audit trail")
    pa.add_argument("--last", type=int, default=30)
    sub.add_parser("verify-audit",     help="Verify HMAC integrity of audit trail")
    sub.add_parser("verify-registry",  help="Verify HMAC integrity of evidence registry")
    sub.add_parser("verify-all",       help="Run all integrity checks (audit + registry + permissions)")
    pra = sub.add_parser("analyze", help="Run reliability analysis on an evidence record")
    pra.add_argument("log")
    pra.add_argument("--json", dest="as_json", action="store_true",
                     help="Emit machine-readable JSON instead of formatted output")
    sub.add_parser("setup-pin",        help="Set / change investigator PIN")
    sub.add_parser("setup-config",     help="Edit configuration file")

    args = parser.parse_args()

    # Load --from-record spec, if provided. The flag exists on the `intake`
    # and `log` subparsers; argparse will set it to None for other commands.
    spec_path = getattr(args, "from_record", None)
    if spec_path:
        global _ACTIVE_SPEC
        _ACTIVE_SPEC = _load_record_spec(spec_path)
        cprint(f"[dim][from-record] Loaded spec: {spec_path}[/dim]")

    # v6: automated startup integrity check. Failures are loud but non-fatal;
    # we still run the requested command so the user can triage.
    startup_integrity_check(cfg)

    # Pre-validate log-path arguments BEFORE unlocking the private key or
    # prompting for the PIN. A command like `verify intake/banner.png` should
    # fail with a clear error instantly — not after the user has typed a
    # passphrase for a command that was never going to work.
    log_arg_commands = {"verify", "transfer", "status", "note", "analyze"}
    if args.command in log_arg_commands:
        # _load_log_record calls sys.exit(1) on bad input with a readable
        # error. Stash the record so the command handler reuses it.
        _prevalidated_record, _prevalidated_path = _load_log_record(args.log)
    else:
        _prevalidated_record = None
        _prevalidated_path = None

    sensitive = {"intake", "log", "transfer", "status", "note", "bundle", "analyze"}
    if args.command in sensitive:
        if not verify_pin(cfg):
            sys.exit(1)

    private_key, public_key = ensure_keypair()
    db = load_registry()

    # For commands that take a log path, pass the already-resolved path so
    # _load_log_record isn't called a second time. The handlers still accept
    # the string arg (tolerant of direct callers), but we've now guaranteed
    # they'll find a valid file there.
    if args.command in log_arg_commands:
        args.log = _prevalidated_path

    if   args.command == "intake":        run_intake(private_key, public_key, db, cfg)
    elif args.command == "log":
        resolved = resolve_file_arg(args.file)
        result   = log_evidence(resolved, private_key, public_key, db, cfg)
        print_summary(result)
        _archive_processed_file(resolved, result["evidence_id"])
    elif args.command == "verify":
        r        = verify_integrity(args.log, public_key)
        status   = r["status"]
        is_error = status in ("FILE_NOT_FOUND", "LOG_READ_ERROR")
        if RICH_AVAILABLE:
            sc = "green" if status == "INTACT" else ("yellow" if is_error else "bold red")
            if is_error:
                body = (
                    f"[{sc}]STATUS: {status}[/{sc}]\n"
                    f"Detail  : {r.get('detail', 'Unknown error')}\n"
                    f"Note    : Cannot verify \u2014 source file must be accessible at its original path."
                )
            else:
                hash_ok = r.get("hash_match", False)
                sig_ok  = r.get("signature_valid", False)
                body = (
                    f"[{sc}]STATUS: {status}[/{sc}]\n"
                    f"Hash Match      : {'[green]\u2714[/green]' if hash_ok else '[red]\u2718[/red]'}\n"
                    f"Signature Valid : {'[green]\u2714[/green]' if sig_ok  else '[red]\u2718[/red]'}\n"
                    f"Stored  SHA-256 : {r.get('stored_sha256', 'N/A')}\n"
                    f"Current SHA-256 : {r.get('current_sha256', 'N/A')}\n"
                    f"Checked At      : {r.get('checked_at', 'N/A')}"
                )
            console.print(Panel(body, title="Integrity Check", border_style=sc))
        else:
            print(f"  STATUS: {status}")
            if is_error:
                print(f"  Detail: {r.get('detail', 'Unknown error')}")
            else:
                for k, v in r.items():
                    print(f"  {k}: {v}")
    elif args.command == "transfer":      add_custody_transfer(args.log)
    elif args.command == "status":        set_evidence_status(args.log, db)
    elif args.command == "note":          add_note(args.log)
    elif args.command == "analyze":       run_reliability_command(args.log, db, as_json=args.as_json)
    elif args.command == "bundle":        bundle_case(args.case, db)
    elif args.command == "list":          list_registry(db, filter_case=args.case, filter_status=args.status)
    elif args.command == "audit":         view_audit_trail(last_n=args.last)
    elif args.command == "verify-audit":  verify_audit_trail()
    elif args.command == "verify-registry":
        ok, reason = verify_registry_integrity()
        if ok:
            cprint("[green][+] Registry MAC OK.[/green]")
        elif reason == "NO_MAC_FILE":
            cprint("[yellow][!] No MAC file present. Run any logging command to establish one.[/yellow]")
        else:
            cprint(f"[bold red][!] Registry MAC FAILED: {reason}[/bold red]")
            sys.exit(3)
    elif args.command == "verify-all":
        cprint("\n[bold cyan]── Audit trail ──[/bold cyan]")
        _ok, fail, _sk = verify_audit_trail()
        cprint("\n[bold cyan]── Registry MAC ──[/bold cyan]")
        reg_ok, reason = verify_registry_integrity()
        cprint(f"  Registry: [{'green' if reg_ok else 'red'}]{reason}[/]")
        cprint("\n[bold cyan]── Permissions ──[/bold cyan]")
        fixed = _enforce_permissions()
        cprint(f"  {'No drift.' if fixed == 0 else f'Corrected {fixed} file(s).'}")
        if fail > 0 or (not reg_ok and reason != "NO_MAC_FILE"):
            sys.exit(3)
    elif args.command == "setup-pin":     setup_pin()
    elif args.command == "setup-config":  run_config_setup()
 
 
if __name__ == "__main__":
    main()