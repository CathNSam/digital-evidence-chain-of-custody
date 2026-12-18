# Changelog

All notable changes to the Digital Evidence Chain of Custody Logger.
Latest version: **v11.0**.

## v11.0 — security hardening (four fixes)

Closes four issues identified in a self-audit of the v10 threat model. Each fix is covered by tests.

- **Audit trail is now a true HMAC chain (not independent per-line MACs).** Each line's HMAC-SHA512 now covers a monotonic `SEQ:` number and a `PREV:` field carrying the previous line's MAC, so deleting or reordering whole lines breaks the chain at `verify-audit` time. Earlier versions (≤ v10) MAC'd each line independently, which detected content edits and forged lines but *not* bulk deletion/reordering; the prose previously called this a "chain" inaccurately. Legacy unchained lines (written before the transition) still verify for content. See `docs/audit_trail.md`.
- **RFC 3161 tokens are validated before `legally_trusted` is set.** A TSA response is now parsed with `asn1crypto` and only marked `legally_trusted: true` if the PKIStatus is *granted* **and** the token's messageImprint matches the evidence hash (SHA-256). A bare HTTP 200 with junk no longer earns trust — it triggers the simulated-fallback consent flow instead. The TSA serial number is now read from the real TSTInfo rather than a byte-slice. (The TSA's signature/chain is still cryptographically validated by pyHanko during the PAdES B-T/LTA pass.)
- **PIN lockout now persists across restarts.** The failed-attempt counter lives in `keys/pin_lockout.json` (0o600); reaching `max_pin_attempts` locks PIN entry for 15 minutes regardless of process restarts. A correct PIN, or `setup-pin`, clears it. Previously the counter was per-process and a restart reset it.
- **Schema version reconciled.** New records carry `schema_version: "8.0"` from a single `SCHEMA_VERSION` constant, ending the drift where code wrote `"8.0"` but docs said `"7.0"`.
- **`bundle` now also writes `manifest_report.txt`** — a plain-text companion to `manifest.json` (the README had always promised both; the report was previously not generated).

## v10.0 — weighted reliability engine

- **Reliability engine v2.0 — six weighted dimensions, not one opaque score.** The single 0–100 reliability score became a *weighted aggregate* of six independent dimensions (INTEGRITY 0.30, AUTHENTICITY 0.20, PROVENANCE 0.20, CONSISTENCY 0.15, TEMPORAL_VALIDITY 0.10, CORROBORATION 0.05). Each finding's penalty is multiplied by `weight / mean_weight` so an INTEGRITY finding hits harder than a CORROBORATION finding by exactly the weight ratio. Reports carry per-dimension subscores. See `docs/reliability_engine.md`.
- **FATAL severity and INVALID classification.** A single FATAL finding short-circuits the weighted math and forces `score = 0, classification = INVALID`. Fatal set: INT-100, INT-101, CUST-001, CUST-005, CUST-010, CONS-100, PROV-003.
- **Five-band classification** (`RELIABLE` ≥90, `MODERATELY_RELIABLE` ≥70, `LOW_RELIABILITY` ≥50, `QUESTIONABLE` <50, `INVALID` on any FATAL), in addition to the legacy `confidence` string.
- **`verify_integrity` now persists** — every `verify` appends an entry to `record["integrity_checks"]`, so a past TAMPERED result permanently fires INT-100 on later analyses.
- **`analyze` exits 3 when classification is INVALID**, distinct from "engine unavailable" (2).
- **Backwards-compatible JSON output** — all v1 keys remain; new keys are additive. `Category` is now an alias for `Dimension`.
- **Intake ordering fix** — `EVIDENCE_LOGGED` is now audited *before* the auto-snapshot, eliminating a false-positive `CORR-100` that made the intake score differ from a later standalone `analyze` by ~5 points. The audit line was never inside the PAdES byte-range.

## v9.1 — batch automation & metadata fix

- **`--from-record FILE`** for batch / non-interactive intake on `intake` and `log`. Every spec value flows through the same validators as interactive input. See `docs/commands.md`.
- **`EVD_PIN` environment variable** for non-interactive PIN supply (single attempt; wrong PIN exits 2 immediately).
- **`/Info` dict bug fixed** — pyHanko's `IncrementalPdfFileWriter.trailer` silently dropped `/Info` mutations, so v7/v8 PDFs carried ReportLab defaults. `/Info` now lives at render time via ReportLab parameters plus a Canvas subclass for `/Producer`; the metadata module became XMP-only.
- **`tests/test_from_record.py`** — 9 end-to-end subprocess tests (happy path + 7 failure modes). Regression test catches the `/Info` bug if reintroduced.
- **`pdf/evidence_pdf_metadata.py --level`** is now validated (`choices=["B","B-T","B-LT","B-LTA"]`).

## v9.0 — modular refactor

- **Modular PDF pipeline** — the monolithic `pades_evidence_pdf.py` (~2,500 lines) split into four single-purpose modules: `evidence_report_pdf.py` (rendering), `evidence_pdf_metadata.py` (Info dict + XMP), `evidence_pades_sign.py` (signing), and `pades_evidence_pdf.py` (orchestrator). Each stage is independently testable with its own CLI.
- **Package reorganization** — grouped into `pdf/`, `core/`, `tests/`, `tools/`; `evidence_logger.py` stays at root.
- **Breaking change — import paths.** `from pades_evidence_pdf import …` → `from pdf import …`; `import evidence_pki` / `import evidence_reliability` → `from core import …`. The on-disk JSON schema was unchanged at v9 (records then carried `"7.0"`; later moved to `"8.0"` in v11), so v7/v8 records load and verify against v9 code without migration.
- **Cleaner test surface** — metadata helpers (`pdf_date_string`, `xml_escape`, `build_info_dict_entries`, `build_xmp_packet`) are now public API.

## v8.0 — reliability engine v1

- **Evidence Reliability Analysis Engine** (`core/evidence_reliability.py`) — evaluates how *believable* a record is, separate from the cryptographic integrity check.
- **Five evaluation categories** (CONSISTENCY, PROVENANCE, CORROBORATION, ANOMALY, TRUSTWORTHINESS) with a flat penalty scheme. *(Superseded by v10's six weighted dimensions + FATAL severity.)*
- **`analyze <log>` CLI** — runs the engine, persists to `reliability_reports` (append-only), emits a `RELIABILITY_ANALYZED` audit line.
- **Auto-snapshot at intake** (config `auto_reliability_check`, default on) — baseline report captured before the PAdES pass, so it lands inside the signed byte-range.
- **`CORR-100` / `CORR-101`** — cross-check that an `EVIDENCE_LOGGED` audit line exists for the record and its timestamp matches `logged_at`, detecting records never HMAC-attested.

## v7.0 — PDF metadata embedding

- **PDF metadata embedding** — every PAdES PDF carries a populated Document Information dictionary plus an XMP stream (Dublin Core, XMP Basic, Adobe PDF, and the custom `evd:` forensic namespace), all sealed under the same PAdES signature. See `docs/pdf_metadata.md`.
- **Three verification scripts** — `tests/test_metadata.py`, `tools/inspect_xmp.py`, `tools/validate_pdf.py`.
- **Schema version bumped to `7.0`** on new records (v6 had carried `"5.0"` due to a drift bug).
