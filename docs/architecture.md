# Architecture

## Layered design

The tool is a layered pipeline. `evidence_logger.py` is the controller (the only file a user runs); `core/` holds shared infrastructure; `pdf/` is a four-stage pipeline where each stage is independently runnable and testable.

```
evidence_logger.py        ← user-facing CLI + record/crypto/audit/registry/TSA/PIN logic (root)
core/
  evidence_pki.py         ← persistent 3-tier demo CA (Root4096 → Inter3072 → Leaf2048)
  evidence_reliability.py ← six-dimension weighted reliability engine (v2.1)
pdf/
  evidence_report_pdf.py  ← pure ReportLab body rendering (no crypto)
  evidence_pdf_metadata.py← Info dict + XMP (incl. custom evd: namespace)
  evidence_pades_sign.py  ← async PAdES B / B-T / B-LTA signing (pyHanko)
  pades_evidence_pdf.py   ← thin orchestrator wiring the three PDF stages
tests/                    ← unit + integration + end-to-end subprocess tests
tools/                    ← diagnostic utilities (inspect_pdf / inspect_xmp / validate_pdf)
demo/                     ← reliability-engine demos (see demo/DEMOS.md)
docs/                     ← this documentation
```

## The PDF pipeline (four stages)

```
JSON record
   │
   ▼
evidence_report_pdf.py   render the human-readable body (ReportLab, no crypto)
   │
   ▼
evidence_pdf_metadata.py stamp the Info dict + XMP (incl. evd: namespace)
   │
   ▼
(attachments)            embed JSON + TXT + original evidence file + TSA token
   │
   ▼
evidence_pades_sign.py   PAdES-B-LTA → B-T → B (graceful fallback), seals everything above
   │
   ▼
EVD-XXXX_file_pades.pdf
```
Metadata is stamped *before* signing so it lands inside the signed byte-range. The orchestrator (`pades_evidence_pdf.py`) owns the sequencing; each worker has its own CLI for isolated debugging (see `docs/commands.md`).

## Module responsibilities

| Module | Owns | If removed |
|--------|------|------------|
| `evidence_logger.py` | CLI, hashing, record signing/verification, audit trail, registry, TSA client, PIN, key management, file scanning | no product |
| `core/evidence_pki.py` | 3-tier demo CA + empty CRLs for LTV | PDFs cap at PAdES-B (no LT/LTA) |
| `core/evidence_reliability.py` | reliability scoring + classification | intake/verify still work; lose `analyze` + scores |
| `pdf/evidence_report_pdf.py` | report body rendering | no PDF body to render |
| `pdf/evidence_pdf_metadata.py` | Info dict + XMP | PDFs lose machine-readable metadata |
| `pdf/evidence_pades_sign.py` | the cryptographic seal | no court-grade signature |
| `pdf/pades_evidence_pdf.py` | pipeline sequencing | the three workers exist but nothing wires them |

## Folder structure (auto-created on first run)

```
digital_evidence_logger/
├── evidence_logger.py
├── pdf/                              ← PAdES PDF pipeline (4 modules)
├── core/                             ← shared infrastructure (pki, reliability)
├── tests/                            ← unit + integration tests
├── tools/                            ← diagnostic utilities
├── demo/                             ← reliability-engine demos
├── docs/                             ← documentation
├── config.json                       ← agency defaults (setup-config)
├── evidence_registry.json            ← duplicate-detection DB
├── evidence_registry.json.mac        ← HMAC-SHA512 tamper-evident sidecar
├── audit_trail.log                   ← HMAC-chained audit log
├── app.log                           ← rotating JSON application log
├── security_events.log               ← rotating security-event log
├── intake/
│   ├── DROP_FILES_HERE.txt
│   └── processed/                    ← files move here after logging
├── evidence_logs/
│   ├── EVD-XXXX_file.json            ← full record
│   ├── EVD-XXXX_file_report.txt      ← human-readable chain of custody
│   └── EVD-XXXX_file_pades.pdf       ← PAdES-B-LTA signed court PDF
├── keys/
│   ├── private_key.pem               ← Ed25519 (or legacy RSA) private key, 0o600
│   ├── public_key.pem                ← public key, 0o644
│   ├── pades_rsa.pem                 ← RSA-2048 for PAdES signing, 0o600
│   ├── audit_hmac.key                ← 32-byte HMAC secret for audit trail, 0o600
│   ├── investigator_pin.hash         ← bcrypt PIN hash, 0o600
│   ├── pin_lockout.json              ← persistent failed-attempt / lockout state, 0o600
│   └── ca/                           ← demo CA (see core/evidence_pki.py)
│       ├── root_key.pem              ← RSA-4096 root
│       ├── root_cert.pem             ← self-signed, 10-year
│       ├── intermediate_key.pem      ← RSA-3072
│       ├── intermediate_cert.pem     ← 5-year
│       └── leaves/                   ← per-investigator leaf certs, 1-year
└── cases/
    └── CASE-2024-001/
        ├── manifest.json
        ├── manifest_report.txt
        └── EVD-XXXX_*.json / *.txt / *.pdf
```

All file permissions are centralised in `FILE_MODES` and re-enforced on every startup — chmod drift from a different umask or an older version is corrected automatically.

## Output files

| File | Purpose |
|------|---------|
| `evidence_logs/EVD-XXXX_filename.json` | Full machine-readable record (schema v8.0) |
| `evidence_logs/EVD-XXXX_filename_report.txt` | Human-readable chain of custody, regenerated on every change |
| `evidence_logs/EVD-XXXX_filename_pades.pdf` | PAdES-B-LTA signed court PDF, attachments + XMP metadata |
| `cases/<case_number>/` | Bundled case folder + `manifest.json` + `manifest_report.txt`, produced by `bundle` |
| `audit_trail.log` | Append-only HMAC-chained audit log |
| `app.log`, `security_events.log` | Rotating structured JSON logs (10 MB × 5) |
| `evidence_registry.json` (+ `.mac`) | Persistent duplicate-detection DB with tamper-evident MAC |
