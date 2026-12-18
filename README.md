# Digital Evidence Chain of Custody Logger — v11.0
### Forensic-grade evidence intake tool with PAdES-LTA court-ready PDFs and embedded metadata

---

## Overview

Digital Evidence Chain of Custody Logger is a forensic evidence intake tool that turns a raw evidence file (images & audio) into a legally defensible custody package. Every intake produces three artefacts:

- a machine-readable **JSON** evidence record
- a human-readable **TXT** chain-of-custody report
- a **PAdES-LTA signed PDF** with the evidence file embedded, ready to hand to a court

Features include digital signatures, RFC 3161 trusted timestamps, audit-trail verification, evidence reliability analysis, and chain-of-custody management. Built for investigators, digital forensics analysts, and legal teams.

---

## Supported Evidence Types

- **Images** — `.png`, `.jpg`, `.jpeg` (EXIF + GPS auto-scanned)
- **Audio** — `.wav` (channel / rate / duration auto-scanned)

---

## Key Features

| Feature                        | Detail                                                                                       |
|--------------------------------|----------------------------------------------------------------------------------------------|
| **Cryptographic Hashing**      | MD5 + SHA-256 + SHA-512 per file                                                             |
| **Detached Digital Signature** | **Ed25519** for new keys (RSA-PSS retained for backward-compat verify)                       |
| **Court-ready PAdES PDF**      | PAdES-B-LTA (ETSI EN 319 102-1) via pyHanko, with graceful fallback to B-T / B               |
| **PDF Metadata Embedding**     | Info dict + XMP (Dublin Core, XMP Basic, Adobe PDF, custom `evd:` forensic namespace)        |
| **3-Tier Demo CA**             | Root RSA-4096 → Intermediate RSA-3072 → leaf RSA-2048, with empty CRLs for LTV               |
| **RFC 3161 Timestamp**         | Real DigiCert TSA with allowlist; token validated (granted + imprint match) before trust     |
| **Chain of Custody**           | Multi-handler transfer log with timestamps                                                   |
| **Tamper-evident Registry**    | HMAC-SHA512 MAC sidecar (`evidence_registry.json.mac`), verified on every load               |
| **Startup Integrity Check**    | Audit trail + registry MAC + permission drift, all verified on launch                        |
| **Duplicate Detection**        | Registry-backed SHA-256 deduplication with resolution menu                                   |
| **Investigator PIN**           | bcrypt-hashed, constant-time check, persistent lockout (default 5 attempts, 15-min cooldown) |
| **Passphrase Sourcing**        | `EVD_KEY_PASSPHRASE` env → OS keyring → interactive prompt (independent from audit HMAC key) |
| **Evidence Status Tracking**   | ACTIVE / ANALYZED / RETURNED / DESTROYED / SEALED                                            |
| **Append-Only Audit Trail**    | HMAC-SHA512 chain (SEQ + PREV link), persistent secret key, session UUID per run             |
| **Reliability Analysis**       | Six-dimension weighted engine with FATAL short-circuit and transparent findings (v2.1)       |
| **Multi-File Case Bundling**   | Export all evidence for a case as one folder package + manifest                              |
| **Witness / Co-Signer**        | Second investigator sign-off at intake                                                       |
| **Auto File Scanning**         | EXIF metadata, GPS, WAV audio properties, filesystem timestamps                              |
| **Permission Hardening**       | Centralised `FILE_MODES`, drift auto-corrected every startup                                 |
| **Structured Logging**         | JSON app log + separate security-event log, both rotated (10 MB × 5)                         |

---

## Installation

```bash
python -m venv venv

# Windows:
venv\Scripts\activate
# macOS / Linux:
source venv/bin/activate

pip install -r requirements.txt
```

Python 3.9 or newer is required.

**Required:** `cryptography`, `asn1crypto`, `pyHanko`, `pyhanko-certvalidator`, `reportlab`, `Pillow`, `requests`, `rich`, `bcrypt`
**Optional:** `keyring` (enables OS-keyring passphrase source; env var and prompt still work without it)

---

## Quick Start

Minimal setup:

```bash
pip install -r requirements.txt
python evidence_logger.py setup-config     # agency defaults → config.json
python evidence_logger.py setup-pin        # bcrypt PIN → keys/investigator_pin.hash
python evidence_logger.py intake           # drop a file in intake/ first, then log it
```

On first run the tool generates an Ed25519 keypair, a separate RSA-2048 keypair for PAdES signing (PDF readers can't verify Ed25519), the 3-tier demo CA under `keys/ca/`, and a persistent HMAC key for the audit trail.

Each successful intake prints:

```
Generated:
  ✓ JSON Record   evidence_logs/EVD-XXXX_file.json
  ✓ TXT Report    evidence_logs/EVD-XXXX_file_report.txt
  ✓ PAdES PDF     evidence_logs/EVD-XXXX_file_pades.pdf
```

The PIN is required for every write operation; read-only commands (`verify`, `list`, `audit`, `verify-*`) do not prompt. Private keys are encrypted at rest — the passphrase is sourced from `EVD_KEY_PASSPHRASE`, then the OS keyring, then an interactive prompt.

---

## How It Works

```
        Evidence File
              │
              ▼
          Hashing            SHA-256 + SHA-512 (+ MD5 legacy)
              │
              ▼
         Signature           Ed25519 over id | logged_at | sha256
              │
              ▼
         Timestamp           RFC 3161 TSA (validated) → trusted time anchor
              │
              ▼
    Reliability Analysis     six-dimension score, sealed in the record
              │
              ▼
   JSON  +  TXT  +  PAdES-LTA PDF      (evidence embedded, signature seals all)
```

---

## Commands

| Command | Purpose |
|---------|---------|
| `intake` | Log files from the intake folder interactively |
| `log` | Log a specific file (supports `--from-record` for batch) |
| `verify` | Verify evidence integrity (re-hash + signature) |
| `transfer` | Add a custody transfer |
| `status` | Update evidence status |
| `note` | Append a timestamped investigator note |
| `bundle` | Bundle all evidence for a case into one folder |
| `list` | List registered evidence |
| `audit` | View the audit trail |
| `verify-audit` | Verify the HMAC chain of the audit trail |
| `verify-registry` | Verify the evidence registry MAC |
| `verify-all` | Run every integrity check (CI/cron-friendly) |
| `analyze` | Run the reliability engine on a record |
| `setup-config` | Edit agency configuration |
| `setup-pin` | Set or change the investigator PIN |

Full usage, the `--from-record` batch spec, environment variables, and the standalone PAdES generator are documented in **[docs/commands.md](docs/commands.md)**.

---

## Application Screenshots

### Dashboard
![CLI Menu](docs/screenshots/cli-menu.png)

### Evidence Intake
![Evidence Intake](docs/screenshots/evidence-intake.png)

### Evidence Verification
![Integrity Verification](docs/screenshots/integrity-verif.png)

### Audit Log
![Reliability Engine](docs/screenshots/reliability-engine.png)

---

## Security Limitations

This project cannot securely erase secrets from memory due to Python runtime limitations, and root-level attackers remain out of scope. Timestamps are never marked legally trusted unless a real TSA token validates. See **[THREAT_MODEL.md](THREAT_MODEL.md)** for the full assets / attackers / invariants list and the memory-hygiene disclaimer.

The included demo CA is **for demonstration only** — PDF validators will report `Trusted: False` (expected). For real casework, replace it with credentials issued by your agency's production PKI.

---

## Legal Notes

- This tool generates evidence **supporting documents**; it does not replace proper forensic procedures.
- Hashes prove **integrity** (the file has not changed), not authenticity on their own.
- The Ed25519/RSA signature proves the hash was produced by the holder of the private key at intake time.
- The RFC 3161 token proves the hash existed before the timestamp, anchoring it in time.
- The PAdES-LTA PDF binds all of the above into a single court-submittable document with an embedded trust chain.
- Always store `keys/`, JSON logs, and original evidence files **separately and securely**.
- `SEALED` evidence cannot receive transfers — use it to lock a record before court submission.

---

## Documentation

| Document | Contents |
|----------|----------|
| [docs/commands.md](docs/commands.md) | Full command reference, `--from-record` spec, standalone PAdES generator |
| [docs/architecture.md](docs/architecture.md) | Layout, module roles, PDF pipeline, folder structure, output files |
| [docs/reliability_engine.md](docs/reliability_engine.md) | Six dimensions, weighting rationale, FATAL findings, confidence bands, v2.1 logarithm |
| [docs/pdf_metadata.md](docs/pdf_metadata.md) | Info dict + XMP `evd:` namespace, and how to verify the embedding |
| [docs/audit_trail.md](docs/audit_trail.md) | Audit line format, SEQ/PREV chain semantics, what it detects |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Assets, attackers, invariants, memory-hygiene disclaimer |
| [CHANGELOG.md](CHANGELOG.md) | Full release history (v7 → v11) |
| [demo/DEMOS.md](demo/DEMOS.md) | Reliability-engine demonstration scripts |

**Latest version: v11.0.** See [CHANGELOG.md](CHANGELOG.md) for release history.

---

## VSCode Tips

- Open integrated terminal: `` Ctrl+` ``
- Commands are pre-configured in `.vscode/launch.json` — press **F5** and pick a configuration
- Recommended extensions: `ms-python.python`, `ms-python.vscode-pylance`
