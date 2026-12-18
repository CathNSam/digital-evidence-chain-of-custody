# Command Reference

Full detail for every CLI command. For a one-line summary, see the table in the main `README.md`.

The PIN is required for every **write** operation. Read-only commands (`verify`, `list`, `audit`, `verify-*`) do not prompt.

---

## `intake` — scan the intake folder and log files interactively
```bash
python evidence_logger.py intake
```
Lists every supported file currently in `intake/`. Pick a number, `all`, or `q`. After logging, the file is moved to `intake/processed/`. For automation, see `--from-record` below.

---

## `log` — log a specific file
```bash
python evidence_logger.py log photo.jpg
python evidence_logger.py log recording.wav
python evidence_logger.py log "C:\Cases\scene_photo.jpg"
```
Looks the filename up in `intake/` automatically if no full path is given.

You will be prompted for:
- **Case information** — case number, name, court/agency, jurisdiction, classification
- **Lead investigator** — name, badge ID, rank/title, agency, email, phone
- **Witness / co-signer** — optional (or required if `require_witness` is set in config)
- **Collection details** — location, method, device (auto-filled from EXIF where possible)

Each successful intake produces three files in `evidence_logs/`: `EVD-XXXX_file.json`, `EVD-XXXX_file_report.txt`, and `EVD-XXXX_file_pades.pdf`.

### `--from-record FILE` — batch / non-interactive intake (v9.1)

Both `intake` and `log` accept a JSON spec file that fills the four interactive forms without prompting. Useful for bulk migrations and CI; **not** intended for routine human use, where the field-by-field prompts act as a checklist.

```bash
python evidence_logger.py log photo.jpg --from-record case_2026_001.spec.json
python evidence_logger.py intake        --from-record batch_intake.spec.json
```

Spec file — every named field is required when its section is present:

```json
{
  "case_info": {
    "case_number":    "2026-CR-001",
    "case_name":      "State v. Doe",
    "court_agency":   "Suffolk County Superior Court",
    "jurisdiction":   "Massachusetts",
    "classification": "UNCLASSIFIED"
  },
  "investigator": {
    "name":       "Det. Jane Smith",
    "badge_id":   "BADGE-12345",
    "rank_title": "Detective",
    "agency":     "City PD",
    "email":      "j.smith@example.gov",
    "phone":      "+1-555-0100"
  },
  "witness": null,
  "collection": {
    "collection_location": "Crime Scene 1, 123 Main St",
    "collection_method":   "Direct",
    "device_make_model":   "iPhone 12 Pro",
    "device_serial":       "F2LXM2KGN6XM",
    "notes":               "Recovered from suspect's pocket; photographed in place"
  }
}
```

Environment variables that skip the remaining prompts:

| Variable | Purpose |
|----------|---------|
| `EVD_PIN` | Provides the investigator PIN. Single attempt — wrong PIN exits with code 2 immediately, no retry. |
| `EVD_TSA_CONFIRM_SIMULATED=1` | Pre-authorises the locally-simulated timestamp fallback if the TSA is unreachable. Without this, intake aborts on TSA failure. |
| `EVD_KEY_PASSPHRASE` | The signing-key passphrase. |

A complete batch invocation:

```bash
export EVD_KEY_PASSPHRASE='YourKeyPassphraseHere'
export EVD_PIN='YourPin'
export EVD_TSA_CONFIRM_SIMULATED=1   # only if your environment is offline
python evidence_logger.py intake --from-record batch.spec.json
```

Validation rules:
- Every field listed in a present section is required; missing fields exit with `ERROR: --from-record missing required field: section.fieldname` (exit code 1).
- `case_info.classification` ∈ `CONFIDENTIAL`, `RESTRICTED`, `SECRET`, `TOP SECRET`, `UNCLASSIFIED`.
- `collection.collection_method` ∈ `Cloud Extraction`, `Direct`, `Field Acquisition`, `Lab Acquisition`, `Network Capture`, `Other`, `Physical Imaging`, `Remote`.
- `investigator.email`, if non-empty, must contain `@` with text on both sides.
- `witness` may be `null` (no witness) or a full object with `name`, `badge_id`, `rank_title`, `agency`, and optionally `statement`. If `require_witness` is set in `config.json`, `null` errors out.

All standard validators (`_sanitize_name_field`, `_sanitize_email`, `_sanitize_phone`) apply to spec-supplied values too — there is no path that bypasses input sanitisation.

---

## `verify` — verify integrity of a logged file
```bash
python evidence_logger.py verify EVD-XXXX_photo.json
```
Re-hashes the original file, compares against the stored SHA-256, and verifies the detached signature. The argument is pre-validated before any PIN or passphrase prompt. Every call appends a result to `record["integrity_checks"]`, so a past TAMPERED result becomes permanent history.

---

## `transfer` — add a custody transfer
```bash
python evidence_logger.py transfer EVD-XXXX_photo.json
```
Appends a custody entry (handler, badge, agency, action, notes, timestamp, machine). Blocked if the evidence is `SEALED`.

---

## `status` — update evidence status
```bash
python evidence_logger.py status EVD-XXXX_photo.json
```

| Status      | Meaning                                        |
|-------------|------------------------------------------------|
| `ACTIVE`    | Currently held / under investigation           |
| `ANALYZED`  | Forensic analysis complete                     |
| `RETURNED`  | Returned to owner or originating agency        |
| `DESTROYED` | Destroyed per policy                           |
| `SEALED`    | Locked — no further transfers or edits allowed |

Every change is logged with timestamp, reason, and machine info in `status_history`.

---

## `note` — append a timestamped note
```bash
python evidence_logger.py note EVD-XXXX_photo.json
```
Adds a note (author, badge, text) without creating a full custody transfer. Notes accumulate in `notes_history` and appear in the TXT report.

---

## `bundle` — bundle all evidence for a case
```bash
python evidence_logger.py bundle CASE-2026-001
```
Copies every JSON, TXT, and PAdES PDF belonging to a case into `cases/CASE-2026-001/`, plus a `manifest.json` and a human-readable `manifest_report.txt`. One folder, ready to hand to a prosecutor.

---

## `list` — list registered evidence
```bash
python evidence_logger.py list
python evidence_logger.py list --case CASE-2026-001
python evidence_logger.py list --status ACTIVE
```

---

## `audit` — view the audit trail
```bash
python evidence_logger.py audit
python evidence_logger.py audit --last 100
```
Every action is logged to `audit_trail.log`, each line HMAC-SHA512-chained to the previous via a `PREV` link and a `SEQ` counter. Content edits, deletion, and reordering are all detectable. See `docs/audit_trail.md`.

---

## `verify-audit` — verify the HMAC chain of the audit trail
```bash
python evidence_logger.py verify-audit
```
Walks the audit log, confirms each line's HMAC, and checks the `SEQ`/`PREV` linkage. Reports any breaks.

---

## `verify-registry` — verify the evidence registry MAC
```bash
python evidence_logger.py verify-registry
```
Re-computes the HMAC-SHA512 over canonical JSON of `evidence_registry.json` and compares against `evidence_registry.json.mac`. Any mismatch is a tamper indicator.

---

## `verify-all` — run every integrity check
```bash
python evidence_logger.py verify-all
```
Runs `verify-audit`, `verify-registry`, and the permission-drift sweep. Exits with status 3 if anything failed — suitable for a cron / CI health check.

---

## `setup-config` — edit configuration
```bash
python evidence_logger.py setup-config
```
Sets agency name & address, default jurisdiction & classification, default collection method, witness requirement, TSA URL, and max PIN attempts. Saved to `config.json`. Intake prompts auto-fill from these values.

---

## `setup-pin` — set or change investigator PIN
```bash
python evidence_logger.py setup-pin
```
Sets a bcrypt-hashed PIN in `keys/investigator_pin.hash`. Complexity: ≥8 chars, ≥2 character classes. Lockout after `max_pin_attempts` (default 5) **persists across restarts** via `keys/pin_lockout.json` and clears after a 15-minute cooldown or on a correct PIN.

---

## `analyze` — run the reliability engine
```bash
python evidence_logger.py analyze EVD-XXXX_photo.json
```
Runs the six-dimension reliability engine and appends the report to the record's `reliability_reports` array. Exits 3 if the classification is INVALID, 2 if the engine is unavailable. See `docs/reliability_engine.md`.

---

## Standalone PAdES PDF generator

The orchestrator inside the `pdf/` package is runnable on its own — useful for regenerating a court PDF from an existing JSON record without re-running intake. Run it as a module so relative imports resolve:

```bash
# Auto-discovers the .txt and evidence file, uses the demo CA
python -m pdf.pades_evidence_pdf --log evidence_logs/EVD-XXX_file.json

# Supply your own signing credentials and chain
python -m pdf.pades_evidence_pdf \
    --log  evidence_logs/EVD-XXX_file.json \
    --key  keys/signing_key.pem \
    --cert keys/signing_cert.pem \
    --intermediate keys/intermediate.pem \
    --root         keys/root.pem \
    --tsa-url      http://timestamp.digicert.com \
    --out          /tmp/EVD-XXX_court.pdf

# Offline — plain PAdES-B (no TSA, no LTV)
python -m pdf.pades_evidence_pdf --log ... --no-tsa --no-demo-ca
```

The generator attempts **PAdES-B-LTA** and falls back to B-T, then B, logging which level it achieved. The PDF embeds the JSON record, the TXT report, the original evidence file (up to 50 MB), and the TSA token, plus a manifest with SHA-256 of every attachment.

### Each pipeline stage is also standalone

```bash
# Render an unsigned report PDF (no attachments, no metadata, no signature)
python pdf/evidence_report_pdf.py --log evidence_logs/EVD-XXX_file.json --out draft.pdf

# Stamp evidence Info dict + XMP onto any PDF
python pdf/evidence_pdf_metadata.py --pdf draft.pdf --log evidence_logs/EVD-XXX_file.json

# PAdES-sign any PDF
python pdf/evidence_pades_sign.py --pdf draft_meta.pdf --no-tsa
```
