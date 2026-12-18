# PDF Metadata Embedding

Every generated PAdES PDF carries embedded metadata at two layers, both sealed under the same PAdES signature that protects the attachments.

---

## 1. Document Information dictionary

Visible in any PDF viewer's "Document Properties" dialog (Ctrl+D in Adobe Reader, Edge, Chrome, SumatraPDF). User-visible strings are localized to **Bahasa Indonesia** (the tool targets Indonesian court use):

| Field           | Source (localized)                                                          |
|-----------------|------------------------------------------------------------------------------|
| `/Title`        | `Barang Bukti <EVD-ID> — Perkara <case#> — <filename>`                       |
| `/Author`       | `<investigator name> (<agency>)` — or `Sistem Barang Bukti Digital` if absent |
| `/Subject`      | `<case name> \| Klasifikasi: <class> \| Rantai Penanganan — Record Barang Bukti ber-tanda tangan PAdES` |
| `/Keywords`     | `forensik, barang-bukti, rantai-penanganan, PAdES, <EVD-ID>, perkara:<case#>, …` |
| `/Creator`      | `evidence_logger.py + pdf.pades_evidence_pdf`                                |
| `/Producer`     | `DigitalEvidenceLogger PAdES Module v11.0`                                   |
| `/CreationDate` | When **this PDF** was generated (not when evidence was collected)            |
| `/ModDate`      | Same as CreationDate at first signing                                        |

## 2. XMP metadata stream

Readable by `exiftool`, Adobe DC, `pdfinfo -meta`, and any tool that understands XMP:

- `dc:` (Dublin Core) — title, creator, description, subject keywords
- `xmp:` (XMP Basic) — CreatorTool, CreateDate, ModifyDate, MetadataDate
- `pdf:` (Adobe PDF) — Producer
- **`evd:` (custom forensic namespace)** — `evidenceId`, `schemaVersion`, `caseNumber`, `caseClassification`, `status`, `loggedAt`, `investigatorName`, `investigatorAgency`, `hasWitness`, `custodyEntryCount`, `fileName`, `sha256`, `sha512`, `signatureAlgorithm`, `padesTargetLevel`, `tsaStatus`, `legallyTrusted`, and more.

The `evd:` namespace lets case-management tools and downstream verifiers grep PDFs by case number, evidence ID, hash, or trust status without parsing the embedded JSON.

> **Why this is safe:** the metadata is written to the same incremental-update revision as the embedded attachments, *before* the PAdES signing pass. It lands inside the same byte range the signature covers — tampering with the metadata after signing breaks the signature exactly like tampering with attachments. No new tamper surface was introduced.

> **Provenance note:** `/CreationDate` and `xmp:CreateDate` reflect when the PDF was generated, not when the evidence was collected. Collection time lives in `evd:loggedAt` (and the embedded JSON record).

> **Replace before production use:** the custom XMP namespace URI is `https://digital-evidence-logger.example/ns/evidence/1.0/`. Swap for your organisation's real, resolvable domain before deploying to real casework — XMP namespaces should be globally unique.

---

## Verifying the embedding

Three scripts confirm the metadata work runs correctly.

### `tests/test_metadata.py` — *is the code correct?*
Self-contained checks on the metadata helpers. No PDF, no pyHanko, no signing. Run this first when changing the helpers — failures point straight at the broken function.
```bash
python tests/test_metadata.py
```

### `tools/inspect_xmp.py` — *did the metadata land in the PDF?*
Reads a generated PDF, finds the `<?xpacket?>`-bracketed XMP stream, and prints it. "No XMP packet found" means the metadata code didn't run during generation.
```bash
python tools/inspect_xmp.py evidence_logs/EVD-XXXX_yourfile_pades.pdf
```

### `tools/validate_pdf.py` — *did I break the PAdES signature?*
Walks every signature and reports `Intact`, `Valid`, and `Trusted` for each. **`Intact: True` is the verdict you want** — it proves the embedded metadata sits inside the signed byte range and the signature still covers it. `Trusted: False` on the signer signature is expected with the demo CA.
```bash
python tools/validate_pdf.py evidence_logs/EVD-XXXX_yourfile_pades.pdf
```
Handles both regular signatures and PAdES-LTA document timestamps.

### Quick visual check — no scripts needed
Open the PDF in any viewer and press **Ctrl+D** (Document Properties). Title, Author, Subject, Keywords, Producer should all be populated with evidence-specific values, not blank or default.
