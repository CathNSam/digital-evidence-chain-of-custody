# Audit Trail Format

Every action is appended to `audit_trail.log`. As of v11 the trail is a **true HMAC chain**: each line carries a monotonic `SEQ:` number, a `PREV:` field linking to the previous line's HMAC (the first line links to the sentinel `GENESIS`), a session UUID, and the line's own `HMAC-SHA512:`.

```
2026-06-01T12:51:41Z | SEQ:1 | SYSTEM | EVIDENCE_LOGGED | EVD-A1B2C3 / photo.jpg / SHA256:abc123… | SID:<uuid> | PREV:GENESIS | HMAC-SHA512:53fd40…
2026-06-01T12:51:41Z | SEQ:2 | SYSTEM | STATUS_CHANGED | EVD-A1B2C3: ACTIVE -> ANALYZED / lab review | SID:<uuid> | PREV:53fd40… | HMAC-SHA512:cfb6fb…
```

## What it detects

The HMAC-SHA512 is keyed on a persistent secret in `keys/audit_hmac.key` and is computed over the whole body **including** the `SEQ` and `PREV` fields, so each line is cryptographically bound to its predecessor. `verify-audit` walks the chain and reports a break if:

- **a line's content is altered** → HMAC mismatch, or
- **a line is deleted or reordered** → `SEQ` / `PREV` linkage mismatch.

Pipe characters in field values are sanitised to `/` so they can't be used to forge the delimiter structure. Session UUIDs correlate all entries from a single run.

## Design notes

- **Why a keyed MAC chain, not a hash chain?** The link binds each line to the previous line's *MAC* (not a bare hash), so an attacker without the secret key in `keys/audit_hmac.key` cannot forge a new valid line *or* recompute the chain after editing one. The chain is only as trustworthy as the secrecy of that key — which is the documented assumption (see `THREAT_MODEL.md`).
- **Legacy lines.** Lines written by ≤ v10 have no `SEQ`/`PREV` fields. They are still HMAC-verified for content, but the deletion/reordering check applies only from the first v11 line onward. A trail that spans the upgrade verifies cleanly across the transition.
- **Concurrency.** This is a single-operator workstation tool; `audit()` reads the current tail and appends. It is not safe against two processes writing the same trail simultaneously — a multi-writer deployment would need an external append-only log sink.

## Verifying
```bash
python evidence_logger.py verify-audit
```
Reports `ok / fail / skipped` counts and the line number of any break.
