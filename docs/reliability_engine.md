# Reliability Engine (methodology v2.1)

The reliability engine (`core/evidence_reliability.py`) answers a different question from `verify`. `verify` asks *"have the bytes changed?"* (a cryptographic yes/no). The reliability engine asks *"how internally credible is this record?"* — do the timestamps agree, is the custody chain unbroken, was the ingestion HMAC-attested? It produces a transparent 0–100 score where every point is a named, auditable finding.

There are two demo scripts that exercise this engine end-to-end: `demo/demo_reliability.py` (the full quality spectrum) and `demo/demo_log_dampening.py` (the v2.1 logarithm). See `demo/DEMOS.md`.

---

## The six weighted dimensions

The score is a weighted aggregate of six independent dimensions, each tied to an established forensic principle:

| Dimension          | Weight | Forensic principle    |
| ------------------ | -----: | --------------------- |
| INTEGRITY          | 0.30   | Admissibility         |
| AUTHENTICITY       | 0.20   | Non-repudiation       |
| PROVENANCE         | 0.20   | Chain of custody      |
| CONSISTENCY        | 0.15   | Internal coherence    |
| TEMPORAL_VALIDITY  | 0.10   | Event reconstruction  |
| CORROBORATION      | 0.05   | Completeness          |

The weights are not arbitrary — they follow the forensic-importance hierarchy: tampered bytes invalidate admissibility outright (highest), an unverified signer breaks non-repudiation, a broken custody chain breaks traceability, and missing corroborating audit lines are the most recoverable (lowest). Each finding's penalty is multiplied by `weight / mean_weight`, so an INTEGRITY finding hits harder than a CORROBORATION finding by exactly the weight ratio. Reports carry per-dimension subscores so a reviewer can see *which* dimension dragged the score down.

> **Honest framing for a defense:** these weights are an *expert heuristic* derived from the admissibility literature, not learned from a labelled corpus. Their value is transparency — every point is a fixed, inspectable rule, so the score is *falsifiable*. The engine ships a `LIMITATIONS` block in every report stating it "cannot determine factual truth."

---

## FATAL findings short-circuit the score

Some failures are not subtractive. A record whose stored SHA-256 was silently replaced is not "72% reliable" — it is invalid. A `FATAL` severity (above `CRITICAL`) handles this: any single FATAL finding bypasses the weighted math and forces `score = 0, classification = INVALID`. The current fatal set:

- **INT-100** — a prior integrity check recorded `TAMPERED`.
- **INT-101** — a prior integrity check recorded an invalid signature.
- **CUST-001** — chain of custody is empty.
- **CUST-005** — custody entry added *after* the record was sealed.
- **CUST-010** — registry SHA-256 disagrees with the record's own.
- **CONS-100** — `logged_at` is in the future.
- **PROV-003** — no signature on the record.

Everything else is a graded penalty.

---

## Penalty model and severities

Non-fatal findings subtract from 100. Base penalties per severity:

| Severity  | Base penalty |
|-----------|-------------:|
| CRITICAL  | 30           |
| HIGH      | 15           |
| MEDIUM    | 7            |
| LOW       | 3            |
| INFO      | 0            |

Each is calibrated so a single CRITICAL drops the score out of the top band, and a HIGH + MEDIUM lands roughly in Medium. The per-finding penalty is `base × effective_n × dimension.penalty_multiplier`, where `penalty_multiplier = weight / mean_weight`.

### v2.1 — logarithmic diminishing returns

A naive linear sum lets twenty cosmetic LOW findings collapse the score absurdly. So for **LOW and INFO findings only**, repeated findings in the same dimension are dampened:

```
effective_n = 1 + log2(n)        (LOW / INFO)     n=1 → 1.00, n=2 → 2.00, n=10 → 4.32
effective_n = n                  (MEDIUM / HIGH / CRITICAL — never dampened)
```

The first LOW finding in a dimension carries full weight; additional LOWs contribute progressively less. Substantive findings (MEDIUM and above) always count in full. The rule reduces *noise*, not *signal*. `demo/demo_log_dampening.py` verifies this formula against the engine's own `_aggregate_penalty()`.

---

## Five-band classification

| Classification          | Score      |
|-------------------------|------------|
| `RELIABLE`              | ≥ 90       |
| `MODERATELY_RELIABLE`   | ≥ 70       |
| `LOW_RELIABILITY`       | ≥ 50       |
| `QUESTIONABLE`          | < 50       |
| `INVALID`               | any FATAL  |

This is a *decision-support* classification — it tells a reviewer where to look first, not what to conclude. The score is truncated with `int()` (never rounded up), so a borderline record never rounds *into* a better band.

---

## Confidence-band derivation (v2.1)

Confidence is no longer a static classification → band mapping. It begins from the classification band and may be **adjusted downward only** (never upward), with the reason recorded in `confidence_factors` so a reviewer can see *why*:

- **high_finding_density** — three or more MEDIUM/HIGH/CRITICAL findings; many independent concerns lower confidence even if no single one is decisive.
- **borderline_score** — the score is within three points of the next-lower band, so the assigned band is unstable.

Confidence strings: `High` | `Medium` | `Low` | `Very Low` | `Invalid`.

---

## Report fields

Reports are backwards-compatible: all v1 keys remain, new keys are additive.

- `score` — 0–100 (legacy)
- `confidence` — legacy band string (may be downgraded by the factors above)
- `classification` — v2.0 named band
- `dimensions` — per-dimension subscores, weights, and finding counts
- `findings[]` — each with `code`, `severity`, `dimension` (and `category`, the v1 alias), `message`, `evidence`
- `fatal_findings` — list of FATAL codes that fired
- `confidence_factors` — reasons confidence was downgraded
- `limitations` — the standing `LIMITATIONS` block

---

## Limitations (shipped in every report)

1. This framework cannot determine factual truth.
2. The system assumes evidence was not manipulated prior to ingestion.
3. The framework evaluates reliability indicators, not legal admissibility decisions.
4. Scoring outcomes depend on available metadata and corroborating artifacts.
