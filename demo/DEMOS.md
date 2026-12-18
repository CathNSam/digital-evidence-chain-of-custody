# Reliability Engine Demos

Two standalone scripts that exercise `core/evidence_reliability.py` for
demonstration and defense purposes. Neither touches crypto, the filesystem,
or the network — they construct in-memory records and call the engine's
public `analyze_record()` / `_aggregate_penalty()` directly.

Run from the project root. The scripts live in `demo/` and add the project
root to their import path automatically, so any of these work:

```bash
python demo/demo_reliability.py
python demo/demo_log_dampening.py

# or as modules:
python -m demo.demo_reliability
python -m demo.demo_log_dampening
```

## `demo_reliability.py` — the quality spectrum

Builds five evidence records ranging from a pristine, court-ready exhibit
down to a tampered one, scores each end-to-end, and prints score,
classification, confidence, the six dimension sub-scores, and every finding.
Ends with a comparative table. Expected results:

| Scenario             | Score | Classification        |
|----------------------|-------|-----------------------|
| 1. Pristine          | 100   | RELIABLE              |
| 2. Sparse metadata   | 97    | RELIABLE              |
| 3. Untrusted time    | 91    | RELIABLE              |
| 4. Timeline conflict | 86    | MODERATELY_RELIABLE   |
| 5. Tampered          | 0     | INVALID (FATAL)       |

The point it makes: missing corroboration barely moves the score, a real
anomaly drops a band, and a tampered integrity check short-circuits to 0
regardless of how clean every other dimension is.

## `demo_log_dampening.py` — the v2.1 logarithm

Isolates the diminishing-returns rule for repeated LOW/INFO findings:

```
effective_n = 1 + log2(n)      (LOW / INFO only)
effective_n = n                (MEDIUM / HIGH / CRITICAL — never dampened)
```

- **Part A** prints the formula for n = 1..12 and verifies each hand-computed
  penalty equals the engine's `_aggregate_penalty()` (look for the `✓`).
- **Part B** shows 1 vs 5 cosmetic LOW findings move the score only ~12
  points, vs ~21 under the old linear model.
- **Part C** confirms MEDIUM/HIGH are *not* dampened — substantive issues
  accumulate in full; only cosmetic ones saturate.

The point it makes: the rule reduces noise (many trivial flags), not signal
(real problems).
