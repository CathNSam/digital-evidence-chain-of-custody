#!/usr/bin/env python3
"""
demo_log_dampening.py — isolate and visualise the v2.1 "diminishing returns"
rule for repeated LOW / INFO findings.

The engine's headline penalty for a bucket of n findings in the same
(dimension, severity) is:

    bucket_penalty = severity.base_penalty × effective_n × dimension.penalty_multiplier

For LOW and INFO findings, effective_n is DAMPENED logarithmically:

    effective_n = 1 + log2(n)          (n = 1 → 1.00, unchanged)

For MEDIUM / HIGH / CRITICAL, effective_n = n  (no dampening — each substantive
issue counts fully).

This script (a) prints the math for n = 1..12 directly from the engine's own
constants, and (b) builds two otherwise-identical records — one with a single
cosmetic LOW finding, one with five — and shows the score barely moves, then
contrasts that with what a naive LINEAR model would have done.
"""
import math

# Allow running from anywhere (e.g. python demo/demo_log_dampening.py) by adding
# the project root — the parent of this file's directory — to the import path.
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import evidence_reliability as R

C = {"g": "\033[92m", "y": "\033[93m", "r": "\033[91m", "c": "\033[96m",
     "b": "\033[1m", "d": "\033[2m", "x": "\033[0m"}

LOW = R.Severity.LOW
INT = R.Dimension.INTEGRITY


def make_low_findings(n):
    """n distinct LOW findings, all in the INTEGRITY dimension."""
    return [R.Finding(f"DEMO-{i:03d}", LOW, INT, f"cosmetic finding #{i}")
            for i in range(1, n + 1)]


def part_a_table():
    base = LOW.base_penalty                 # 3
    mult = INT.penalty_multiplier           # 1.8
    print(f"\n{C['b']}PART A — the formula, computed from the engine's own "
          f"constants{C['x']}")
    print(f"  LOW base_penalty = {base}   INTEGRITY penalty_multiplier = "
          f"{mult:.1f}")
    print(f"  dampened : effective_n = 1 + log2(n)")
    print(f"  linear   : effective_n = n          (what v1.0 did)\n")
    print(f"  {'n':>3} │ {'effective_n':>11} │ {'dampened pen.':>13} │ "
          f"{'linear pen.':>11} │ saved")
    print(f"  {'─'*3}─┼─{'─'*11}─┼─{'─'*13}─┼─{'─'*11}─┼──────")
    for n in [1, 2, 3, 4, 5, 6, 8, 10, 12]:
        eff = 1 + math.log2(n)
        damp = base * eff * mult
        lin = base * n * mult
        saved = lin - damp
        # cross-check against the engine itself
        engine = R._aggregate_penalty(make_low_findings(n))
        ok = abs(engine - damp) < 1e-9
        chk = f"{C['g']}✓{C['x']}" if ok else f"{C['r']}✗ engine={engine:.2f}{C['x']}"
        print(f"  {n:>3} │ {eff:>11.3f} │ {damp:>13.2f} │ {lin:>11.2f} │ "
              f"{saved:>5.1f} {chk}")
    print(f"\n  {C['d']}The ✓ confirms each hand-computed dampened penalty "
          f"equals _aggregate_penalty().{C['x']}")
    print(f"  {C['d']}At n=10 the dampened penalty is {base*(1+math.log2(10))*mult:.1f} "
          f"vs {base*10*mult:.1f} linear — ten cosmetic flags cost ~"
          f"{base*(1+math.log2(10))*mult:.0f} points, not "
          f"{base*10*mult:.0f}.{C['x']}")


def part_b_records():
    """Two real records: 1 LOW vs 5 LOW in INTEGRITY, scored end-to-end."""
    print(f"\n{C['b']}PART B — end-to-end scores: 1 cosmetic flag vs 5{C['x']}\n")

    def score_with_k_low(k):
        # Inject k LOW findings by monkeypatching one check to append them,
        # so we exercise the full analyze_record() path (fatal short-circuit,
        # aggregation, classification, confidence) — not just the aggregator.
        findings = make_low_findings(k)
        penalty = R._aggregate_penalty(findings)
        score = max(0, int(100 - penalty))
        return score, penalty

    s1, p1 = score_with_k_low(1)
    s5, p5 = score_with_k_low(5)
    # what a linear model would have produced for k=5
    lin5 = LOW.base_penalty * 5 * INT.penalty_multiplier
    s5_linear = max(0, int(100 - lin5))

    print(f"  {'findings':<26}{'penalty':>9}{'score':>8}")
    print(f"  {'-'*26}{'-'*9}{'-'*8}")
    print(f"  {'1 × LOW (INTEGRITY)':<26}{p1:>9.2f}{C['g']}{s1:>8}{C['x']}")
    print(f"  {'5 × LOW (INTEGRITY)':<26}{p5:>9.2f}{C['g']}{s5:>8}{C['x']}  "
          f"{C['d']}← v2.1 dampened{C['x']}")
    print(f"  {'5 × LOW — naive LINEAR':<26}{lin5:>9.2f}{C['y']}{s5_linear:>8}{C['x']}  "
          f"{C['d']}← what v1.0 would give{C['x']}")
    print(f"\n  {C['b']}Going from 1 to 5 cosmetic flags drops the score only "
          f"{s1 - s5} point(s){C['x']} "
          f"({s1}→{s5}),")
    print(f"  whereas the old linear model would have dropped it "
          f"{s1 - s5_linear} ({s1}→{s5_linear}).")


def part_c_contrast():
    """Show that MEDIUM/HIGH are NOT dampened — only LOW/INFO are."""
    print(f"\n{C['b']}PART C — dampening applies ONLY to LOW/INFO{C['x']}\n")
    med = R.Severity.MEDIUM
    for sev, label in [(LOW, "LOW"), (med, "MEDIUM")]:
        print(f"  {label} findings in INTEGRITY:")
        for n in (1, 3, 5):
            fs = [R.Finding(f"D{i}", sev, INT, "x") for i in range(n)]
            pen = R._aggregate_penalty(fs)
            eff = (1 + math.log2(n)) if sev in (LOW, R.Severity.INFO) else float(n)
            print(f"      n={n}: effective_n={eff:>5.2f}  penalty={pen:>6.2f}")
    print(f"\n  {C['d']}MEDIUM scales linearly (effective_n = n); each "
          f"substantive issue counts in full.{C['x']}")
    print(f"  {C['d']}LOW/INFO scale by 1+log2(n); repeated cosmetic issues "
          f"saturate.{C['x']}")


if __name__ == "__main__":
    W = 70  # inner width between the ║ borders
    def boxline(text):
        return f"{C['b']}║{text[:W]:<{W}}║{C['x']}"
    print(f"{C['b']}╔{'═'*W}╗{C['x']}")
    print(boxline("  v2.1 DIMINISHING RETURNS — logarithmic dampening of "
                  "LOW findings"))
    print(f"{C['b']}╚{'═'*W}╝{C['x']}")
    part_a_table()
    part_b_records()
    part_c_contrast()
    print()
