"""The risk-tier precedence -- one implementation, shared by both entry points.

WHY THIS MODULE EXISTS
----------------------
`engine.certify_pattern` (the comparison / CVE / CLI path) and
`inventory.measure` (the crawl / study path) both turn a growth class plus a
list of counting findings into an evidence tier, and they used to do it with two
separate functions that DISAGREED. The disagreement was not cosmetic:

    ^(?:ab|cd){1,50}$       genuine counting finding, certifies `linear`
      engine    -> tier "none"       (the counting finding was DISCARDED
                                      whenever any certificate existed)
      inventory -> tier "counting"

So the same regex was a finding on one path and invisible on the other, and
which one you got depended on which command you happened to run. GOALS #9.

THE PRECEDENCE
--------------
Stated once, in order. Everything else follows from it:

  1. **A super-linear growth class dominates.** If the pattern backtracks
     super-linearly, that is the worse and better-evidenced verdict, and the
     counting risk is a footnote on top of it. `exponential` -> confirmed,
     `polynomial` -> candidate.
  2. **Otherwise a counting risk surfaces.** A bounded `{m,n}` blow-up is
     invisible to a backtracking certificate -- a nested bound CAPS
     backtracking, so pumping honestly reports `linear` -- yet it is a real
     hazard for non-backtracking engines (Turonova'22). A benign growth class
     is therefore not evidence of safety here, and must not erase the finding.
  3. **Otherwise the growth class decides.** `linear`, `none`, and "no
     certificate at all" are all benign. Anything left over is unrecognised and
     is kept as a low-confidence triage candidate rather than being called safe.

Rule 3's last clause covers `inconclusive` (fewer than three measured points).
Measured over 95,182 crawl and 12,555 benchmark regexes, `inconclusive` never
survives as the best certificate -- 0 occurrences -- so the cell is empirically
dead. It is kept as `candidate` because that is what the paper's measured path
(`engine`) already did, and a class we could not fit is not a class we should
call safe.

WHAT THIS MODULE DOES NOT DO
----------------------------
It maps (class, counting) -> (tier, confidence) and nothing else. Promotions
that depend on *evidence* rather than class -- backreference heuristics,
dynamic and borderline validation -- stay in `engine.py`, which is the only
path that gathers that evidence. Relabelling a crawl record's `klass` field
stays in `inventory.py`, which is the only path with a single-label record.
"""
from __future__ import annotations

from typing import Optional, Sequence, Tuple

# Confidences travel with the tier so the two paths cannot drift apart again.
# `engine` used 0.75 for counting and `inventory` 0.85; 0.85 wins because the
# counting check is a purely structural test with no fitting step -- there is
# nothing in it to be less sure about than the growth classes around it.
CONFIRMED = ("confirmed", 0.95)
POLY_CANDIDATE = ("candidate", 0.55)
COUNTING = ("counting", 0.85)
UNRECOGNISED = ("candidate", 0.35)
NONE = ("none", 0.0)

#: Growth classes that dominate a counting finding (rule 1).
SUPER_LINEAR = ("polynomial", "exponential")
#: Growth classes that are benign, so a counting finding survives (rule 2/3).
BENIGN = ("linear", "none")

#: Tiers that carry NO BACKTRACKING EVIDENCE, and so may still be promoted by
#: `engine`'s structural fallbacks (taxonomy shape, backreference screen).
#:
#: `counting` belongs here with `none` because the two tiers measure DIFFERENT
#: HAZARDS. A counting risk is an automaton-size / counter problem that hits
#: non-backtracking engines; it says nothing about whether this regex also
#: backtracks catastrophically, so it must not suppress a backtracking triage
#: signal. Measured: gating those fallbacks on `tier == "none"` alone silently
#: dropped the `candidate` flag from 11 of the 40 counting-flagged benchmark
#: regexes, because they now arrive carrying "counting" instead of "none".
#: The findings themselves are never lost -- they stay in `CertifyResult.counting`,
#: which is what `scanner` and `cli` read; only the single-slot `risk_tier`
#: string is overwritten by the stronger backtracking verdict.
PROMOTABLE = ("none", "counting")

#: Tiers that mean "this regex is worth triaging for backtracking".
CANDIDATE_TIERS = ("candidate", "confirmed", "confirmed_static", "validated")
#: Backreference tiers that carry the same weight.
CANDIDATE_BACKREF_TIERS = ("candidate", "validated")

#: A promotion must be AT LEAST AS CONFIDENT AS THE WEAKEST REAL CERTIFICATE to
#: count as a candidate. This is deliberately not a tuned constant: it is
#: `POLY_CANDIDATE`'s own confidence, so the rule reads "evidence no weaker than
#: a polynomial certificate". Everything it excludes is a STRUCTURAL FALLBACK --
#: `engine.certify_pattern` promotes an unproven taxonomy shape at 0.3/0.4/0.5
#: and an unvalidated backreference shape at 0.5, precisely when the certifier
#: could prove nothing.
#:
#: Measured (GOALS #10, `comparison/linear_demotion_ab.py`, 2,791 certifications
#: over a stratified sample of the 12,416-regex benchmark): applying this cut
#: removes 1,167 weighted false positives for 27 true positives, moving
#: precision 0.351 -> 0.462 and recall 0.927 -> 0.912, for F1 0.509 -> 0.614
#: (dF1 +0.105, 95% CI [+0.100, +0.110]).
MIN_CANDIDATE_CONFIDENCE = POLY_CANDIDATE[1]      # 0.55


def is_candidate(klass, risk_tier, risk_confidence, backref_tier="none"):
    """Does this verdict belong in the STATIC candidate tier?

    One definition, so the comparison tables cannot disagree about it the way
    `engine` and `inventory` used to disagree about `risk_tier` (GOALS #9).

    A certified super-linear class is a candidate outright -- that is the
    certificate doing its job, and no confidence test applies to it. Anything
    else is there because a structural fallback promoted it, and those are
    admitted only at `MIN_CANDIDATE_CONFIDENCE` or above.

    Note the confidence test is applied BEFORE the backreference tier, which is
    the semantics the A/B measured: a backref-only promotion that left
    `risk_confidence` below the cut is demoted with the rest. That accounts for
    exactly one more lost true positive than a class-based rule would.
    """
    if klass in SUPER_LINEAR:
        return True
    if (risk_confidence or 0.0) < MIN_CANDIDATE_CONFIDENCE:
        return False
    return (risk_tier in CANDIDATE_TIERS
            or backref_tier in CANDIDATE_BACKREF_TIERS)


def risk_tier(klass: Optional[str],
              counting: Optional[Sequence] = None) -> Tuple[str, float]:
    """Map a growth class and counting findings to `(tier, confidence)`.

    `klass` is a `ComplexityCertificate.klass`, or `None` / `"none"` when no
    certificate could be built (no pumpable loop). `counting` is whatever
    `complexity.find_counting_risks` returned.
    """
    if klass == "exponential":
        return CONFIRMED
    if klass == "polynomial":
        return POLY_CANDIDATE
    if counting:
        return COUNTING
    if klass is None or klass in BENIGN:
        return NONE
    return UNRECOGNISED
