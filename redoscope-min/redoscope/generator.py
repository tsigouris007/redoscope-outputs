"""
generator.py
============
Pattern-specific attack-string synthesis, following PUFFERDOS Sec. 4.2.1
and Theorem 3.5 ("Principles for Cost-Increasing Attack String
Generation"):

    An attack string attains higher matching cost when each LE employs
    the shortest feasible repetition unit shared by as many LEs as
    possible; if two adjacent LEs intersect, the unit should come from
    the intersection; each unit should be repeated independently then
    concatenated, so stop points stay separated (Lemma 3.4).

We validate everything empirically (validator.py) rather than trusting
the heuristic blindly -- consistent with PUFFERDOS's own Heuristic 3.1
caveat that cost estimates are approximations. Two places where a naive
single-character heuristic provably fails are handled specially here:

  * EOL repetition unit: a single shared character (e.g. 'a' for
    (ab|a|b)+) does NOT reproduce the genuine tiling ambiguity unless the
    unit actually lets >=2 branches re-partition the *same* run (e.g.
    "ab" lets the matcher choose one "ab" token or "a"+"b" tokens). We
    generate several candidate units (each branch's own literal, plus
    their concatenation) and let the engine probe which one is real.

  * Suffix "breaking" character: under full-match semantics, a trailing
    universal LE (like `.*`) can swallow almost any character, so a
    single arbitrary control char often fails to force a mismatch. We
    search for a character provably excluded by the UNION of every
    remaining (post-infix) element's alphabet.

We don't implement PUFFERDOS's compositional-concolic refinement (Sec
4.3, SMT/CrossHair-based) -- that's a research system in its own right.
`scanner.py` substitutes a lighter-weight but still real reachability
check: actually running the synthesized string against real program
entry points.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import List, Optional
from . import regex_ast as R
from .patterns import VulnReport, Elem

# Candidate breaking characters, tried in order, before falling back to a
# brute scan of the printable+control range. '\n' is listed first because
# `.` (AnyChar) excludes it by default in essentially every regex engine.
BREAK_POOL = ['\n', '\x07', '\x00', '~', '`', '!', '#', '\x01', '\x1b']


@dataclass
class AttackString:
    prefix: str
    infix_unit: str
    repeats: int
    suffix: str
    kind: str
    forcing: bool = True   # False if we couldn't prove the suffix forces a mismatch
    full: str = ""

    def render(self) -> str:
        self.full = self.prefix + (self.infix_unit * self.repeats) + self.suffix
        return self.full


@dataclass
class AttackStringMulti:
    """LIL with multiple spans: each span's repetition unit is expanded
    independently (q copies) and the results concatenated, per Lemma 3.4."""
    prefix: str
    units: List[str]
    repeats: int
    suffix: str
    kind: str
    forcing: bool = True
    full: str = ""

    def render(self) -> str:
        self.full = self.prefix + "".join(u * self.repeats for u in self.units) + self.suffix
        return self.full


@dataclass
class AttackStringCandidates:
    """Several candidate repetition units to probe empirically.

    The unit list is used for EOL, and now also for single-span LIL/PML
    cases where the shortest witness is often too weak to validate.
    """
    prefix: str
    unit_candidates: List[str]
    suffix: str
    kind: str = 'EOL'
    forcing: bool = True
    prefer_longest: bool = False


def _push_unique(out: List[str], s: Optional[str]) -> None:
    if s and s not in out:
        out.append(s)


def _node_candidates(node: R.Node, cap: int = 8) -> List[str]:
    """A small set of concrete witnesses for `node`.

    We intentionally include more than `node_min_string(node)` because the
    shortest witness is often too weak when the vulnerable span sits inside
    mandatory context or an alternation-heavy body.
    """
    out: List[str] = []
    _push_unique(out, R.node_min_string(node, cap))
    _push_unique(out, R.node_alphabet(node).shortest_member())

    if isinstance(node, R.Group):
        out.extend(_node_candidates(node.child, cap))
    elif isinstance(node, R.AtomicGroup):
        out.extend(_node_candidates(node.child, cap))
    elif isinstance(node, R.Quantifier):
        _push_unique(out, R.node_min_string(node.child, cap))
        _push_unique(out, R.node_alphabet(node.child).shortest_member())
        if node.min > 1:
            _push_unique(out, (R.node_min_string(node.child, cap) * node.min)[:cap])
    elif isinstance(node, R.Concat):
        parts = [R.node_min_string(p, cap) for p in node.parts]
        parts = [p for p in parts if p]
        if parts:
            _push_unique(out, "".join(parts)[:cap])
        if len(parts) >= 2:
            _push_unique(out, parts[0] + parts[-1])
            _push_unique(out, parts[0] + "".join(parts[1:])[:cap])
    elif isinstance(node, R.Alternation):
        branch_witnesses = [R.node_min_string(b, cap) for b in node.branches]
        branch_witnesses = [b for b in branch_witnesses if b]
        for b in branch_witnesses:
            _push_unique(out, b)
        for i in range(len(branch_witnesses)):
            for j in range(i + 1, len(branch_witnesses)):
                _push_unique(out, branch_witnesses[i] + branch_witnesses[j])
                _push_unique(out, branch_witnesses[j] + branch_witnesses[i])
    return out[:8]


def find_breaking_char(tail: List[Elem]) -> Optional[str]:
    """Find a character that NONE of the elements in `tail` can consume,
    so appending it (under full-match semantics) forces the overall match
    to fail only after the engine has exhausted the ambiguity built into
    the infix. Returns None if no such character could be found in our
    search pool (tail accepts essentially anything -- a real limit, not a
    bug; we surface this via `forcing=False`)."""
    combined = R.Alphabet.empty()
    for e in tail:
        combined = R.union_alphabet(combined, e.alphabet)
    if combined.is_empty():
        return BREAK_POOL[0]
    pool = BREAK_POOL + [chr(c) for c in list(range(1, 32)) + [127]]
    for c in pool:
        if combined.excludes(c):
            return c
    return None


def _prefix_for(path: List[Elem], stop_idx: int) -> str:
    out = []
    for e in path[:stop_idx]:
        if e.alphabet.is_empty():
            continue
        out.append(e.alphabet.shortest_member())
    return "".join(out)


def _suffix_for(path: List[Elem], start_idx: int):
    """Returns (suffix_string, forcing) -- forcing=False means we could not
    prove this suffix forces a mismatch (the trailing context accepts
    nearly anything), which is itself useful information to report."""
    tail = path[start_idx:]
    chars = []
    for e in tail:
        if e.alphabet.is_empty():
            continue
        chars.append(e.alphabet.shortest_member())
    brk = find_breaking_char(tail)
    if brk is None:
        return ("".join(chars) + BREAK_POOL[0], False)
    if not chars:
        return (brk, True)
    last_idx = None
    for i in range(len(tail) - 1, -1, -1):
        if not tail[i].alphabet.is_empty() and not tail[i].is_le:
            last_idx = i
            break
    if last_idx is not None:
        pos = sum(1 for e in tail[:last_idx] if not e.alphabet.is_empty())
        broken = chars[:]
        broken[pos] = brk
        return ("".join(broken), True)
    return ("".join(chars) + brk, True)


def _span_candidate_units(path: List[Elem], start_idx: int, end_idx: int) -> List[str]:
    """Candidate repeated units for a span of rPath elements.

    We combine the shortest witness of each element with the shortest witness
    of the whole span, because the best pump unit is often a little longer than
    the bare overlap character.
    """
    span = path[start_idx:end_idx]
    out: List[str] = []
    elem_witnesses = [e.alphabet.shortest_member() for e in span if not e.alphabet.is_empty()]
    left_alpha = path[start_idx].alphabet if start_idx < len(path) else R.Alphabet.empty()
    right_alpha = path[end_idx - 1].alphabet if end_idx - 1 < len(path) else R.Alphabet.empty()
    tail = path[end_idx:]
    has_required_tail = any(
        (not e.alphabet.is_empty())
        and not isinstance(e.node, (R.Anchor, R.Lookaround))
        and not (isinstance(e.node, R.Quantifier) and e.node.min == 0)
        for e in tail
    )
    if elem_witnesses:
        _push_unique(out, elem_witnesses[0])
        _push_unique(out, elem_witnesses[-1])
        if has_required_tail or not (left_alpha.universal and right_alpha.universal):
            for i in range(len(elem_witnesses) - 1):
                _push_unique(out, elem_witnesses[i] + elem_witnesses[i + 1])
        if has_required_tail:
            _push_unique(out, "".join(elem_witnesses))
    return out


def _has_required_tail(path: List[Elem], start_idx: int) -> bool:
    tail = path[start_idx:]
    return any(
        (not e.alphabet.is_empty())
        and not isinstance(e.node, (R.Anchor, R.Lookaround))
        and not (isinstance(e.node, R.Quantifier) and e.node.min == 0)
        for e in tail
    )


def generate(report: VulnReport):
    if not report.vulnerable or report.path is None:
        return None
    path = report.path

    if report.kind == 'EOL':
        le = report.eol_le
        b1, b2 = report.eol_branches
        idx = path.index(le)
        prefix = _prefix_for(path, idx)
        suffix, forcing = _suffix_for(path, idx + 1)

        candidates = []
        for node in (b1, b2):
            candidates.extend(_node_candidates(node))
        s1, s2 = R.node_min_string(b1), R.node_min_string(b2)
        for s in (s1, s2, s1 + s2, s2 + s1):
            _push_unique(candidates, s)
        if not candidates:
            a1, a2 = R.node_alphabet(b1), R.node_alphabet(b2)
            rep = a1.intersection_repr(a2) or a1.shortest_member()
            candidates = [rep]
        return AttackStringCandidates(prefix=prefix, unit_candidates=candidates,
                                       suffix=suffix, kind='EOL', forcing=forcing)

    if report.kind == 'LIL':
        spans = report.lil_spans
        first_le_idx = spans[0].le1_idx
        last_le_idx = spans[-1].le2_idx
        prefix = _prefix_for(path, first_le_idx)
        suffix, forcing = _suffix_for(path, last_le_idx + 1)

        if len(spans) > 1:
            units = []
            for sp in spans:
                unit = "".join(s.alphabet.shortest_member() for s in sp.separator
                                if not s.alphabet.is_empty()) or sp.overlap_repr
                units.append(unit)
            return AttackStringMulti(prefix=prefix, units=units, repeats=1,
                                      suffix=suffix, kind='LIL', forcing=forcing)
        sp = spans[0]
        candidates = _span_candidate_units(path, sp.le1_idx, sp.le2_idx + 1)
        le1 = _node_candidates(sp.le1.le_body or sp.le1.node)
        le2 = _node_candidates(sp.le2.le_body or sp.le2.node)
        for s in le1 + le2:
            _push_unique(candidates, s)
        _push_unique(candidates, sp.overlap_repr)
        return AttackStringCandidates(prefix=prefix, unit_candidates=candidates,
                                      suffix=suffix, kind='LIL', forcing=forcing,
                                      prefer_longest=_has_required_tail(path, sp.le2_idx + 1))

    if report.kind == 'PML':
        les = report.pml_les
        first_idx = path.index(les[0])
        last_idx = path.index(les[-1])
        prefix = _prefix_for(path, first_idx)
        suffix, forcing = _suffix_for(path, last_idx + 1)
        # Include ALL elements between the first and last LE (not just the
        # LEs themselves) so mandatory literal separators (e.g. '@', '.'
        # in an email regex) are actually present in the repeated infix --
        # otherwise the match fails on the very first missing separator
        # and the loops never get to interact (see module docstring).
        span = path[first_idx:last_idx + 1]
        base = "".join(e.alphabet.shortest_member() for e in span if not e.alphabet.is_empty())
        candidates = _span_candidate_units(path, first_idx, last_idx + 1)
        _push_unique(candidates, base)
        for le in les:
            _push_unique(candidates, "".join(_node_candidates(le.le_body or le.node, cap=4)))
        return AttackStringCandidates(prefix=prefix, unit_candidates=candidates,
                                      suffix=suffix, kind='PML', forcing=forcing,
                                      prefer_longest=_has_required_tail(path, last_idx + 1))

    return None
