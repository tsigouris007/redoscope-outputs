"""
backref.py
==========
Heuristic detector + attack-template synthesiser for backreference-driven ReDoS.

Backreferences make a regex non-regular, so they fall outside redoscope's
deterministic complexity *certificate* (which models a regular skeleton). But
catastrophic backtracking from backreferences follows a small number of
recognisable shapes (the lesson regexploit encodes): a captured group that is
ambiguous, variable-length, or repeated, then referenced later, forces the
engine to retry many partitions or repeated equality checks.

This module does two things:
  1. `find_backref_risks` -- structurally classify the shape and assign a
     CONFIDENCE (strong / medium / weak). Strong shapes are reported as static
     candidates; medium/weak shapes are evidence-only until timing confirms them.
  2. `validation_templates` -- synthesise backreference-specific pump strings
     (derived from the referenced capture) so `engine.certify_pattern` can
     dynamically VALIDATE a backref candidate, the same way it validates a
     certified loop. Validation is what protects precision: a backref shape is
     promoted to a native verdict only if real-engine timing confirms blow-up.

None of this is a certificate -- it is an explicitly heuristic triage signal.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from . import regex_ast as R


@dataclass
class BackrefRisk:
    kind: str
    detail: str
    ref: str
    confidence: str        # 'strong' | 'medium' | 'weak'
    must_retry: bool        # a non-nullable token follows the backref (forces failure/retry)


# -------------------------------------------------------------------------
# Tree helpers
# -------------------------------------------------------------------------

def _children(node: R.Node) -> List[R.Node]:
    if isinstance(node, R.Concat):
        return node.parts
    if isinstance(node, R.Alternation):
        return node.branches
    if isinstance(node, (R.Group, R.AtomicGroup)):
        return [node.child]
    if isinstance(node, R.Quantifier):
        return [node.child]
    if isinstance(node, R.Lookaround):
        return [node.body]
    return []


def _contains(node: R.Node, types) -> bool:
    if isinstance(node, types):
        return True
    return any(_contains(c, types) for c in _children(node))


def _nullable(node: R.Node) -> bool:
    """Can `node` match the empty string?"""
    if isinstance(node, (R.Lit, R.AnyChar, R.CharClass, R.Backreference)):
        return False
    if isinstance(node, (R.Anchor, R.Lookaround)):
        return True
    if isinstance(node, R.Concat):
        return all(_nullable(p) for p in node.parts)
    if isinstance(node, R.Alternation):
        return any(_nullable(b) for b in node.branches)
    if isinstance(node, (R.Group, R.AtomicGroup)):
        return _nullable(node.child)
    if isinstance(node, R.Quantifier):
        return node.min == 0 or _nullable(node.child)
    return False


def _variable_length(node: R.Node) -> bool:
    """Can `node` match strings of unboundedly many lengths? (an unbounded
    quantifier anywhere)."""
    if isinstance(node, R.Quantifier) and node.max is None:
        return True
    return any(_variable_length(c) for c in _children(node))


def _ambiguous(node: R.Node) -> bool:
    """Heuristic 'infinite ambiguity': an alternation (multiple ways to match a
    string) or a nested quantifier (a quantifier inside a quantifier)."""
    if isinstance(node, R.Alternation):
        return True
    if _nested_quantifier(node):
        return True
    return False


def _nested_quantifier(node: R.Node, inside: bool = False) -> bool:
    if isinstance(node, R.Quantifier):
        if inside:
            return True
        return any(_nested_quantifier(c, True) for c in _children(node))
    return any(_nested_quantifier(c, inside) for c in _children(node))


def _unwrap_to_group(node: R.Node) -> Optional[R.Group]:
    while True:
        if isinstance(node, R.Group) and node.capturing:
            return node
        if isinstance(node, (R.Group, R.AtomicGroup)):
            node = node.child
            continue
        if isinstance(node, R.Concat) and len(node.parts) == 1:
            node = node.parts[0]
            continue
        return None


def _collect_groups(ast: R.Node) -> Tuple[Dict[str, R.Group], Dict[str, R.Group]]:
    by_index: Dict[str, R.Group] = {}
    by_name: Dict[str, R.Group] = {}

    def visit(n: R.Node):
        if isinstance(n, R.Group) and n.capturing:
            if n.index is not None:
                by_index[str(n.index)] = n
            if n.name:
                by_name[n.name] = n
        for c in _children(n):
            visit(c)

    visit(ast)
    return by_index, by_name


def _quantified_group_ids(ast: R.Node) -> set:
    out = set()

    def visit(n: R.Node):
        if isinstance(n, R.Quantifier):
            g = _unwrap_to_group(n.child)
            if g is not None:
                out.add(id(g))
        for c in _children(n):
            visit(c)

    visit(ast)
    return out


def _has_required_suffix_after_backrefs(ast: R.Node) -> bool:
    """True if some backreference is followed, within its enclosing concat, by a
    non-nullable token -- a 'must-retry' context that forces the engine to
    reject and explore alternative captures rather than settling immediately."""
    found = [False]

    def visit(n: R.Node):
        if isinstance(n, R.Concat):
            parts = n.parts
            for i, p in enumerate(parts):
                if _contains(p, R.Backreference):
                    rest = parts[i + 1:]
                    if rest and not all(_nullable(r) for r in rest):
                        found[0] = True
        for c in _children(n):
            visit(c)

    visit(ast)
    return found[0]


# -------------------------------------------------------------------------
# Risk classification
# -------------------------------------------------------------------------

def find_backref_risks(ast: R.Node) -> List[BackrefRisk]:
    """Classify backreference-ReDoS shapes with a confidence level. A fixed-width
    capture like (abc)\\1 is never flagged (it cannot repartition)."""
    by_index, by_name = _collect_groups(ast)
    quantified = _quantified_group_ids(ast)
    must_retry = _has_required_suffix_after_backrefs(ast)
    risks: List[BackrefRisk] = []
    seen = set()

    def visit(n: R.Node, under_quant: bool):
        if isinstance(n, R.Backreference):
            ref = n.name_or_index
            g = by_name.get(ref) or by_index.get(ref)
            risk = _classify(ref, g, quantified, under_quant, must_retry)
            if risk is not None and (risk.kind, ref) not in seen:
                seen.add((risk.kind, ref))
                risks.append(risk)
            return
        nq = under_quant or isinstance(n, R.Quantifier)
        for c in _children(n):
            visit(c, nq)

    visit(ast, False)
    return risks


def _classify(ref, g, quantified, under_quant, must_retry) -> Optional[BackrefRisk]:
    if g is None:
        # Unresolved (forward/recursive) ref. Only suspect if it sits in a loop.
        if under_quant:
            return BackrefRisk("backref-in-quantifier",
                               f"backreference \\{ref} inside a quantifier",
                               ref, "medium", must_retry)
        return None
    body = g.child
    nullable = _nullable(body)
    var_len = _variable_length(body)
    ambiguous = _ambiguous(body)
    is_quant = id(g) in quantified

    if not (nullable or var_len or is_quant or under_quant):
        return None  # fixed-width capture: cannot repartition

    # Strong: a genuine ambiguity that multiplies partitions.
    if is_quant:
        kind, conf = "quantified-capture", "strong"
        detail = f"backreference to a quantified capturing group {ref}"
    elif ambiguous and (nullable or var_len):
        kind, conf = "ambiguous-capture", "strong"
        detail = f"backreference to ambiguous variable-length capturing group {ref}"
    elif under_quant and (var_len or nullable):
        kind, conf = "backref-in-quantifier", "strong"
        detail = f"backreference to group {ref} inside a quantifier"
    elif var_len:
        kind, conf = "variable-length-capture", "medium"
        detail = f"backreference to variable-length capturing group {ref}"
    elif nullable:
        kind, conf = "nullable-capture", "weak"
        detail = f"backreference to nullable capturing group {ref}"
    else:
        return None

    # A required failing-able token after the backref makes blow-up far more
    # likely (the engine must reject and retry partitions); bump confidence.
    if must_retry and conf == "medium":
        conf = "strong"
    elif must_retry and conf == "weak":
        conf = "medium"
    return BackrefRisk(kind, detail, ref, conf, must_retry)


# -------------------------------------------------------------------------
# Backref-specific attack templates for dynamic validation
# -------------------------------------------------------------------------

def _sample_char(node: R.Node) -> Optional[str]:
    """A single character the node can match (for building pump units)."""
    if isinstance(node, R.Lit):
        return node.char
    if isinstance(node, R.AnyChar):
        return "a"
    if isinstance(node, R.CharClass):
        if not node.negated:
            if node.chars:
                return sorted(node.chars)[0]
            for lo, hi in node.ranges:
                return chr(lo)
            return "a"
        # negated: pick something likely outside; 'a' unless excluded
        return "a" if "a" not in node.chars else "!"
    for c in _children(node):
        s = _sample_char(c)
        if s is not None:
            return s
    return None


def validation_templates(ast: R.Node, risks: List[BackrefRisk]):
    """Build PumpTemplate-like (prefix, units, suffix) tuples that try to force
    backreference backtracking. The pump is a run of a character the referenced
    group can match, with a trailing mismatch so a full match must FAIL and the
    engine explores partitions of the capture. Returned as plain tuples; the
    caller wraps them in its PumpEvidence type."""
    by_index, by_name = _collect_groups(ast)
    units = set()
    for rk in risks:
        g = by_name.get(rk.ref) or by_index.get(rk.ref)
        if g is None:
            continue
        ch = _sample_char(g.child) or "a"
        units.add(ch)
    out = []
    for ch in sorted(units):
        mismatch = "!" if ch != "!" else "."
        # Odd-length run of a group-matchable char: a backref like (\w+)\1 must
        # try every split of the run and fail each equality check -> polynomial.
        # prefix=ch, unit=ch*2 keeps the total length odd (1 + 2n) for all n.
        out.append((ch, [ch + ch], ""))
        # Run of matchable chars then ONE unmatchable char: forces the engine to
        # reject after consuming the run and explore alternative captures.
        out.append(("", [ch], mismatch))
        # Plain pump (catches exponential ambiguous captures quickly).
        out.append(("", [ch], ""))
    return out
