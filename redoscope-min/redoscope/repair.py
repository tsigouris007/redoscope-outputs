"""
repair.py
=========
Experimental ReDoS repair synthesis.

The papers bundled with this prototype focus on detecting vulnerable regexes,
generating attacks, and validating exploitability. This module tries the next
step: synthesize a hardened regex, then ask redoscope's deterministic
certifier whether the rewrite actually reduced the asymptotic class.

The current strategy is deliberately conservative and transparent:
  * find quantified subexpressions whose body contains another quantifier or
    alternation, the common source of catastrophic repartitioning;
  * wrap that body in an atomic group `(?>...)`, which commits to one internal
    parse and discards later backtracking alternatives;
  * sample-check the original and repaired regex on short strings before
    presenting the candidate.

The sample check is not a proof of language equivalence. It is a guardrail that
keeps the tool honest about rewrites that are promising but may be semantic
changes. The certificate is the proof of reduced matching complexity, not of
full language equivalence.
"""
from __future__ import annotations

import itertools
import re
from dataclasses import dataclass, replace
from typing import List, Optional, Set, Tuple

from . import complexity as C
from . import engine as E
from . import regex_ast as R


@dataclass
class RepairCandidate:
    pattern: str
    description: str
    original: Optional[C.ComplexityCertificate]
    repaired: Optional[C.ComplexityCertificate]
    sample_equivalent: bool
    counterexamples: List[Tuple[str, bool, bool]]


def atomic_groups_supported() -> bool:
    """Whether the running interpreter can compile atomic groups `(?>...)`.
    Added to CPython `re` in 3.11; on older runtimes every repair candidate
    this module emits would fail to compile, so callers should say so rather
    than report a misleading 'no candidates found'."""
    try:
        re.compile("(?>a)")
        return True
    except re.error:
        return False


def has_repair_targets(pattern: str) -> bool:
    """True if `pattern` has at least one quantified subexpression this module
    knows how to harden -- independent of whether the runtime can compile the
    rewrite. Lets the CLI tell 'nothing to repair' apart from 'this Python is
    too old to compile the repair'."""
    try:
        return bool(_repair_targets(R.parse(pattern)))
    except (R.RegexSyntaxError, R.UnsupportedFeature):
        return False


def synthesize(pattern: str, budget: int = 1_000_000,
               max_samples: int = 500) -> List[RepairCandidate]:
    ast = R.parse(pattern)
    original = E.certify_pattern(pattern, budget=budget).certificate
    candidates: List[RepairCandidate] = []
    seen = {pattern}

    for idx, desc in _repair_targets(ast):
        patched = _wrap_quantifier_child(ast, idx)
        if patched is None:
            continue
        patched_pattern = render(patched)
        if patched_pattern in seen:
            continue
        seen.add(patched_pattern)
        try:
            repaired = E.certify_pattern(patched_pattern, budget=budget).certificate
            eq, counterexamples = sample_equivalent(pattern, patched_pattern,
                                                    max_samples=max_samples)
        except (R.RegexSyntaxError, R.UnsupportedFeature, re.error):
            continue
        if not eq:
            continue
        if _improvement_score(original, repaired) <= (0, 0.0, 0.0):
            continue
        candidates.append(RepairCandidate(
            pattern=patched_pattern,
            description=desc,
            original=original,
            repaired=repaired,
            sample_equivalent=eq,
            counterexamples=counterexamples,
        ))

    candidates.sort(key=_candidate_key, reverse=True)
    return candidates


def _candidate_key(cand: RepairCandidate) -> tuple:
    return (
        1 if cand.sample_equivalent else 0,
        _improvement_score(cand.original, cand.repaired),
        -len(cand.pattern),
    )


def _severity(cert: Optional[C.ComplexityCertificate]) -> tuple:
    if cert is None:
        return (0, 0.0, 0.0)
    order = {"inconclusive": 0, "linear": 1, "polynomial": 2, "exponential": 3}
    return (order.get(cert.klass, 0), cert.degree or 0.0, cert.base or 0.0)


def _improvement_score(before, after) -> tuple:
    b = _severity(before)
    a = _severity(after)
    return (b[0] - a[0], b[1] - a[1], b[2] - a[2])


def _repair_targets(ast: R.Node) -> List[Tuple[int, str]]:
    targets: List[Tuple[int, str]] = []
    counter = 0

    def visit(node: R.Node):
        nonlocal counter
        if isinstance(node, R.Quantifier):
            idx = counter
            counter += 1
            if not isinstance(node.child, R.AtomicGroup) and _has_internal_ambiguity(node.child):
                targets.append((idx, "wrap quantified body in an atomic group"))
            visit(node.child)
            return
        for child in _children(node):
            visit(child)

    visit(ast)
    return targets


def _has_internal_ambiguity(node: R.Node) -> bool:
    if isinstance(node, (R.Quantifier, R.Alternation)):
        return True
    return any(_has_internal_ambiguity(ch) for ch in _children(node))


def _wrap_quantifier_child(ast: R.Node, target_idx: int) -> Optional[R.Node]:
    counter = -1
    changed = False

    def visit(node: R.Node) -> R.Node:
        nonlocal counter, changed
        if isinstance(node, R.Quantifier):
            counter += 1
            idx = counter
            child = visit(node.child)
            if idx == target_idx and not isinstance(child, R.AtomicGroup):
                child = R.AtomicGroup(child)
                changed = True
            return replace(node, child=child)
        if isinstance(node, R.Concat):
            return R.Concat([visit(p) for p in node.parts])
        if isinstance(node, R.Alternation):
            return R.Alternation([visit(b) for b in node.branches])
        if isinstance(node, R.Group):
            return replace(node, child=visit(node.child))
        if isinstance(node, R.AtomicGroup):
            return R.AtomicGroup(visit(node.child))
        if isinstance(node, R.Lookaround):
            return replace(node, body=visit(node.body))
        return node

    patched = visit(ast)
    return patched if changed else None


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


def sample_equivalent(a: str, b: str, max_len: int = 4,
                      max_samples: int = 500) -> Tuple[bool, List[Tuple[str, bool, bool]]]:
    alphabet = sorted((_literal_alphabet(a) | _literal_alphabet(b) | set("ab01!_")) - {"\n"})
    alphabet = alphabet[:6] or ["a", "b"]
    ra = re.compile(a)
    rb = re.compile(b)
    counterexamples: List[Tuple[str, bool, bool]] = []
    checked = 0
    for n in range(max_len + 1):
        for chars in itertools.product(alphabet, repeat=n):
            s = "".join(chars)
            ma = bool(ra.fullmatch(s))
            mb = bool(rb.fullmatch(s))
            checked += 1
            if ma != mb:
                counterexamples.append((s, ma, mb))
                if len(counterexamples) >= 5:
                    return False, counterexamples
            if checked >= max_samples:
                return not counterexamples, counterexamples
    return not counterexamples, counterexamples


def _literal_alphabet(pattern: str) -> Set[str]:
    out: Set[str] = set()
    escaped = False
    in_class = False
    for ch in pattern:
        if escaped:
            if ch not in "dDsSwWbBAZzG":
                out.add(ch)
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if ch == "[":
            in_class = True
            continue
        if ch == "]":
            in_class = False
            continue
        if in_class and ch not in "^-":
            out.add(ch)
        elif not in_class and ch not in ".^$*+?{}[]()|":
            out.add(ch)
    return out


def render(node: R.Node) -> str:
    if isinstance(node, R.Lit):
        return _escape_lit(node.char)
    if isinstance(node, R.AnyChar):
        return "."
    if isinstance(node, R.CharClass):
        return _render_class(node)
    if isinstance(node, R.Anchor):
        return node.kind
    if isinstance(node, R.Lookaround):
        op = "<=" if node.behind and node.positive else \
             "<!" if node.behind else \
             "=" if node.positive else "!"
        return f"(?{op}{render(node.body)})"
    if isinstance(node, R.Backreference):
        return "\\" + node.name_or_index
    if isinstance(node, R.Concat):
        return "".join(render(p) for p in node.parts)
    if isinstance(node, R.Alternation):
        return "|".join(render(b) for b in node.branches)
    if isinstance(node, R.Group):
        prefix = "?:" if not node.capturing else ""
        return f"({prefix}{render(node.child)})"
    if isinstance(node, R.AtomicGroup):
        return f"(?>{render(node.child)})"
    if isinstance(node, R.Quantifier):
        q = _render_quantifier(node)
        suffix = "?" if node.lazy else "+" if node.possessive else ""
        return _render_quantified_atom(node.child) + q + suffix
    return ""


def _render_quantified_atom(node: R.Node) -> str:
    if isinstance(node, (R.Lit, R.AnyChar, R.CharClass, R.Group, R.AtomicGroup)):
        return render(node)
    return f"(?:{render(node)})"


def _render_quantifier(node: R.Quantifier) -> str:
    if node.min == 0 and node.max is None:
        return "*"
    if node.min == 1 and node.max is None:
        return "+"
    if node.min == 0 and node.max == 1:
        return "?"
    if node.max is None:
        return f"{{{node.min},}}"
    if node.min == node.max:
        return f"{{{node.min}}}"
    return f"{{{node.min},{node.max}}}"


def _escape_lit(ch: str) -> str:
    escapes = {"\n": r"\n", "\t": r"\t", "\r": r"\r", "\f": r"\f", "\v": r"\v"}
    if ch in escapes:
        return escapes[ch]
    if ch in r"\.^$*+?{}[]()|":
        return "\\" + ch
    return ch


def _render_class(node: R.CharClass) -> str:
    parts = []
    for ch in sorted(node.chars):
        parts.append(_escape_class_char(ch))
    for r in node.ranges:
        if isinstance(r, tuple) and len(r) == 2 and isinstance(r[0], int):
            parts.append(f"{_escape_class_char(chr(r[0]))}-{_escape_class_char(chr(r[1]))}")
    prefix = "^" if node.negated else ""
    return "[" + prefix + "".join(parts) + "]"


def _escape_class_char(ch: str) -> str:
    if ch in r"\-]^":
        return "\\" + ch
    if ch == "\n":
        return r"\n"
    if ch == "\t":
        return r"\t"
    return ch
