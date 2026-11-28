"""
patterns.py
===========
Implements the three-pattern vulnerable-regex taxonomy from PUFFERDOS
Sec. 4.2.1 (the paper claims these cover all patterns identified in prior
work -- see its Appendix A.2 / Table 5):

  * EOL (Exponential One-Loop): a single Loop Expression (LE) whose body,
    once unfolded across its top-level '|', contains >=2 branches with
    overlapping alphabets.            e.g.  ^(ab|a|b)+$

  * LIL (Loop-Intersect-Loop): two adjacent LEs separated by a (possibly
    empty) non-loop segment Se, where Sigma(LE1) ^ Sigma(LE2) != empty and
    Sigma(Se) subseteq that intersection.     e.g.  .*a.*

  * PML (Polynomial Multi-Loop): >=2 LEs in sequence that don't satisfy
    the stronger LIL condition (PUFFERDOS's fallback case).  e.g. \\s*a\\s*

We flatten the regex into "rPaths" (PUFFERDOS Sec. 4.2.2 / Fig. 4): a
regex with top-level alternation may have several distinct alternatives,
each evaluated independently, and the path containing the strongest
pattern is selected. We cap path expansion to keep this tractable in a
prototype (MAX_PATHS) -- full disjunctive blow-up is the same scalability
problem PUFFERDOS's rAST/rPath machinery exists to manage (Sec. 4.2.2).
"""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import List, Optional, Tuple
from . import regex_ast as R

MAX_PATHS = 16
LE_THRESHOLD = 5     # quantifier (max - min) >= this (or max is None) => "Loop Expression"


# --------------------------------------------------------------------------
# Flattening: regex AST -> list of rPaths, each a flat sequence of elements
# --------------------------------------------------------------------------

@dataclass
class Elem:
    is_le: bool
    node: R.Node                 # the Quantifier node (if is_le) or the plain node
    alphabet: R.Alphabet
    le_body: Optional[R.Node] = None   # the LE's inner (unquantified) body, for EOL checks


def is_loop_expression(q: R.Quantifier) -> bool:
    if q.max is None:
        return True
    return (q.max - q.min) >= LE_THRESHOLD


def _unwrap_groups(node: R.Node) -> R.Node:
    while isinstance(node, (R.Group, R.AtomicGroup)):
        node = node.child
    return node


def flatten(node: R.Node) -> List[List[Elem]]:
    """Returns a list of rPaths (each a flat list of Elem)."""
    if isinstance(node, R.Concat):
        paths: List[List[Elem]] = [[]]
        for part in node.parts:
            sub_paths = flatten(part)
            new_paths = []
            for p in paths:
                for sp in sub_paths:
                    new_paths.append(p + sp)
                    if len(new_paths) >= MAX_PATHS:
                        break
                if len(new_paths) >= MAX_PATHS:
                    break
            paths = new_paths[:MAX_PATHS]
        return paths if paths else [[]]

    if isinstance(node, R.Alternation):
        out: List[List[Elem]] = []
        for branch in node.branches:
            out.extend(flatten(branch))
            if len(out) >= MAX_PATHS:
                break
        return out[:MAX_PATHS]

    if isinstance(node, (R.Group, R.AtomicGroup)):
        return flatten(node.child)

    if isinstance(node, R.Quantifier):
        if node.max == 0:
            return [[]]
        if is_loop_expression(node):
            body = _unwrap_groups(node.child)
            alpha = R.node_alphabet(node.child)
            return [[Elem(True, node, alpha, le_body=body)]]
        else:
            # bounded, small-capacity quantifier -- treat as a fixed
            # (non-LE) element; still contributes its alphabet for LIL
            # separator checks.
            alpha = R.node_alphabet(node.child)
            return [[Elem(False, node, alpha)]]

    if isinstance(node, (R.Lit, R.CharClass, R.AnyChar, R.Anchor, R.Lookaround, R.Backreference)):
        return [[Elem(False, node, R.node_alphabet(node))]]

    return [[]]


# --------------------------------------------------------------------------
# Vulnerability classification
# --------------------------------------------------------------------------

@dataclass
class LILSpan:
    le1_idx: int
    le2_idx: int
    le1: Elem
    le2: Elem
    separator: List[Elem]
    sep_alphabet: R.Alphabet
    overlap_repr: str


@dataclass
class VulnReport:
    vulnerable: bool
    kind: Optional[str]                  # 'EOL' | 'LIL' | 'PML' | None
    path: Optional[List[Elem]] = None
    eol_branches: Optional[Tuple[R.Node, R.Node]] = None
    eol_alphabet: Optional[R.Alphabet] = None
    eol_le: Optional[Elem] = None
    lil_spans: List[LILSpan] = field(default_factory=list)
    pml_les: List[Elem] = field(default_factory=list)
    reason: str = ""


def _check_eol(path: List[Elem]) -> Optional[VulnReport]:
    for elem in path:
        if not elem.is_le or elem.le_body is None:
            continue
        body = elem.le_body
        if isinstance(body, R.Alternation):
            branches = body.branches
        else:
            continue
        alphas = [R.node_alphabet(b) for b in branches]
        for i in range(len(branches)):
            for j in range(i + 1, len(branches)):
                if alphas[i].overlaps(alphas[j]):
                    overlap_set = R.Alphabet.finite(
                        {alphas[i].intersection_repr(alphas[j])}
                    ) if not (alphas[i].universal or alphas[j].universal) else alphas[i]
                    return VulnReport(
                        vulnerable=True, kind='EOL', path=path,
                        eol_branches=(branches[i], branches[j]),
                        eol_alphabet=overlap_set,
                        eol_le=elem,
                        reason=(f"LE body has overlapping alternation branches "
                                f"(branch {i} and {j} share symbol "
                                f"{alphas[i].intersection_repr(alphas[j])!r})"),
                    )
    return None


def _check_lil_pml(path: List[Elem]) -> Optional[VulnReport]:
    le_indices = [idx for idx, e in enumerate(path) if e.is_le]
    if len(le_indices) < 2:
        return None

    lil_spans: List[LILSpan] = []
    for a, b in zip(le_indices, le_indices[1:]):
        le1, le2 = path[a], path[b]
        if not le1.alphabet.overlaps(le2.alphabet):
            continue
        sep = path[a + 1:b]
        sep_alpha = R.Alphabet.empty()
        for s in sep:
            sep_alpha = R.union_alphabet(sep_alpha, s.alphabet)
        # Sigma(Se) subseteq Sigma(LE1) ^ Sigma(LE2) ?
        ok = True
        if not sep_alpha.is_empty():
            if sep_alpha.universal:
                ok = False  # an unbounded universal separator can't be subset of a (likely) finite overlap
            else:
                for ch in sep_alpha.chars:
                    if le1.alphabet.excludes(ch) or le2.alphabet.excludes(ch):
                        ok = False
                        break
        if ok:
            rep = le1.alphabet.intersection_repr(le2.alphabet) or le1.alphabet.shortest_member()
            lil_spans.append(LILSpan(a, b, le1, le2, sep, sep_alpha, rep))

    if lil_spans:
        return VulnReport(
            vulnerable=True, kind='LIL', path=path, lil_spans=lil_spans,
            reason=f"{len(lil_spans)} adjacent LE pair(s) with overlapping alphabets "
                   f"and a compatible separator",
        )

    # fallback: PML
    return VulnReport(
        vulnerable=True, kind='PML', path=path,
        pml_les=[path[i] for i in le_indices],
        reason=f"{len(le_indices)} sequential LEs without LIL/EOL overlap "
               f"(falls back to traditional multi-loop attack)",
    )


def classify_path(path: List[Elem]) -> VulnReport:
    eol = _check_eol(path)
    if eol:
        return eol
    lp = _check_lil_pml(path)
    if lp:
        return lp
    return VulnReport(vulnerable=False, kind=None, path=path, reason="no LE or single isolated LE")


def _score(report: VulnReport) -> tuple:
    """Higher is 'more vulnerable' -- used to pick the winning rPath,
    mirroring PUFFERDOS Algorithm 1's SELECTPATH (most patterns, shortest unit)."""
    if not report.vulnerable:
        return (-1, 0)
    if report.kind == 'EOL':
        return (3, 1)
    if report.kind == 'LIL':
        return (2, len(report.lil_spans))
    if report.kind == 'PML':
        return (1, len(report.pml_les))
    return (0, 0)


def analyze(pattern: str) -> VulnReport:
    """Top-level entry point: parse `pattern`, flatten into rPaths, classify
    each, and return the most-vulnerable result (PUFFERDOS Algorithm 1)."""
    try:
        # Parse with backreferences allowed: the taxonomy treats a Backreference
        # as an opaque leaf (like a literal), so the regular skeleton is still
        # analysable. Without this, any (?P=name)/\1 leaked an "unsupported
        # feature" reason even though the certifier handles the skeleton.
        ast = R.parse(pattern, allow_backref=True)
    except R.UnsupportedFeature as e:
        return VulnReport(vulnerable=False, kind=None, reason=f"unsupported feature: {e}")
    except R.RegexSyntaxError as e:
        return VulnReport(vulnerable=False, kind=None, reason=f"parse error: {e}")

    paths = flatten(ast)
    best: Optional[VulnReport] = None
    for path in paths:
        r = classify_path(path)
        if best is None or _score(r) > _score(best):
            best = r
    return best if best is not None else VulnReport(False, None, reason="empty pattern")
