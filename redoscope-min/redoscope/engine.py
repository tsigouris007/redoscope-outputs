"""
engine.py
=========
Glues patterns.py + generator.py + validator.py into one call:
detect -> synthesize attack-string template(s) -> empirically grow them
to a target matching-time threshold. This is the in-isolation half of
the pipeline (PUFFERDOS components 1+2; Sec 4.1-4.2). `scanner.py` adds
the program-level reachability half (a lightweight stand-in for
PUFFERDOS component 3, Sec 4.3).

For EOL, generator.py hands back several *candidate* repetition units
rather than one guess (see generator.py's docstring for why a single
shared character is often insufficient). We probe each candidate at a
small fixed repeat count and keep whichever shows the worst growth
before committing to the full adaptive length search.
"""
from __future__ import annotations
import re as _re
from dataclasses import dataclass, field
from typing import Optional

from . import patterns as P
from . import generator as G
from . import validator as V
from . import complexity as C
from . import regex_ast as R
from . import backref as BR
from . import tiers as T

PROBE_REPEATS = 60
PROBE_TIMEOUT = 0.5


def _apply_flags(pattern: str, flags: int):
    """Resolve the regex compile flags captured at a call site into the form
    the rest of the pipeline understands.

    VERBOSE/`(?x)` is the important one: the parser does not implement verbose
    layout, so we *strip* the insignificant whitespace/comments up front and
    drop the VERBOSE bit. DOTALL and IGNORECASE are handed to the matcher and
    the live `re` validator as booleans/flags. Returns
    (effective_pattern, effective_flags, dotall, ignorecase)."""
    verbose = bool(flags & _re.VERBOSE)
    dotall = bool(flags & _re.DOTALL)
    ignorecase = bool(flags & _re.IGNORECASE)
    eff = R.strip_verbose(pattern) if verbose else pattern
    eff_flags = flags & ~_re.VERBOSE     # verbose is now baked into `eff`
    return eff, eff_flags, dotall, ignorecase


@dataclass
class AnalysisResult:
    pattern: str
    vulnerable: bool
    kind: Optional[str]
    reason: str
    validation: Optional[V.ValidationResult] = None
    forcing: bool = True
    note: str = ""
    certificate: Optional["C.ComplexityCertificate"] = None
    counting: Optional[list] = None
    risk_tier: str = "none"
    risk_confidence: float = 0.0
    backref_tier: str = "none"
    backref_confidence: float = 0.0
    evidence: list = field(default_factory=list)


def _pick_best_unit(prefix: str, candidates, suffix: str, pattern: str,
                    match_mode: str = "fullmatch", flags: int = 0,
                    prefer_longest: bool = False) -> str:
    if prefer_longest:
        return max(candidates, key=len)
    best_unit = candidates[0]
    best_score = (-1.0, -1)
    for unit in candidates:
        text = V.render(prefix, unit, PROBE_REPEATS, suffix)
        res = V.timed_match(pattern, text, PROBE_TIMEOUT, mode=match_mode, flags=flags)
        elapsed = PROBE_TIMEOUT if res.hit_timeout else res.elapsed
        score = (elapsed, len(unit))
        if score > best_score:
            best_score = score
            best_unit = unit
    return best_unit


def analyze_and_validate(pattern: str, threshold: float = 1.0,
                          max_repeats: int = 60_000,
                          hard_timeout: float = 3.0,
                          match_mode: str = "fullmatch",
                          flags: int = 0) -> AnalysisResult:
    # `pattern` is the source-of-truth regex; analysis runs on the verbose-
    # stripped form, and validation compiles it with the remaining flags so
    # the timed match reflects the regex the program actually runs.
    raw = pattern
    pattern, eff_flags, _dotall, _ignorecase = _apply_flags(pattern, flags)
    report = P.analyze(pattern)
    if not report.vulnerable:
        return AnalysisResult(pattern=raw, vulnerable=False, kind=None,
                               reason=report.reason)

    atk = G.generate(report)
    if atk is None:
        return AnalysisResult(pattern=raw, vulnerable=True, kind=report.kind,
                               reason=report.reason + " (but no attack string could be synthesized)")

    note = ""
    if not getattr(atk, 'forcing', True):
        note = ("Could not prove a suffix exists that forces a mismatch -- the "
                "trailing context of this regex accepts almost any character "
                "(e.g. it ends in another unbounded loop with no required "
                "literal after it). The pattern shape is vulnerable, but "
                "exploiting it in isolation may be weak; surrounding program "
                "logic (anchors, required trailing fields) often supplies the "
                "missing constraint in real code -- see scanner.py's "
                "reachability check.")

    if isinstance(atk, G.AttackStringCandidates):
        winning_unit = _pick_best_unit(atk.prefix, atk.unit_candidates,
                                       atk.suffix, pattern, match_mode=match_mode,
                                       flags=eff_flags,
                                       prefer_longest=atk.prefer_longest)
        val = V.find_minimal_length(
            atk.prefix, winning_unit, atk.suffix, threshold, pattern,
            max_repeats=max_repeats, hard_timeout=hard_timeout,
            match_mode=match_mode, flags=eff_flags)
    elif isinstance(atk, G.AttackStringMulti):
        val = V.find_minimal_length_multi(
            atk.prefix, atk.units, atk.suffix, threshold, pattern,
            max_repeats=max_repeats, hard_timeout=hard_timeout,
            match_mode=match_mode, flags=eff_flags)
    else:
        val = V.find_minimal_length(
            atk.prefix, atk.infix_unit, atk.suffix, threshold, pattern,
            max_repeats=max_repeats, hard_timeout=hard_timeout,
            match_mode=match_mode, flags=eff_flags)

    return AnalysisResult(pattern=raw, vulnerable=True, kind=report.kind,
                           reason=report.reason, validation=val,
                           forcing=getattr(atk, 'forcing', True), note=note)


# --------------------------------------------------------------------------
# Threshold-free path: detect -> synthesize template -> CERTIFY complexity
# (complexity.py) instead of timing against a wall-clock threshold.
# --------------------------------------------------------------------------

@dataclass
class CertifyResult:
    pattern: str
    vulnerable_shape: bool
    kind: Optional[str]
    reason: str
    certificate: Optional[C.ComplexityCertificate] = None
    counting: list = None
    forcing: bool = True
    note: str = ""
    risk_tier: str = "none"          # none|candidate|confirmed|confirmed_static|validated|counting
    risk_confidence: float = 0.0
    backref_tier: str = "none"       # none|evidence|candidate|validated
    backref_confidence: float = 0.0
    evidence: list = field(default_factory=list)


def _worst(certs):
    """Pick the most severe certificate (exponential > higher polynomial)."""
    order = {'exponential': 3, 'polynomial': 2, 'linear': 1, 'inconclusive': 0}
    def key(c):
        return (order.get(c.klass, 0), c.degree or 0.0, c.base or 0.0)
    return max(certs, key=key)


def risk_tier_for_certificate(cert: Optional[C.ComplexityCertificate],
                              counting: Optional[list] = None) -> tuple[str, float]:
    """Map a static certificate to an evidence tier.

    The comparison corpus showed that polynomial-only static certificates are
    the dominant source of false positives. Keep their class, but mark them as
    triage candidates until real-engine timing or context confirms them.

    The precedence itself lives in `tiers.risk_tier`, shared with
    `inventory.measure` so the two paths cannot disagree about the same regex
    (GOALS #9). This is a thin adapter from a certificate to a class name;
    evidence-driven promotions stay in `certify_pattern` below.
    """
    return T.risk_tier(cert.klass if cert is not None else None, counting)


@dataclass
class PumpEvidence:
    prefix: str
    units: list
    suffix: str
    source: str

    def render(self, n: int) -> str:
        return self.prefix + "".join(unit * n for unit in self.units) + self.suffix


def _contains_quantifier(node: R.Node) -> bool:
    return any(isinstance(n, R.Quantifier) for n in C._iter_nodes(node))


def _min_len(node: R.Node) -> int:
    if isinstance(node, (R.Lit, R.AnyChar, R.CharClass, R.Backreference)):
        return 1
    if isinstance(node, (R.Anchor, R.Lookaround)):
        return 0
    if isinstance(node, (R.Group, R.AtomicGroup)):
        return _min_len(node.child)
    if isinstance(node, R.Quantifier):
        return node.min * _min_len(node.child)
    if isinstance(node, R.Concat):
        return sum(_min_len(p) for p in node.parts)
    if isinstance(node, R.Alternation):
        return min((_min_len(b) for b in node.branches), default=0)
    return 0


def _first_mandatory_alphabet(parts: list[R.Node]) -> Optional[R.Alphabet]:
    """Alphabet of the first token that must be consumed after a pump.

    This is the regexploit-style "killer" test in local AST terms: a repeated
    body becomes much more credible when the following mandatory token cannot
    consume the same pump character, because the engine must backtrack before
    it can fail.
    """
    for node in parts:
        if isinstance(node, (R.Anchor, R.Lookaround)):
            continue
        if isinstance(node, R.Quantifier) and node.min == 0:
            continue
        alpha = R.node_alphabet(node)
        if not alpha.is_empty():
            return alpha
        if _min_len(node) > 0:
            return None
    return None


def _killer_evidence(ast: R.Node) -> list[dict]:
    out: list[dict] = []

    def visit(node: R.Node):
        if isinstance(node, R.Concat):
            for i, part in enumerate(node.parts):
                if not isinstance(part, R.Quantifier) or not C._is_loop(part):
                    continue
                body_alpha = R.node_alphabet(part.child)
                if body_alpha.is_empty():
                    continue
                killer_alpha = _first_mandatory_alphabet(node.parts[i + 1:])
                if killer_alpha is not None and not body_alpha.overlaps(killer_alpha):
                    out.append({
                        "kind": "killer",
                        "detail": "pump alphabet is disjoint from the next mandatory token",
                    })
            for part in node.parts:
                visit(part)
            return
        for child in C._children(node):
            visit(child)

    visit(ast)
    return out


def _product_pump_evidence(ast: R.Node) -> list[dict]:
    """Small, local product-search analogue inspired by rxxr2.

    Full rxxr2 constructs a product automaton and searches pumpable path pairs.
    This bounded version looks for the two common witnesses redoscope can prove
    cheaply from its AST: nested quantified paths over an overlapping alphabet,
    and repeated alternations whose branches can tile the same prefix.
    """
    out: list[dict] = []
    for node in C._iter_nodes(ast):
        if not isinstance(node, R.Quantifier) or not C._is_loop(node):
            continue
        body = node.child
        while isinstance(body, (R.Group, R.AtomicGroup)):
            body = body.child
        outer_alpha = R.node_alphabet(body)
        for inner in C._iter_nodes(body):
            if inner is node or not isinstance(inner, R.Quantifier) or not C._is_loop(inner):
                continue
            inner_alpha = R.node_alphabet(inner.child)
            if not outer_alpha.is_empty() and outer_alpha.overlaps(inner_alpha):
                out.append({
                    "kind": "product_pump",
                    "detail": "nested quantified paths consume overlapping alphabets",
                })
                break
        if isinstance(body, R.Alternation):
            strings = [R.node_min_string(b, cap=12) for b in body.branches]
            strings = [s for s in strings if s]
            for a in strings:
                for b in strings:
                    if a != b and (a.startswith(b) or b.startswith(a)):
                        out.append({
                            "kind": "product_pump",
                            "detail": "repeated alternation has prefix-overlapping branches",
                        })
                        break
                else:
                    continue
                break
    return out


def _templates_for_certification(ast: R.Node, report: P.VulnReport,
                                 dotall: bool, ignorecase: bool,
                                 budget: int) -> list[PumpEvidence]:
    templates: list[PumpEvidence] = []
    atk = G.generate(report) if report.vulnerable else None
    if isinstance(atk, G.AttackStringCandidates):
        for unit in atk.unit_candidates:
            templates.append(PumpEvidence(atk.prefix, [unit], atk.suffix, "taxonomy"))
    elif isinstance(atk, G.AttackStringMulti):
        templates.append(PumpEvidence(atk.prefix, list(atk.units), atk.suffix, "taxonomy"))
    elif isinstance(atk, G.AttackString):
        templates.append(PumpEvidence(atk.prefix, [atk.infix_unit], atk.suffix, "taxonomy"))

    for prefix, core in C.loop_cores_with_context(ast):
        for suffix in ("", "\n", "!", "#", "Z", "9", "~"):
            if suffix and suffix in core:
                continue
            try:
                cert = C.classify(C.pump_curve(ast, prefix, core, suffix,
                                               budget=min(budget, 250_000),
                                               pumps=[2, 4, 8, 16, 24],
                                               dotall=dotall,
                                               ignorecase=ignorecase))
            except (C.UnsupportedForCertification, RecursionError):
                continue
            if cert.klass in ("polynomial", "exponential"):
                templates.append(PumpEvidence(prefix, [core], suffix, "structural-loop"))
                break
    return templates


def _dynamic_validation_evidence(pattern: str, templates: list[PumpEvidence],
                                 threshold: float, max_repeats: int,
                                 hard_timeout: float, match_mode: str,
                                 flags: int) -> Optional[dict]:
    for tmpl in templates[:8]:
        if not tmpl.units or any(not u for u in tmpl.units):
            continue
        try:
            if len(tmpl.units) == 1:
                val = V.find_minimal_length(tmpl.prefix, tmpl.units[0], tmpl.suffix,
                                            threshold, pattern,
                                            max_repeats=max_repeats,
                                            hard_timeout=hard_timeout,
                                            match_mode=match_mode,
                                            flags=flags)
            else:
                val = V.find_minimal_length_multi(tmpl.prefix, tmpl.units, tmpl.suffix,
                                                  threshold, pattern,
                                                  max_repeats=max_repeats,
                                                  hard_timeout=hard_timeout,
                                                  match_mode=match_mode,
                                                  flags=flags)
        except Exception as e:  # noqa: BLE001
            continue
        if val.achieved:
            return {
                "kind": "dynamic_validation",
                "template_source": tmpl.source,
                "threshold": threshold,
                "repeats": val.repeats,
                "length": val.length,
                "elapsed": val.elapsed,
                "match_mode": match_mode,
            }
    return None


def _borderline_validation_evidence(pattern: str, templates: list[PumpEvidence],
                                    threshold: float, max_repeats: int,
                                    hard_timeout: float, match_mode: str,
                                    flags: int) -> Optional[dict]:
    """A slightly more permissive second validation pass for weak evidence.

    This is only used after the primary validation attempt fails. It keeps the
    same template family, but lets the native engine run a little longer and
    accepts a slightly smaller target threshold.
    """
    if not templates:
        return None
    borderline_threshold = max(0.05, threshold * 0.75)
    borderline_repeats = max(1_000, int(max_repeats * 1.5))
    borderline_timeout = max(hard_timeout, hard_timeout * 1.5)
    return _dynamic_validation_evidence(pattern, templates[:6], borderline_threshold,
                                        borderline_repeats, borderline_timeout,
                                        match_mode, flags)


def certify_pattern(pattern: str, budget: int = 4_000_000,
                    flags: int = 0,
                    validate_candidates: bool = False,
                    validation_threshold: float = 0.2,
                    validation_max_repeats: int = 50_000,
                    validation_timeout: float = 0.75,
                    match_mode: str = "fullmatch") -> CertifyResult:
    """Detect the vulnerable shape, synthesize an attack-string template via
    generator.py, then certify its asymptotic complexity class with a
    deterministic step count -- no wall-clock threshold anywhere.

    `flags` are the regex compile flags captured at the call site (VERBOSE is
    applied by stripping; DOTALL/IGNORECASE are honoured by the matcher), so
    the certificate reflects the regex the program actually runs."""
    raw = pattern
    pattern, _eff_flags, dotall, ignorecase = _apply_flags(pattern, flags)

    try:
        ast = R.parse(pattern, allow_backref=True)
        counting = C.find_counting_risks(ast)
    except (R.UnsupportedFeature, R.RegexSyntaxError):
        counting = []

    report = P.analyze(pattern)

    try:
        ast = R.parse(pattern, allow_backref=True)
    except (R.UnsupportedFeature, R.RegexSyntaxError) as e:
        shape = report.vulnerable
        tier, conf = risk_tier_for_certificate(None, counting)
        return CertifyResult(raw, shape, report.kind, report.reason,
                             certificate=None, counting=counting, note=str(e),
                             risk_tier=tier, risk_confidence=conf,
                             backref_tier="none", backref_confidence=0.0,
                             evidence=[])

    certs = []
    forcing = True
    note = ""

    # (a) Taxonomy-driven template (best prefix/suffix handling) when flagged.
    if report.vulnerable:
        atk = G.generate(report)
        if atk is not None:
            forcing = getattr(atk, 'forcing', True)
            if not forcing:
                note = ("Trailing context accepts almost anything, so the "
                        "in-isolation certificate may understate risk -- program "
                        "context often supplies the missing constraint (see "
                        "scanner.py).")
            try:
                if isinstance(atk, G.AttackStringCandidates):
                    for unit in atk.unit_candidates:
                        certs.append(C.classify(C.pump_curve(
                            ast, atk.prefix, unit, atk.suffix, budget=budget,
                            dotall=dotall, ignorecase=ignorecase)))
                elif isinstance(atk, G.AttackStringMulti):
                    units, pre, suf = atk.units, atk.prefix, atk.suffix
                    build = lambda n: pre + "".join(u * n for u in units) + suf
                    certs.append(C.classify(C.pump_curve_build(
                        ast, build, budget=budget,
                        dotall=dotall, ignorecase=ignorecase)))
                else:
                    certs.append(C.classify(C.pump_curve(
                        ast, atk.prefix, atk.infix_unit, atk.suffix, budget=budget,
                        dotall=dotall, ignorecase=ignorecase)))
            except C.UnsupportedForCertification:
                pass

    # (b) Taxonomy-INDEPENDENT structural loop cores -- catches nested-loop
    #     exponentials like (a+)+ that the EOL/LIL/PML taxonomy never flags.
    #     Skip this second (expensive) pump when (a) already certified the worst
    #     possible class -- exponential is the ceiling, so it can't be sharpened.
    if not any(c.klass == 'exponential' for c in certs):
        standalone = C.certify_standalone(pattern, budget=budget,
                                          dotall=dotall, ignorecase=ignorecase)
        if standalone.certificate is not None:
            certs.append(standalone.certificate)
        if (standalone.certificate is None or standalone.certificate.klass != "exponential") \
                and C.needs_deep_pump(ast):
            deep = C.certify_standalone(
                pattern, budget=budget, dotall=dotall, ignorecase=ignorecase,
                pumps=C._DEEP_LOOP_PUMPS, max_len=C._DEEP_MAX_PUMP_LEN,
                max_curves=C._DEEP_MAX_CURVES)
            if deep.certificate is not None:
                certs.append(deep.certificate)
        if (not certs or all(c.klass == "linear" for c in certs)) and C.needs_deep_pump(ast):
            quick = C.quick_classify(ast, budget=min(budget, 400_000),
                                     dotall=dotall, ignorecase=ignorecase)
            if quick is not None and quick.klass in ("polynomial", "exponential"):
                certs.append(quick)

    cert = _worst(certs) if certs else None
    # The "shape is vulnerable" verdict is now driven by the certificate, not
    # only the taxonomy: anything super-linear counts.
    shape = report.vulnerable or (cert is not None and cert.klass in ('polynomial', 'exponential'))
    kind = report.kind
    if kind is None and cert is not None and cert.klass in ('polynomial', 'exponential'):
        kind = 'NESTED-LOOP' if cert.klass == 'exponential' else 'LOOP'
    if report.vulnerable:
        reason = report.reason
    elif cert is not None and cert.klass in ('polynomial', 'exponential'):
        reason = ("super-linear loop structure found by complexity "
                  "certification (not matched by the EOL/LIL/PML taxonomy)")
    else:
        reason = report.reason  # taxonomy's own "no LE / linear" explanation
    evidence: list = []
    evidence.extend(_killer_evidence(ast))
    evidence.extend(_product_pump_evidence(ast))

    tier, conf = risk_tier_for_certificate(cert, counting)
    backref_tier = "none"
    backref_conf = 0.0
    if cert is not None and cert.klass == "polynomial":
        if any(e.get("kind") == "killer" for e in evidence):
            tier, conf = "candidate", max(conf, 0.65)
    if cert is not None and cert.klass == "exponential":
        if not any(e.get("kind") == "product_pump" for e in evidence):
            evidence.append({
                "kind": "product_pump",
                "detail": "step-counter certificate found an exponential pump curve",
            })
    if validate_candidates and cert is not None and cert.klass in ("polynomial", "exponential"):
        templates = _templates_for_certification(ast, report, dotall, ignorecase, budget)
        dyn = _dynamic_validation_evidence(raw, templates, validation_threshold,
                                           validation_max_repeats,
                                           validation_timeout, match_mode,
                                           _eff_flags)
        if dyn is not None:
            evidence.append(dyn)
            tier, conf = "validated", 0.9

    # Structural fallback: promote the paper's taxonomic vulnerable shapes when
    # the pump-based certifier cannot prove them within budget. This restores
    # CVE recall, at the cost of more static candidates on the fixed corpus.
    if tier in T.PROMOTABLE and report.vulnerable:
        if report.kind in ("EOL", "LIL"):
            tier, conf = "candidate", 0.4 if report.kind == "LIL" else 0.5
        elif report.kind == "PML" and len(getattr(report, "pml_les", [])) >= 3:
            tier, conf = "candidate", 0.3

    # Heuristic backreference-ReDoS screen (NON-certifying). Backreferences are
    # non-regular and lie outside the deterministic complexity certificate, but
    # an ambiguous / variable-length / repeated captured group referenced later
    # is a recognisable catastrophic-backtracking shape (the regexploit lesson).
    # We classify the shape with a confidence and, crucially, try to DYNAMICALLY
    # VALIDATE it with backreference-specific pump strings -- timing confirmation
    # is what protects precision:
    #   * timing-confirmed        -> "validated"  (counts toward the native verdict)
    #   * strong structural shape -> "candidate"  (static triage only)
    #   * medium/weak unvalidated -> evidence only (not even a candidate)
    try:
        br = BR.find_backref_risks(ast)
    except Exception:  # noqa: BLE001
        br = []
    if br:
        shape = True
        if kind is None:
            kind = "BACKREF"
        strong = any(r.confidence == "strong" for r in br)
        medium = any(r.confidence == "medium" for r in br)
        confs = {r.confidence for r in br}
        best_conf = ("strong" if "strong" in confs
                     else "medium" if "medium" in confs else "weak")
        validated = False
        if validate_candidates:
            tmpls = [PumpEvidence(p, u, s, "backref")
                     for (p, u, s) in BR.validation_templates(ast, br)]
            dyn = _dynamic_validation_evidence(
                raw, tmpls, validation_threshold, validation_max_repeats,
                validation_timeout, match_mode, _eff_flags)
            if dyn is not None:
                dyn = dict(dyn, kind="backref_validation")
                evidence.append(dyn)
                validated = True
        evidence.append({
            "kind": "backref_heuristic",
            "detail": br[0].detail,
            "shapes": sorted({r.kind for r in br}),
            "confidence": best_conf,
            "validated": validated,
        })
        if validated:
            backref_tier, backref_conf = "validated", 0.85
        elif strong:
            backref_tier, backref_conf = "candidate", 0.5
        elif medium:
            backref_tier, backref_conf = "evidence", 0.35
        else:
            backref_tier, backref_conf = "evidence", 0.2
        reason = (f"heuristic: {br[0].detail} (backreference ReDoS shape; "
                  f"outside the regular-language certificate"
                  + (", timing-confirmed)" if validated else ")"))
        if validated:
            tier, conf = "validated", 0.85
        elif strong and tier in T.PROMOTABLE:
            tier, conf = "candidate", 0.5
        # medium/weak and unvalidated: evidence only, tier left as-is.

    if validate_candidates and tier != "validated" and (
        (cert is not None and cert.klass in ("polynomial", "exponential") and tier in ("candidate", "counting"))
        or backref_tier in ("evidence", "candidate")
    ):
        borderline_templates: list[PumpEvidence] = []
        if cert is not None and cert.klass in ("polynomial", "exponential"):
            borderline_templates.extend(_templates_for_certification(
                ast, report, dotall, ignorecase, budget))
        if br and backref_tier in ("evidence", "candidate"):
            borderline_templates.extend(PumpEvidence(p, u, s, "backref-borderline")
                                       for (p, u, s) in BR.validation_templates(ast, br))
        borderline = _borderline_validation_evidence(
            raw, list(borderline_templates), validation_threshold,
            validation_max_repeats, validation_timeout, match_mode, _eff_flags)
        if borderline is not None:
            borderline = dict(borderline, kind="borderline_validation")
            evidence.append(borderline)
            if backref_tier in ("evidence", "candidate"):
                backref_tier = "validated"
                backref_conf = max(backref_conf, 0.7)
            if tier in ("candidate", "counting"):
                tier, conf = "validated", max(conf, 0.75)

    return CertifyResult(raw, shape, kind, reason,
                         certificate=cert, counting=counting,
                         forcing=forcing, note=note,
                         risk_tier=tier, risk_confidence=conf,
                         backref_tier=backref_tier,
                         backref_confidence=backref_conf,
                         evidence=evidence)
