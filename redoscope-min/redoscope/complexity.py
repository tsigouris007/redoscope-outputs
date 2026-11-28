"""
complexity.py
=============
A *threshold-free, engine-agnostic* ReDoS oracle.

Motivation (where this departs from the rest of redoscope and from the
papers it is built on):

  * The SoK survey (3708821, Sec. 3.3) criticises the entire ReDoS field
    for deciding "vulnerable?" with inconsistent, unjustified WALL-CLOCK
    thresholds (1s / 5s / 10s / instruction counts). redoscope's
    validator.py inherits exactly that weakness: its verdict is "did this
    string cross N seconds on *this* machine". That is non-reproducible,
    machine-dependent, noisy, and merely binary.

  * PUFFERDOS / ReDoSHunter / the EOL-LIL-PML taxonomy only model
    BACKTRACKING ambiguity. Turonova'22 ("Counting Considered Harmful")
    and Su'24 show a *second* vulnerability class -- bounded counting
    {m,n} -- that blows matchers up via automaton-size explosion, which a
    pure overlap taxonomy structurally cannot see.

This module replaces the timing oracle with a deterministic one:

  1. A self-contained backtracking matcher (over redoscope's existing AST)
     that COUNTS NFA steps instead of measuring seconds. Counts are exact,
     reproducible, and identical on every machine. A hard STEP BUDGET
     bounds the work, so we *observe* catastrophic blow-up without ever
     suffering it -- no subprocess, no timeout, no hang.

  2. A pumping harness that grows the attack-string core and records the
     step-count curve steps(n).

  3. A classifier that fits that curve to an asymptotic COMPLEXITY CLASS
     -- O(n), O(n^2), O(n^d), or exponential(base b) -- and returns it as
     a *certificate*. Severity is the exponent/base, not a yes/no at an
     arbitrary second-count.

The matcher is intentionally a faithful *backtracking* semantics (the
worst case CPython `re`, PCRE, JS, Java, .NET all share), not a clone of
any one engine. Asymptotic class is an engine-independent property of the
regex's ambiguity, which is exactly what we want to certify.
"""
from __future__ import annotations
import math
import sys
import threading
from dataclasses import dataclass, field
from typing import Iterator, List, Optional, Tuple

from . import regex_ast as R


# --------------------------------------------------------------------------
# 1. Deterministic, budget-bounded backtracking matcher (step counter)
# --------------------------------------------------------------------------

# How far back a lookbehind assertion scans for a match ending at `pos`.
# Real lookbehinds are short/fixed-length, so a bounded window keeps the
# (otherwise O(pos)) check cheap without changing realistic verdicts.
_LOOKBEHIND_WINDOW = 64


class StepBudgetExceeded(Exception):
    """Raised when the matcher exceeds its step budget -- this is the
    deterministic stand-in for 'this match would hang'. We never wait on a
    wall clock; we count work and bail at a fixed, reproducible bound."""


def capture_names(node: "R.Node") -> dict:
    """Map named capture groups to their 1-based indices (for `\\k<name>`)."""
    out: dict = {}

    def visit(n):
        if isinstance(n, R.Group):
            if n.name and n.index is not None:
                out[n.name] = n.index
            visit(n.child)
            return
        for ch in _children(n):
            visit(ch)

    visit(node)
    return out


class Counter:
    # dotall/ignorecase carry the relevant re flags through the matcher; caps
    # holds live capture spans (for backreferences), names maps group names to
    # indices. All live on the per-run Counter threaded into every _match.
    __slots__ = ("steps", "budget", "dotall", "ignorecase", "caps", "names",
                 "lookbehind_cache", "textlen", "memo", "memo_all", "memo_ends")

    def __init__(self, budget: int, dotall: bool = False, ignorecase: bool = False,
                 names: Optional[dict] = None):
        self.steps = 0
        self.budget = budget
        self.dotall = dotall
        self.ignorecase = ignorecase
        self.caps = {}
        self.names = names or {}
        self.lookbehind_cache = {}
        self.textlen = 0   # set once per run by _run_fullmatch (avoids len() per step)
        # WS3 position-set memoisation. `memo` maps (id(node), pos) -> a fully
        # recorded yield sequence; None disables memoisation for the whole run.
        # `memo_all` is True when the pattern contains no backreference at all,
        # in which case capture side-effects are unobservable and EVERY node is
        # safe to memoise (see _memo_safe).
        self.memo = None
        self.memo_all = False
        self.memo_ends = 0          # total end positions currently cached

    def tick(self) -> None:
        self.steps += 1
        if self.steps > self.budget:
            raise StepBudgetExceeded

    def charge(self, n: int) -> None:
        """Charge `n` ticks at once. Used only when replaying a memoised yield
        sequence, so that a cache hit costs EXACTLY the ticks the uncached walk
        would have charged -- the step count is the certificate and must not
        move (PRINCIPLES.md #4). Budget exhaustion is still raised; the run's
        reported step count on exhaustion is the budget either way, so raising
        one tick 'late' inside a bulk charge is not observable."""
        if n:
            self.steps += n
            if self.steps > self.budget:
                raise StepBudgetExceeded


def _compile_class_tester(node: R.CharClass):
    """Build a fast positive-membership predicate for a CharClass ONCE, instead
    of rebuilding a closure and rescanning the ranges on every step. Partitions
    ranges into plain (lo,hi) and negated-escape ('NEG', chars, ranges) up front."""
    chars = node.chars if isinstance(node.chars, (set, frozenset)) else set(node.chars)
    pos_ranges = []
    neg_ranges = []
    for r in node.ranges:
        if isinstance(r, tuple) and len(r) == 2 and isinstance(r[0], int):
            pos_ranges.append(r)
        elif isinstance(r, tuple) and r and r[0] == 'NEG':
            neg_ranges.append((r[1], r[2]))

    def member(ch: str) -> bool:
        if ch in chars:
            return True
        o = ord(ch)
        for lo, hi in pos_ranges:
            if lo <= o <= hi:
                return True
        for inc_chars, inc_ranges in neg_ranges:
            if not (ch in inc_chars or any(lo <= o <= hi for lo, hi in inc_ranges)):
                return True
        return False

    return member


def _char_in_class(node: R.CharClass, ch: str, ignorecase: bool = False) -> bool:
    member = getattr(node, "_redos_member", None)
    if member is None:
        member = _compile_class_tester(node)
        try:
            node._redos_member = member          # cache on the AST node
        except (AttributeError, TypeError):
            pass

    hit = member(ch)
    if not hit and ignorecase:
        swap = ch.lower() if ch.isupper() else ch.upper()
        if swap != ch:
            hit = member(swap)
    return (not hit) if node.negated else hit


def _fixed_width(node: R.Node) -> Optional[int]:
    """Return the exact match width for fixed-width subtrees, or None if the
    subtree can match multiple lengths. Used to bound lookbehind scans."""
    if isinstance(node, (R.Lit, R.AnyChar, R.CharClass, R.Backreference)):
        return 1 if not isinstance(node, R.Backreference) else None
    if isinstance(node, (R.Anchor, R.Lookaround)):
        return 0
    if isinstance(node, (R.Group, R.AtomicGroup)):
        return _fixed_width(node.child)
    if isinstance(node, R.Quantifier):
        if node.min == 0 and node.max == 0:
            return 0
        if node.max is None or node.min != node.max:
            return None
        w = _fixed_width(node.child)
        return None if w is None else node.min * w
    if isinstance(node, R.Concat):
        total = 0
        for part in node.parts:
            w = _fixed_width(part)
            if w is None:
                return None
            total += w
        return total
    if isinstance(node, R.Alternation):
        widths = {_fixed_width(b) for b in node.branches}
        if None in widths or len(widths) != 1:
            return None
        return next(iter(widths))
    return None


def _lookbehind_cacheable(node: R.Node) -> bool:
    """Only cache lookbehind results when the body is capture-free and
    backreference-free, so the result depends only on text/position."""
    for n in _iter_nodes(node):
        if isinstance(n, R.Backreference):
            return False
        if isinstance(n, R.Group) and n.capturing:
            return False
    return True


def _match_raw(node: R.Node, text: str, pos: int, c: Counter) -> Iterator[int]:
    """Yield every end position reachable by matching `node` starting at
    `pos`, in backtracking (greedy-first) order. Every yielded alternative
    costs one step -- this is what makes the count track real matcher work.

    Call `_match` rather than this directly: `_match` layers WS3 memoisation
    on top with identical tick accounting."""
    # Counter.tick() inlined -- this is the single hottest line in the module
    # and the method-call overhead is a measurable fraction of a step.
    steps = c.steps + 1
    c.steps = steps
    if steps > c.budget:
        raise StepBudgetExceeded
    t = type(node)

    if t is R.Lit:
        if pos < c.textlen:
            ch = text[pos]
            ic = c.ignorecase or node.ignorecase
            if ch == node.char or (ic and ch.lower() == node.char.lower()):
                yield pos + 1
        return

    if t is R.AnyChar:
        if pos < c.textlen and (c.dotall or node.dotall or text[pos] != '\n'):
            yield pos + 1
        return

    if t is R.CharClass:
        if pos < c.textlen and _char_in_class(node, text[pos], c.ignorecase or node.ignorecase):
            yield pos + 1
        return

    if t is R.Anchor:
        if node.kind == '^':
            if pos == 0:
                yield pos
        elif node.kind == '$':
            if pos == c.textlen:
                yield pos
        else:  # \b / \B -- approximate as always-pass (zero width)
            yield pos
        return

    if t is R.Group:
        if node.index is None:
            yield from _match(node.child, text, pos, c)
        else:
            # Record the capture span at each end position so a later
            # backreference reads the current path's captured text.
            for p2 in _match(node.child, text, pos, c):
                c.caps[node.index] = (pos, p2)
                yield p2
        return

    if t is R.AtomicGroup:
        for p2 in _match(node.child, text, pos, c):
            yield p2
            return
        return

    if t is R.Concat:
        yield from _match_seq(node.parts, 0, text, pos, c)
        return

    if t is R.Alternation:
        for b in node.branches:
            yield from _match(b, text, pos, c)
        return

    if t is R.Quantifier:
        yield from _match_quant(node, text, pos, c)
        return

    if t is R.Lookaround:
        if not node.behind:
            # Lookahead: does the body match starting at pos? (zero width)
            hit = any(True for _ in _match(node.body, text, pos, c))
        else:
            # Lookbehind: does the body match some substring ending at pos?
            # Prefer exact fixed-width matching when possible; otherwise fall
            # back to a bounded window. Charge one tick per scanned start.
            # The cache stores (hit, tick_cost) and a HIT CHARGES THE COST the
            # uncached scan paid. Storing only `hit` -- as this did until
            # 2026-09-06 -- made a repeated lookbehind free, which silently
            # understated the step count: `^(a|a)*(?<=[a-z]{1,40})$` read
            # 786,751 steps where the true cost is 2,000,000 (budget exhausted),
            # i.e. a different CERTIFICATE, not just a different number. Same
            # contract as _memo_replay; see PRINCIPLES.md #4.
            cache_key = None
            entry = None
            if _lookbehind_cacheable(node.body):
                cache_key = (id(node.body), pos)
                entry = c.lookbehind_cache.get(cache_key)
            if entry is not None:
                hit, cost = entry
                c.charge(cost)
            else:
                hit = False
                before = c.steps
                width = _fixed_width(node.body)
                starts = [pos - width] if width is not None else range(max(0, pos - _LOOKBEHIND_WINDOW), pos + 1)
                for start in starts:
                    c.tick()
                    if start < 0:
                        continue
                    if any(end == pos for end in _match(node.body, text, start, c)):
                        hit = True
                        break
                if cache_key is not None:
                    c.lookbehind_cache[cache_key] = (hit, c.steps - before)
        if hit == node.positive:
            yield pos
        return

    if t is R.Backreference:
        idx = node.name_or_index
        if isinstance(idx, str) and not idx.isdigit():
            idx = c.names.get(idx)
        else:
            idx = int(idx)
        span = c.caps.get(idx) if idx is not None else None
        if span is None:
            return                      # unparticipated group -> no match
        s, e = span
        captured = text[s:e]
        if captured == "":
            yield pos
            return
        ln = len(captured)
        segment = text[pos:pos + ln]
        # Backreference comparison cost grows with the captured length; charge
        # it explicitly so the step budget better tracks wall-time.
        c.tick()
        for _ in range(max(0, ln - 1)):
            c.tick()
        if segment == captured or (c.ignorecase and segment.lower() == captured.lower()):
            yield pos + ln
        return

    # Unknown node: zero-width pass.
    yield pos


# --------------------------------------------------------------------------
# 1b. WS3 -- position-set memoisation (termination/throughput only)
# --------------------------------------------------------------------------
#
# `_match_raw(node, text, pos, c)` yields a sequence of end positions that is a
# PURE FUNCTION of (node, text, pos, flags) whenever the subtree neither reads
# capture state (no backreference) nor writes it (no capturing group). The same
# (node, pos) pair is re-derived many times during backtracking, so caching the
# sequence collapses that redundant re-exploration.
#
# The certificate is the STEP COUNT, so the cache must be invisible to it. The
# recorded entry therefore stores, alongside each end position, the number of
# ticks the uncached walk charged before yielding it; a replay charges exactly
# those ticks via Counter.charge. Total steps are bit-identical with the cache
# on or off -- `_MEMO_ENABLED = False` plus tests/test_matcher_perf.py assert
# this on every pattern in the perf corpus. The cache buys wall-time, never a
# different verdict. Precedent: `_leaf_end`, which makes the same promise.
#
# Recording is lazy: a memo entry is written only when the consumer drains the
# generator to exhaustion. A consumer that stops early (`AtomicGroup`, the
# first-full-match break in `_run_fullmatch`) leaves no entry, so the cache
# never causes work the uncached matcher would not have done.

_MEMO_ENABLED = True        # toggled off by the equivalence tests

# A yield sequence longer than this is not worth its memory (an ambiguous loop
# over a long input can yield unboundedly many ends). Recording is abandoned
# past the cap; the match itself continues unaffected.
_MEMO_MAX_ENDS = 512
# Hard cap on live entries per run, so a large AST x long input cannot balloon.
_MEMO_MAX_ENTRIES = 200_000
# ...and a cap on the TOTAL recorded end positions, which is what actually bounds
# memory: entries are cheap but each holds up to _MEMO_MAX_ENDS positions, so the
# entry count alone leaves a multi-GB worst case. Real patterns stay far below
# this (peak RSS 40 MB on the largest AST in the timeout corpus, 3,667 nodes);
# the cap exists so one adversarial pattern cannot exhaust a 30-worker machine.
_MEMO_MAX_CACHED_ENDS = 500_000

# Node types cheap enough that a dict lookup costs more than recomputing them:
# every one charges a single tick and yields at most one end position.
_MEMO_SKIP = (R.Lit, R.CharClass, R.AnyChar, R.Anchor, R.Backreference)


def _memo_safe(node: R.Node) -> bool:
    """True when `node`'s yield sequence depends only on (text, pos).

    Backreferences READ `Counter.caps`, capturing groups WRITE it; a subtree
    containing either is path-dependent and must not be cached. When the whole
    pattern is backreference-free nothing ever reads `caps`, so the capture
    writes are unobservable and this check is skipped entirely (`memo_all`)."""
    v = getattr(node, "_redos_memo_safe", None)
    if v is None:
        v = True
        for n in _iter_nodes(node):
            if isinstance(n, R.Backreference) or (isinstance(n, R.Group) and n.capturing):
                v = False
                break
        try:
            node._redos_memo_safe = v
        except (AttributeError, TypeError):
            pass
    return v


def _mark_memo_targets(ast: R.Node) -> None:
    """Annotate which nodes are worth caching.

    A `(node, pos)` pair can only recur if backtracking can re-enter the node at
    the same position, which requires the node to sit under a REPEATING
    quantifier. Nodes outside every loop are reached at most once per position,
    so recording them is pure overhead -- measured on `^a*a*$`: 1,000,406 memo
    records for zero hits, a 12% slowdown. Gating on this turns that into a
    no-op. The annotation depends only on AST shape, so it is cached on the
    nodes and survives across pump points."""
    if getattr(ast, "_redos_memo_marked", False):
        return                      # one walk per AST, not one per pump point

    def walk(n: R.Node, under_loop: bool) -> None:
        try:
            n._redos_memo_use = under_loop
        except (AttributeError, TypeError):
            pass
        nxt = under_loop or (isinstance(n, R.Quantifier)
                             and (n.max is None or n.max > 1))
        for ch in _children(n):
            walk(ch, nxt)
    walk(ast, False)
    try:
        ast._redos_memo_marked = True
    except (AttributeError, TypeError):
        pass


def _memo_replay(entry, c: Counter) -> Iterator[int]:
    """Re-yield a recorded sequence, charging its exact recorded tick costs."""
    deltas, ends = entry
    charge = c.charge
    for i, e in enumerate(ends):
        charge(deltas[i])
        yield e
    charge(deltas[len(ends)])


def _memo_record(node: R.Node, text: str, pos: int, c: Counter, key) -> Iterator[int]:
    """Pass `_match_raw` straight through to the consumer while recording the
    (tick-delta, end) pairs. The entry is committed only on exhaustion, so a
    partial walk is never mistaken for a complete one."""
    deltas: List[int] = []
    ends: List[int] = []
    recording = True
    it = _match_raw(node, text, pos, c)
    while True:
        # The tick delta must be measured across the sub-generator's own
        # execution ONLY. `base` is therefore taken immediately before each
        # resume: everything charged after a `yield` below belongs to the
        # CONSUMER's continuation, which this entry must not account for.
        base = c.steps
        try:
            e = next(it)
        except StopIteration:
            if recording:
                deltas.append(c.steps - base)
                memo = c.memo
                if (len(memo) < _MEMO_MAX_ENTRIES
                        and c.memo_ends + len(ends) <= _MEMO_MAX_CACHED_ENDS):
                    memo[key] = (deltas, ends)
                    c.memo_ends += len(ends)
            return
        if recording:
            deltas.append(c.steps - base)
            ends.append(e)
            if len(ends) > _MEMO_MAX_ENDS:
                recording = False
        yield e


def _match(node: R.Node, text: str, pos: int, c: Counter) -> Iterator[int]:
    """Memoising front end for `_match_raw`. Semantics -- yielded positions,
    their order, and the total step count -- are identical either way."""
    memo = c.memo
    if memo is None or not getattr(node, "_redos_memo_use", False):
        return _match_raw(node, text, pos, c)
    if isinstance(node, _MEMO_SKIP):
        return _match_raw(node, text, pos, c)
    if not (c.memo_all or _memo_safe(node)):
        return _match_raw(node, text, pos, c)
    key = (id(node), pos)
    entry = memo.get(key)
    if entry is not None:
        return _memo_replay(entry, c)
    return _memo_record(node, text, pos, c, key)


def _match_seq(parts: List[R.Node], i: int, text: str, pos: int,
               c: Counter) -> Iterator[int]:
    nparts = len(parts)
    if i >= nparts:
        yield pos
        return
    frames: List[Tuple[int, int, Optional[Iterator[int]]]] = []
    cur_i = i
    cur_pos = pos
    cur_iter: Optional[Iterator[int]] = None
    while True:
        if cur_i >= nparts:
            yield cur_pos
            if not frames:
                return
            cur_i, cur_pos, cur_iter = frames.pop()
            continue
        if cur_iter is None:
            part = parts[cur_i]
            if _ATOM_FAST and type(part) in _ATOM_Q:
                # A single-yield atom has no alternatives, so it needs neither a
                # generator nor a backtrack frame: on failure we fall straight
                # through to the enclosing frame, which is exactly where the
                # general path lands after its lone yield is exhausted. One
                # tick, as `_match` would charge.
                e = _atom_end(part, text, cur_pos, c)
                if e < 0:
                    if not frames:
                        return
                    cur_i, cur_pos, cur_iter = frames.pop()
                    continue
                if cur_i + 1 >= nparts:
                    yield e
                    if not frames:
                        return
                    cur_i, cur_pos, cur_iter = frames.pop()
                    continue
                cur_i += 1
                cur_pos = e
                continue
            cur_iter = iter(_match(part, text, cur_pos, c))
        try:
            nxt = next(cur_iter)
        except StopIteration:
            if not frames:
                return
            cur_i, cur_pos, cur_iter = frames.pop()
            continue
        if cur_i + 1 >= nparts:
            yield nxt
            continue
        frames.append((cur_i, cur_pos, cur_iter))
        cur_i += 1
        cur_pos = nxt
        cur_iter = None


_LEAF_Q = frozenset((R.Lit, R.CharClass, R.AnyChar))   # membership by hash, not scan
_LEAF_FAST = True   # toggleable for equivalence testing (general path when False)


def _leaf_end(node: R.Node, text: str, pos: int, c: Counter) -> int:
    """End position for matching a single-character leaf (Lit/CharClass/AnyChar)
    at `pos`, or -1 on no match. Ticks exactly once -- identical accounting to a
    `_match` call on the same leaf -- but without creating a generator. Caller
    guarantees type(node) in _LEAF_Q."""
    steps = c.steps + 1                      # Counter.tick() inlined; see _match_raw
    c.steps = steps
    if steps > c.budget:
        raise StepBudgetExceeded
    if pos >= c.textlen:
        return -1
    t = type(node)
    ch = text[pos]
    if t is R.Lit:
        ic = c.ignorecase or node.ignorecase
        return pos + 1 if (ch == node.char or (ic and ch.lower() == node.char.lower())) else -1
    if t is R.CharClass:
        return pos + 1 if _char_in_class(node, ch, c.ignorecase or node.ignorecase) else -1
    return pos + 1 if (c.dotall or node.dotall or ch != '\n') else -1   # AnyChar


# Node types that yield AT MOST ONE end position and charge exactly one tick.
# `_match_seq` can run these without building a generator or a backtrack frame.
# A frozenset, not a tuple: this is tested once per sequence element on the
# hottest loop in the matcher, and `in` on a set is a hash instead of a scan.
_ATOM_Q = frozenset((R.Lit, R.CharClass, R.AnyChar, R.Anchor))
_ATOM_FAST = True   # toggleable for equivalence testing, as _LEAF_FAST is


def _atom_end(node: R.Node, text: str, pos: int, c: Counter) -> int:
    """End position for a single-yield atom at `pos`, or -1 on no match.

    Ticks exactly once -- identical accounting to a `_match` call on the same
    node, which also charges one tick and then yields zero or one position.
    Caller guarantees type(node) in _ATOM_Q."""
    if type(node) is R.Anchor:
        steps = c.steps + 1                  # Counter.tick() inlined
        c.steps = steps
        if steps > c.budget:
            raise StepBudgetExceeded
        kind = node.kind
        if kind == '^':
            return pos if pos == 0 else -1
        if kind == '$':
            return pos if pos == c.textlen else -1
        return pos                  # \b / \B -- zero-width, approximated as pass
    return _leaf_end(node, text, pos, c)


def _match_quant(node: R.Quantifier, text: str, pos: int,
                 c: Counter) -> Iterator[int]:
    lo = node.min
    hi = node.max  # None == unbounded
    child = node.child

    if _LEAF_FAST and not node.possessive and not node.lazy and type(child) in _LEAF_Q:
        # Greedy quantifier over a single-char leaf (\d+, [a-z]*, .+, ...): the
        # hottest path. Match a maximal run with a plain counting loop and yield
        # positions greedily, instead of spinning up a child generator and a
        # backtracking frame per repetition. Tick accounting is identical to the
        # general path (one tick per match attempt, including the final failing
        # one), so step counts -- and therefore verdicts -- are unchanged.
        positions = [pos]
        p = pos
        count = 0
        while hi is None or count < hi:
            e = _leaf_end(child, text, p, c)
            if e < 0:
                break
            p = e
            count += 1
            positions.append(p)
        if count >= lo:
            for k in range(count, lo - 1, -1):
                yield positions[k]
        return

    if node.possessive:
        # X{m,n}+  ==  (?>X{m,n}): match greedily and COMMIT -- the run is never
        # given back during later backtracking. Authors write `++`/`*+`/`?+`
        # precisely to forbid the catastrophic backtracking a plain greedy
        # quantifier would allow, so it must NOT be treated as `+`. Modelling it
        # as greedy is what produced phantom "exponential" verdicts (e.g. the
        # WEBrick `[^",]++` header parser).
        p = pos
        count = 0
        while hi is None or count < hi:
            nxt = None
            for p2 in _match(child, text, p, c):  # greedy-first match of one X
                nxt = p2
                break
            if nxt is None or nxt == p:           # no match / no progress -> stop
                break
            p = nxt
            count += 1
        if count >= lo:
            yield p                               # single committed result
        return

    frames: List[List[object]] = []
    cur: List[object] = [0, pos, None, False]  # count, position, iterator, stop_yielded

    while True:
        count = cur[0]
        p = cur[1]
        child_iter = cur[2]
        stop_yielded = cur[3]

        if node.lazy:
            if not stop_yielded and count >= lo:
                cur[3] = True
                yield p
                continue
            if hi is not None and count >= hi:
                if not frames:
                    return
                cur = frames.pop()
                continue
        else:
            if hi is not None and count >= hi and count >= lo and not stop_yielded:
                cur[3] = True
                yield p
                continue
            if hi is not None and count >= hi and stop_yielded:
                if not frames:
                    return
                cur = frames.pop()
                continue

        if child_iter is None:
            cur[2] = iter(_match(child, text, p, c))
            child_iter = cur[2]

        try:
            p2 = next(child_iter)  # type: ignore[assignment]
        except StopIteration:
            if node.lazy:
                if count >= lo and not stop_yielded:
                    cur[3] = True
                    yield p
                    continue
            else:
                if count >= lo and not stop_yielded:
                    cur[3] = True
                    yield p
                    continue
            if not frames:
                return
            cur = frames.pop()
            continue

        if p2 == p:
            continue

        # Push the current frame as-is (it is immediately replaced below, so it
        # is never mutated again -- no copy needed) and descend one repetition.
        frames.append(cur)
        cur = [count + 1, p2, None, False]


class UnsupportedForCertification(ValueError):
    pass


def _run_fullmatch(ast: R.Node, text: str, budget: int,
                   dotall: bool = False, ignorecase: bool = False,
                   names: Optional[dict] = None) -> Tuple[int, bool, bool]:
    c = Counter(budget, dotall=dotall, ignorecase=ignorecase, names=names)
    c.textlen = len(text)
    if _MEMO_ENABLED:
        # Backreference-free patterns never read capture state, so every node is
        # cacheable; otherwise `_memo_safe` filters per subtree.
        c.memo = {}
        c.memo_all = not any(isinstance(n, R.Backreference) for n in _iter_nodes(ast))
        _mark_memo_targets(ast)
    matched = False
    # Backtracking over greedy loops recurses O(len(text)) deep; raise the
    # limit well past that so a *benign* linear/polynomial match never
    # false-trips. A real blow-up hits the step budget long before this.
    old_limit = sys.getrecursionlimit()
    sys.setrecursionlimit(max(old_limit, len(text) * 50 + 10_000))
    try:
        for end in _match(ast, text, 0, c):
            if end == len(text):
                matched = True
                break
    except StepBudgetExceeded:
        return (budget, False, True)
    finally:
        sys.setrecursionlimit(old_limit)
    return (c.steps, matched, False)


# A generous stack so the raised recursion limit above is actually usable
# (the main thread's C stack is fixed at process start and can't grow).
_STACK_BYTES = 512 * 1024 * 1024


def count_fullmatch(ast: R.Node, text: str, budget: int,
                    dotall: bool = False, ignorecase: bool = False) -> Tuple[int, bool, bool]:
    """Run a full-match of `ast` against `text`, counting steps, on a worker
    thread with a large stack.

    Returns (steps, matched, exceeded):
      * steps    -- exact backtracking-step count (capped at budget)
      * matched  -- whether a full match exists (meaningless if exceeded)
      * exceeded -- True if the step budget was hit first (i.e. blow-up).
    """
    box: List[Tuple[int, bool, bool]] = []
    err: List[BaseException] = []
    names = capture_names(ast)

    def worker():
        try:
            box.append(_run_fullmatch(ast, text, budget, dotall, ignorecase, names))
        except BaseException as e:  # noqa: BLE001 -- surfaced to caller
            err.append(e)

    try:
        threading.stack_size(_STACK_BYTES)
        current = threading.stack_size()
        if current != _STACK_BYTES:
            raise RuntimeError(f"failed to set worker stack size to {_STACK_BYTES}")
    except (ValueError, RuntimeError) as e:
        raise RuntimeError("unable to harden worker stack size") from e
    th = threading.Thread(target=worker)
    th.start()
    th.join()
    if err:
        raise err[0]
    return box[0]


# --------------------------------------------------------------------------
# 2. Pumping harness
# --------------------------------------------------------------------------

@dataclass
class CurvePoint:
    n: int          # pump count
    length: int     # resulting input length
    steps: int      # backtracking steps (== budget if exceeded)
    exceeded: bool


def pump_curve(ast: R.Node, prefix: str, core: str, suffix: str,
               budget: int = 2_000_000,
               pumps: Optional[List[int]] = None,
               dotall: bool = False, ignorecase: bool = False,
               max_len: Optional[int] = None) -> List[CurvePoint]:
    """Measure steps(n) for text = prefix + core*n + suffix at a spread of
    pump counts. Stops early once the budget is exceeded (no information is
    gained by pumping a blown-up case further)."""
    if pumps is None:
        pumps = _LOOP_PUMPS
    if max_len is None:
        max_len = _MAX_PUMP_LEN
    return pump_curve_build(ast, lambda n: prefix + core * n + suffix, budget, pumps,
                            dotall=dotall, ignorecase=ignorecase, max_len=max_len)


def pump_curve_build(ast: R.Node, build, budget: int,
                     pumps: Optional[List[int]] = None,
                     dotall: bool = False, ignorecase: bool = False,
                     max_len: Optional[int] = None) -> List[CurvePoint]:
    """As pump_curve, but `build(n)` constructs the pumped input for pump
    count n. Lets callers pump multi-span templates (each span's unit
    repeated n times independently, per PUFFERDOS Lemma 3.4) rather than a
    single contiguous core.

    `max_len` caps the pumped input length: matching cost per step can be
    super-constant (e.g. lookbehind re-scans), so the step budget alone does
    not bound wall-time. Stopping the schedule once the input exceeds `max_len`
    keeps every certification bounded and deterministic."""
    if pumps is None:
        pumps = _LOOP_PUMPS
    if max_len is None:
        max_len = _MAX_PUMP_LEN
    out: List[CurvePoint] = []
    for n in pumps:
        text = build(n)
        if max_len is not None and len(text) > max_len:
            break
        steps, _matched, exceeded = count_fullmatch(ast, text, budget, dotall, ignorecase)
        out.append(CurvePoint(n=n, length=len(text), steps=steps, exceeded=exceeded))
        if exceeded:
            break
    return out


# --------------------------------------------------------------------------
# 3. Complexity-class classifier  (the threshold-free certificate)
# --------------------------------------------------------------------------

@dataclass
class ComplexityCertificate:
    klass: str                 # 'linear' | 'polynomial' | 'exponential' | 'inconclusive'
    degree: Optional[float]    # polynomial degree (≈1 linear, 2 quadratic, ...)
    base: Optional[float]      # exponential base per unit length, if exponential
    exceeded_at_length: Optional[int]
    curve: List[CurvePoint] = field(default_factory=list)
    detail: str = ""

    def label(self) -> str:
        if self.klass == 'exponential':
            b = f"~{self.base:.2f}" if self.base else "?"
            return f"EXPONENTIAL (base {b} per char)"
        if self.klass == 'polynomial':
            return f"POLYNOMIAL O(n^{self.degree:.1f})"
        if self.klass == 'linear':
            return "LINEAR O(n) (not a ReDoS amplifier)"
        return "INCONCLUSIVE"


def _linfit(xs: List[float], ys: List[float]) -> Tuple[float, float, float]:
    """Ordinary least squares y = m*x + b. Returns (m, b, R^2)."""
    n = len(xs)
    mx = sum(xs) / n
    my = sum(ys) / n
    sxx = sum((x - mx) ** 2 for x in xs)
    sxy = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    syy = sum((y - my) ** 2 for y in ys)
    if sxx == 0:
        return (0.0, my, 0.0)
    m = sxy / sxx
    b = my - m * mx
    r2 = 0.0 if syy == 0 else (sxy * sxy) / (sxx * syy)
    return (m, b, r2)


# Minimum exponential base for an "exponential" verdict. A fitted base at or
# below this is treated as flat (linear/polynomial); see the note in classify().
_MIN_EXP_BASE = 1.05


def classify(curve: List[CurvePoint]) -> ComplexityCertificate:
    """Decide the asymptotic class by MODEL SELECTION rather than a single
    threshold. A power law  s = c*L^d  is a straight line in (log L, log s);
    an exponential  s = c*b^L  is a straight line in (L, log s). We fit both
    and keep whichever explains the curve better (higher R^2). This cleanly
    separates a high-degree polynomial (e.g. O(n^3)) from a true exponential,
    which a local-slope heuristic cannot do with few samples."""
    if len(curve) < 3:
        return ComplexityCertificate('inconclusive', None, None, None, curve,
                                      "need >=3 measured points")

    exceeded_pt = next((p for p in curve if p.exceeded), None)
    measured = [p for p in curve if not p.exceeded and p.steps > 0 and p.length > 0]

    if len(measured) < 3:
        # Blew the budget almost immediately and we have too few clean
        # points to fit -- that itself is a strong exponential signal.
        at = exceeded_pt.length if exceeded_pt else None
        return ComplexityCertificate('exponential', None, None, at, curve,
                                     f"step budget exhausted by length {at} "
                                     f"with <3 sub-budget samples")

    lengths = [float(p.length) for p in measured]
    logL = [math.log(x) for x in lengths]
    logS = [math.log(p.steps) for p in measured]

    d, _pb, r2_pow = _linfit(logL, logS)          # power law: slope = degree
    lnb, _eb, r2_exp = _linfit(lengths, logS)     # exponential: slope = ln(base)
    base = math.exp(lnb)

    # Prefer exponential only when it fits clearly better AND actually grows at
    # a meaningful rate. A base barely above 1 (e.g. 1.004) is effectively flat:
    # it arises for VERBOSE/flag-sensitive regexes whose exponential fit wins by
    # a hair, and mislabels safe patterns (the PEP 440 version regex shipped by
    # numpy/pandas/scipy/...) as exponential. Genuine exponential ReDoS has a
    # base well above 1 (the in-the-wild confirmed cases sit at 1.4--3.0).
    exp_wins = (r2_exp > r2_pow + 0.02) and base > _MIN_EXP_BASE
    # A budget blow-up at a short input corroborates exponential -- but only
    # as a tie-breaker when the power law does NOT already explain the curve
    # well (otherwise a fast-growing high-degree polynomial that happens to
    # hit the budget early would be mislabelled).
    if exceeded_pt is not None and exceeded_pt.length <= 120 and r2_pow < 0.97:
        exp_wins = exp_wins or (base > _MIN_EXP_BASE)

    if exp_wins:
        return ComplexityCertificate('exponential', None, base,
                                     exceeded_pt.length if exceeded_pt else None,
                                     curve, f"exp fit R^2={r2_exp:.4f} > "
                                            f"power R^2={r2_pow:.4f}; base≈{base:.3f}")

    if d < 1.3:
        return ComplexityCertificate('linear', d, None, None, curve,
                                     f"power fit R^2={r2_pow:.4f}, degree≈{d:.2f}")
    note = f"power fit R^2={r2_pow:.4f}, degree≈{d:.2f}"
    if exceeded_pt is not None:
        note += f"; budget hit at length {exceeded_pt.length}"
    return ComplexityCertificate('polynomial', d, None,
                                 exceeded_pt.length if exceeded_pt else None,
                                 curve, note)


# --------------------------------------------------------------------------
# 4. Counting-class blow-up: the {m,n} vulnerability the taxonomy misses
# --------------------------------------------------------------------------

@dataclass
class CountingFinding:
    node: R.Quantifier
    bound: int
    nested: bool
    detail: str


def _repeats(q: R.Quantifier) -> bool:
    """Can `q` instantiate its body MORE THAN ONCE?

    This is the predicate that makes a bound "nested" for counting purposes,
    and it is deliberately NOT `_is_loop`. The two answer different questions:

      * `_is_loop` asks *can this quantifier make a backtracking choice?* --
        `max is None or (max - min) >= 2`. That is the right question for
        growth/ambiguity, where a quantifier with no slack cannot branch.
      * `_repeats` asks *how many copies of the body exist?* -- which is what
        determines automaton size on an unrolling (non-backtracking) engine.
        `X{0,63}` nested in `Y{5}` unrolls to 5 x 63 states even though `{5}`
        has zero slack and is therefore not a "loop" at all.

    Both `?` and `{0,1}` instantiate the body at most once and so multiply
    nothing; that is the bug this predicate fixes (GOALS #8).
    """
    return q.max is None or q.max > 1


def find_counting_risks(ast: R.Node) -> List[CountingFinding]:
    """Flag bounded counting that can cause automaton-size / step blow-up.

    In practice, the dangerous cases are *nested or ambiguous* bounded
    repetitions: a large `{m,n}` by itself is usually linear, but a bounded
    repeat whose body is itself quantified, alternated, or otherwise
    ambiguous can still explode. We keep the heuristic conservative so
    fixed-width counters such as hex hashes do not get mislabeled as
    counting risks.

    "Nested" means the bound sits under a quantifier that can instantiate it
    more than once (`_repeats`), or its own body is quantified/alternated. A
    bound under `?` or `{0,1}` runs at most once and multiplies nothing.
    """
    findings: List[CountingFinding] = []

    def visit(node: R.Node, inside_loop: bool):
        if isinstance(node, R.Quantifier):
            hi = node.max
            if hi is not None and hi >= 20:
                body = node.child
                while isinstance(body, (R.Group, R.AtomicGroup)):
                    body = body.child
                nested = isinstance(body, (R.Quantifier, R.Alternation)) or inside_loop
                if nested:
                    detail = (f"bounded repetition up to {hi}"
                              " nested inside another loop")
                    findings.append(CountingFinding(node, hi, nested, detail))
            # A quantifier only puts its body "inside a loop" if the body can
            # actually be instantiated more than once. `?` and `{0,1}` cannot,
            # and propagating through them flagged fixed-width validators such
            # as `\A([0-9a-f]{32})?` -- exactly the case the conservative
            # heuristic below claims to exclude. See `_repeats`.
            visit(node.child, inside_loop or _repeats(node))
            return
        for child in _children(node):
            visit(child, inside_loop)

    visit(ast, inside_loop=False)
    return findings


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


# --------------------------------------------------------------------------
# Top-level certificate entry point
# --------------------------------------------------------------------------

def _iter_nodes(node: R.Node) -> Iterator[R.Node]:
    yield node
    for ch in _children(node):
        yield from _iter_nodes(ch)


def _is_loop(q: R.Quantifier) -> bool:
    return q.max is None or (q.max - q.min) >= 2


def _node_matches_char(node: R.Node, ch: str, ignorecase: bool = False) -> bool:
    """Does `node` match the single character `ch` at its first position?
    Used to detect overlapping alternation branches (the ambiguity that drives
    exponential backtracking)."""
    while isinstance(node, (R.Group, R.AtomicGroup)):
        node = node.child
    if isinstance(node, R.Lit):
        return ch == node.char or (ignorecase and ch.lower() == node.char.lower())
    if isinstance(node, R.CharClass):
        return _char_in_class(node, ch, ignorecase)
    if isinstance(node, R.AnyChar):
        return ch != '\n'
    if isinstance(node, R.Concat) and node.parts:
        return _node_matches_char(node.parts[0], ch, ignorecase)
    return False


#: Fallback alphabet for the overlap search: the COMPLETE printable ASCII range.
#: Not sampled and not tuned -- 0x20..0x7E in full, so there is no parameter here
#: to justify. Measured over the 3,854 alternations that sit inside a loop across
#: the crawl and the benchmark (GOALS #12): the min-string candidates miss an
#: overlap character in 4 of them, **all four of which are ASCII**, and sweeping
#: a further ~9,000 sampled codepoints across the rest of the BMP recovers
#: **zero** additional witnesses.
_OVERLAP_FALLBACK = tuple(chr(c) for c in range(0x20, 0x7f))


def _overlap_char(branches: List[R.Node]) -> str:
    """Return a character matched by >=2 of `branches`, i.e. the character that
    makes an alternation `(A|B|...)+` ambiguous. The min-string witness of the
    *shortest* branch often misses this (e.g. for `[a-c]|[b-d]` it yields `a`,
    which only one branch matches -- no ambiguity, no blow-up).

    Two stages, fast path first. The branches' min-string first characters are
    the characters the loop can actually BEGIN a branch with; they are derived
    from the pattern, cost one test per branch, and settle 99.90% of cases.

    When they do not, sweep printable ASCII. The failure mode is negated
    character classes, where the overlap is nobody's minimum string:

        ^([.-]|[^a-z0-9_-])+      overlap '.', in both branches

    The narrow search reads that as `linear`; it is exponential with base 2.0,
    and Python's `re` takes 6.3 s on it at length 27. Skipping the fallback
    costs a native-tier false negative on an entirely ordinary regex, which is
    worse than its 0.10% rate suggests. The cost is +8.3% on patterns that have
    an alternation inside a loop and +0.5% on a random sample of the corpus.
    """
    cands = []
    for br in branches:
        s = R.node_min_string(br)
        if s:
            cands.append(s[0])
    for ch in cands:
        if sum(1 for br in branches if _node_matches_char(br, ch)) >= 2:
            return ch
    for ch in _OVERLAP_FALLBACK:
        if sum(1 for br in branches if _node_matches_char(br, ch)) >= 2:
            return ch
    return ''


def _loop_core_variants(body: R.Node) -> List[str]:
    """Ambiguity-aware pump cores for a loop body. Beyond the single min-string
    witness, this exercises the body's *ambiguity*: for an alternation it emits
    each branch's witness (so prefix-overlaps like `ab|abc` are triggered) and a
    character shared by two branches (so range-overlaps like `[a-c]|[b-d]` are
    triggered). Without these, the pump matches only one branch deterministically
    and a genuinely exponential loop is mis-measured as linear."""
    variants: List[str] = []

    def add(s: str) -> None:
        if s and s not in variants:
            variants.append(s)

    add(R.node_min_string(body))
    b = body
    while isinstance(b, (R.Group, R.AtomicGroup)):
        b = b.child
    if isinstance(b, R.Alternation):
        for br in b.branches:
            add(R.node_min_string(br))
        add(_overlap_char(b.branches))
    return variants[:4]


def loop_core_candidates(ast: R.Node) -> List[str]:
    """Derive pumpable cores DIRECTLY from loop structure, independent of the
    EOL/LIL/PML taxonomy. This lets the certifier catch shapes the taxonomy
    misses -- most importantly nested quantifiers like (a+)+ , which are not
    an overlapping alternation and not two *adjacent* loops, so patterns.py
    never flags them, yet they are the textbook exponential ReDoS."""
    cores: List[str] = []
    for node in _iter_nodes(ast):
        if isinstance(node, R.Quantifier) and _is_loop(node):
            body = node.child
            while isinstance(body, (R.Group, R.AtomicGroup)):
                body = body.child
            for core in _loop_core_variants(body):
                if core not in cores:
                    cores.append(core)
    return cores


def _min_lead_in(node: R.Node, cap: int = 512) -> str:
    """Shortest concrete string a node must match, HONORING quantifier minima
    and without mid-concat truncation -- unlike `node_min_string`, which caps
    length and repetitions for short pump units. Used to build the literal
    lead-in that reaches a vulnerable loop wrapped in mandatory context (e.g.
    the `newDate(` before `(-?\\d+)*`), so the pump actually enters the loop."""
    if isinstance(node, (R.Lit, R.AnyChar, R.CharClass, R.Anchor,
                         R.Lookaround, R.Backreference)):
        return R.node_min_string(node)
    if isinstance(node, (R.Group, R.AtomicGroup)):
        return _min_lead_in(node.child, cap)
    if isinstance(node, R.Quantifier):
        if node.max == 0 or node.min == 0:
            return ''
        return (_min_lead_in(node.child, cap) * node.min)[:cap]
    if isinstance(node, R.Concat):
        s = ''
        for p in node.parts:
            s += _min_lead_in(p, cap)
            if len(s) >= cap:
                return s[:cap]
        return s
    if isinstance(node, R.Alternation):
        cands = [_min_lead_in(b, cap) for b in node.branches]
        return min(cands, key=len) if cands else ''
    return ''


def loop_cores_with_context(ast: R.Node) -> List[tuple]:
    """Like `loop_core_candidates`, but each entry is (prefix, core): `prefix`
    is the mandatory literal lead-in that reaches the loop through preceding
    structure, so pumping enters the loop even when it is embedded in literal
    context. `prefix` is "" for a loop at the start of the pattern (recovering
    the previous behavior). Capped at `max_pairs` distinct (prefix, core) pairs
    so loop-heavy patterns cannot explode the certification cost."""
    out: List[tuple] = []
    seen = set()
    max_pairs = 8

    def walk(node: R.Node, prefix: str):
        if len(out) >= max_pairs:
            return
        if isinstance(node, R.Quantifier):
            if _is_loop(node):
                body = node.child
                while isinstance(body, (R.Group, R.AtomicGroup)):
                    body = body.child
                for core in _loop_core_variants(body):
                    key = (prefix, core)
                    if key not in seen:
                        seen.add(key)
                        out.append(key)
                        if len(out) >= max_pairs:
                            return
            walk(node.child, prefix)
            return
        if isinstance(node, R.Concat):
            acc = prefix
            for p in node.parts:
                walk(p, acc)
                acc = (acc + _min_lead_in(p))[:200]
            return
        if isinstance(node, R.Alternation):
            for b in node.branches:
                walk(b, prefix)
            return
        if isinstance(node, (R.Group, R.AtomicGroup)):
            walk(node.child, prefix)

    walk(ast, "")
    return out


def needs_deep_pump(ast: R.Node) -> bool:
    """Return True when the first pump schedule is likely too coarse.

    We reserve the second pass for shapes that are structurally suspicious:
    nested quantifiers, quantified alternations, or backreferences that sit
    inside a quantified context.
    """
    if find_counting_risks(ast):
        return True

    has_quant = False
    for node in _iter_nodes(ast):
        if isinstance(node, R.Quantifier):
            has_quant = True
            body = node.child
            while isinstance(body, (R.Group, R.AtomicGroup)):
                body = body.child
            if isinstance(body, (R.Alternation, R.Backreference)):
                return True
            if any(isinstance(n, R.Quantifier) for n in _iter_nodes(body)):
                return True
            if any(isinstance(n, R.Backreference) for n in _iter_nodes(body)):
                return True
        elif isinstance(node, R.Backreference) and has_quant:
            return True
    return False


# Suffix candidates that tend to force a trailing mismatch (so an anchored
# loop must exhaust its backtracking before failing). '' is included for the
# unanchored / already-failing cases.
_SUFFIX_POOL = ['', '\n', '!', '#', 'Z', '9', '~', '\x00']

# Pump schedule for the loop certifiers. It reaches large repetition counts so
# that even a MILD super-linear pattern (e.g. a quadratic with a small constant)
# exhausts the step budget -- which is the signal the early-exit relies on. A
# truly linear pattern simply does a little more (budget-bounded) work. Each
# pump is independently capped by the step budget, and pump_curve stops at the
# first exhaustion, so the worst case is one budget's worth of steps.
# Recursion-safe pump schedule. The hardened matcher no longer recurses per
# repetition, so the schedule can reach farther before it hits the length cap.
_LOOP_PUMPS = [2, 4, 8, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512,
               768, 1024]

# Hard bounds so no single regex can hang or overflow the certifier: cap the
# pumped input length (kept below the recursion limit; matching cost per step
# can also be O(len), e.g. lookbehind re-scans, so the step budget alone does
# not bound wall-time) and the number of pump curves per pattern (loop-heavy
# patterns otherwise multiply cores x suffixes). Pathological residual cases
# (e.g. lookbehind-heavy) are contained by a per-regex timeout at the
# orchestration layer.
_MAX_PUMP_LEN = 4096
_MAX_CURVES = 32
_DEEP_LOOP_PUMPS = [8, 16, 24, 32, 48, 64, 96, 128, 192, 256,
                    384, 512, 768, 1024, 1536, 2048, 3072, 4096]
_DEEP_MAX_PUMP_LEN = 8192
_DEEP_MAX_CURVES = 48
# Per-pattern cumulative step cap across ALL pump curves. The per-curve step
# budget bounds one curve; this bounds the whole certification so a pattern that
# stays just under budget on many cores/suffixes (e.g. a lazy/lookbehind regex
# that never exhausts and never early-exits) still terminates in bounded time --
# deterministically, independent of the orchestration-layer timeout.
_MAX_TOTAL_STEPS = 12_000_000


def certify_standalone(pattern: str, budget: int = 4_000_000,
                       dotall: bool = False, ignorecase: bool = False,
                       pumps: Optional[List[int]] = None,
                       max_len: Optional[int] = None,
                       max_curves: Optional[int] = None) -> "CertifyResult":
    """Taxonomy-independent certification: enumerate structural loop cores,
    pump each against a few forcing suffixes, and return the single most
    severe complexity certificate found. Catches nested-loop exponentials
    that the overlap taxonomy (and thus generator.py) never surfaces."""
    try:
        ast = R.parse(pattern, allow_backref=True)
    except (R.UnsupportedFeature, R.RegexSyntaxError) as e:
        return CertifyResult(pattern, None, [], error=str(e))

    counting = find_counting_risks(ast)
    cores = loop_cores_with_context(ast)
    pumps = _LOOP_PUMPS if pumps is None else pumps
    max_len = _MAX_PUMP_LEN if max_len is None else max_len
    max_curves = _MAX_CURVES if max_curves is None else max_curves
    best: Optional[ComplexityCertificate] = None
    best_prefix = best_core = best_suffix = ""
    done = False
    calls = 0
    total_steps = 0
    for prefix, core in cores:
        if done or calls >= max_curves or total_steps >= _MAX_TOTAL_STEPS:
            break
        suffixes = [s for s in _SUFFIX_POOL if s not in core] or ['']
        for suf in suffixes:
            if calls >= max_curves or total_steps >= _MAX_TOTAL_STEPS:
                break
            calls += 1
            try:
                curve = pump_curve(ast, prefix, core, suf, budget=budget,
                                   pumps=pumps, max_len=max_len,
                                   dotall=dotall, ignorecase=ignorecase)
            except UnsupportedForCertification:
                continue
            total_steps += sum(p.steps for p in curve)
            cert = classify(curve)
            if best is None or _severity(cert) > _severity(best):
                best, best_prefix, best_core, best_suffix = cert, prefix, core, suf
            # Stop once we have a definitive super-linear curve. Further cores
            # are very unlikely to improve the verdict, and spending the entire
            # budget on weaker candidates was starving recall on the CVE corpus.
            exhausted = bool(curve) and curve[-1].exceeded
            if cert.klass == "exponential" or (cert.klass == "polynomial" and exhausted):
                done = True
                break
    return CertifyResult(pattern, best, counting, prefix=best_prefix,
                         core=best_core, suffix=best_suffix)


def _severity(c: ComplexityCertificate) -> tuple:
    order = {'exponential': 3, 'polynomial': 2, 'linear': 1, 'inconclusive': 0}
    return (order.get(c.klass, 0), c.degree or 0.0, c.base or 0.0)


# Capped pump schedule + budget for the *study* path: fast enough to classify
# tens of thousands of regexes, still able to separate the complexity classes.
_QUICK_PUMPS = [4, 8, 16, 32, 64, 128, 256, 512]
_QUICK_BUDGET = 200_000


def quick_classify(ast: R.Node, budget: int = _QUICK_BUDGET,
                   dotall: bool = False, ignorecase: bool = False
                   ) -> Optional[ComplexityCertificate]:
    """Cheap complexity certificate for measurement studies: enumerate
    structural loop cores, pump each (capped) against a few forcing suffixes,
    and keep the most severe class. Returns None if there's no loop to pump."""
    cores = loop_cores_with_context(ast)
    best: Optional[ComplexityCertificate] = None
    done = False
    calls = 0
    total_steps = 0
    for prefix, core in cores:
        if done or calls >= _MAX_CURVES or total_steps >= _MAX_TOTAL_STEPS:
            break
        for suf in (s for s in ('', '\n', '!', 'Z', '9') if s not in core):
            if calls >= _MAX_CURVES or total_steps >= _MAX_TOTAL_STEPS:
                break
            calls += 1
            try:
                curve = pump_curve(ast, prefix, core, suf, budget=budget,
                                   pumps=_QUICK_PUMPS, max_len=_MAX_PUMP_LEN, dotall=dotall,
                                   ignorecase=ignorecase)
            except (UnsupportedForCertification, RecursionError):
                continue
            total_steps += sum(p.steps for p in curve)
            cert = classify(curve)
            if best is None or _severity(cert) > _severity(best):
                best = cert
            exhausted = bool(curve) and curve[-1].exceeded
            if cert.klass == "exponential" or (cert.klass == "polynomial" and exhausted):
                done = True
                break
    return best


@dataclass
class CertifyResult:
    pattern: str
    certificate: Optional[ComplexityCertificate]
    counting: List[CountingFinding]
    prefix: str = ""
    core: str = ""
    suffix: str = ""
    error: Optional[str] = None


def certify(pattern: str, prefix: str, core: str, suffix: str,
            budget: int = 2_000_000) -> CertifyResult:
    """Build a complexity certificate for `pattern` given an attack-string
    template (prefix, core, suffix) -- typically supplied by generator.py.
    `core` is the part we pump."""
    try:
        ast = R.parse(pattern, allow_backref=True)
    except (R.UnsupportedFeature, R.RegexSyntaxError) as e:
        return CertifyResult(pattern, None, [], prefix, core, suffix, error=str(e))

    counting = find_counting_risks(ast)

    if not core:
        return CertifyResult(pattern, None, counting, prefix, core, suffix,
                             error="no pumpable core supplied")
    try:
        curve = pump_curve(ast, prefix, core, suffix, budget=budget)
    except UnsupportedForCertification as e:
        return CertifyResult(pattern, None, counting, prefix, core, suffix,
                             error=f"unsupported for certification: {e}")
    cert = classify(curve)
    return CertifyResult(pattern, cert, counting, prefix, core, suffix)
