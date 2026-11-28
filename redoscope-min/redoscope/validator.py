"""
validator.py
============
Empirically validates a generated attack-string *template* against the
live `re` engine (this is the ground truth -- matching cost analysis is a
heuristic, per PUFFERDOS's Heuristic 3.1, so we always confirm with a
real timed match, the same way PUFFERDOS's RQ1 methodology does: Sec 5.2,
"we ... determined the minimum attack string length required to push the
regex match time beyond a specified threshold").

Because CPython's `re` engine has no built-in timeout (SoK Table 5:
"Python (CPython) -- [no defense] -- Not Safe"), a hung match can only be
stopped by killing the process running it. We isolate each match attempt
in its own subprocess and hard-kill it if it exceeds the timeout.

Thresholds follow the SoK paper's observation (Sec 3.3) that prior work
uses inconsistent slowdown thresholds (1s, 5s, 10s, instruction counts,
...). We default to 0.1s / 1s / 10s, matching PUFFERDOS's own thresholds
(Sec 5.2, "three human-perceptual limits for instantaneous, uninterrupted,
and sustained response times", citing Nielsen 1994).
"""
from __future__ import annotations
import multiprocessing as mp
import re
import time
from dataclasses import dataclass
from typing import Optional


def _match_worker(pattern: str, text: str, mode: str, q, flags: int = 0):
    try:
        compiled = re.compile(pattern, flags)
        t0 = time.perf_counter()
        if mode == "fullmatch":
            m = compiled.fullmatch(text)
            matched = bool(m)
        elif mode == "match":
            m = compiled.match(text)
            matched = bool(m)
        elif mode == "search":
            m = compiled.search(text)
            matched = bool(m)
        elif mode == "findall":
            matched = bool(compiled.findall(text))
        elif mode == "finditer":
            matched = bool(list(compiled.finditer(text)))
        elif mode == "split":
            compiled.split(text)
            matched = True
        elif mode in ("sub", "subn"):
            if mode == "sub":
                compiled.sub("", text)
            else:
                compiled.subn("", text)
            matched = True
        else:
            raise ValueError(f"unsupported match mode: {mode}")
        elapsed = time.perf_counter() - t0
        q.put((elapsed, matched, None))
    except Exception as e:  # noqa: BLE001
        q.put((None, None, str(e)))


def timed_match(pattern: str, text: str, timeout: float,
                mode: str = "fullmatch", flags: int = 0) -> "MatchResult":
    """Run the requested regex operation in an isolated process with a hard
    wall-clock timeout. Returns a MatchResult; if the process is killed,
    `hit_timeout=True` and `elapsed` reports the timeout value (a lower
    bound on true cost)."""
    ctx = mp.get_context("fork")
    q = ctx.Queue()
    p = ctx.Process(target=_match_worker, args=(pattern, text, mode, q, flags))
    p.start()
    p.join(timeout)
    if p.is_alive():
        p.terminate()
        p.join()
        return MatchResult(elapsed=timeout, hit_timeout=True, matched=None, error=None)
    try:
        elapsed, matched, error = q.get_nowait()
    except Exception:
        return MatchResult(elapsed=timeout, hit_timeout=True, matched=None, error="no result")
    if error:
        return MatchResult(elapsed=0.0, hit_timeout=False, matched=None, error=error)
    return MatchResult(elapsed=elapsed, hit_timeout=False, matched=matched, error=None)


@dataclass
class MatchResult:
    elapsed: float
    hit_timeout: bool
    matched: Optional[bool]
    error: Optional[str]


@dataclass
class ValidationResult:
    pattern: str
    template_prefix: str
    template_unit: str
    template_suffix: str
    threshold: float
    match_mode: str
    achieved: bool
    repeats: int
    length: int
    elapsed: float
    attack_string: str
    history: list


def render(prefix: str, unit: str, repeats: int, suffix: str) -> str:
    return prefix + (unit * repeats) + suffix


def find_minimal_length(prefix: str, unit: str, suffix: str, threshold: float,
                         pattern: str, max_repeats: int = 200_000,
                         hard_timeout: float = 5.0,
                         match_mode: str = "fullmatch",
                         flags: int = 0) -> ValidationResult:
    """Adaptive search (exponential probe + binary search) for the
    smallest repeat-count `q` such that matching time >= `threshold`,
    mirroring PUFFERDOS's RQ1 procedure of finding "the minimum attack
    string length required to push the regex match time beyond a
    specified threshold" (Sec 5.2)."""
    history = []
    q = 1
    last_good = None
    last_good_elapsed = 0.0
    found = False

    while q <= max_repeats:
        text = render(prefix, unit, q, suffix)
        res = timed_match(pattern, text, hard_timeout, mode=match_mode, flags=flags)
        history.append((q, len(text), res.elapsed, res.hit_timeout))
        if res.hit_timeout or res.elapsed >= threshold:
            found = True
            break
        last_good = q
        last_good_elapsed = res.elapsed
        q *= 2

    if not found:
        # never crossed the threshold within max_repeats
        text = render(prefix, unit, last_good or 1, suffix)
        return ValidationResult(
            pattern=pattern, template_prefix=prefix, template_unit=unit,
            template_suffix=suffix, threshold=threshold, match_mode=match_mode,
            achieved=False,
            repeats=last_good or 1, length=len(text), elapsed=last_good_elapsed,
            attack_string=text, history=history,
        )

    lo = last_good or 0
    hi = q
    # binary search between last known-good `lo` and crossing `hi`
    while hi - lo > 1:
        mid = (lo + hi) // 2
        text = render(prefix, unit, mid, suffix)
        res = timed_match(pattern, text, hard_timeout, mode=match_mode, flags=flags)
        history.append((mid, len(text), res.elapsed, res.hit_timeout))
        if res.hit_timeout or res.elapsed >= threshold:
            hi = mid
        else:
            lo = mid

    final_text = render(prefix, unit, hi, suffix)
    final_res = timed_match(pattern, final_text, hard_timeout, mode=match_mode, flags=flags)
    return ValidationResult(
        pattern=pattern, template_prefix=prefix, template_unit=unit,
        template_suffix=suffix, threshold=threshold, match_mode=match_mode,
        achieved=True,
        repeats=hi, length=len(final_text), elapsed=final_res.elapsed,
        attack_string=final_text, history=history,
    )


def render_multi(prefix: str, units: list, repeats: int, suffix: str) -> str:
    return prefix + "".join(u * repeats for u in units) + suffix


def find_minimal_length_multi(prefix: str, units: list, suffix: str, threshold: float,
                               pattern: str, max_repeats: int = 200_000,
                               hard_timeout: float = 5.0,
                               match_mode: str = "fullmatch",
                               flags: int = 0) -> ValidationResult:
    """Same adaptive search as find_minimal_length, but for a multi-span
    LIL attack string where each span's unit is repeated `q` times
    independently and the spans are concatenated (Lemma 3.4: separated
    stop points)."""
    history = []
    q = 1
    last_good = None
    last_good_elapsed = 0.0
    found = False

    while q <= max_repeats:
        text = render_multi(prefix, units, q, suffix)
        res = timed_match(pattern, text, hard_timeout, mode=match_mode, flags=flags)
        history.append((q, len(text), res.elapsed, res.hit_timeout))
        if res.hit_timeout or res.elapsed >= threshold:
            found = True
            break
        last_good = q
        last_good_elapsed = res.elapsed
        q *= 2

    unit_repr = " + ".join(units)
    if not found:
        text = render_multi(prefix, units, last_good or 1, suffix)
        return ValidationResult(
            pattern=pattern, template_prefix=prefix, template_unit=unit_repr,
            template_suffix=suffix, threshold=threshold, match_mode=match_mode,
            achieved=False,
            repeats=last_good or 1, length=len(text), elapsed=last_good_elapsed,
            attack_string=text, history=history,
        )

    lo = last_good or 0
    hi = q
    while hi - lo > 1:
        mid = (lo + hi) // 2
        text = render_multi(prefix, units, mid, suffix)
        res = timed_match(pattern, text, hard_timeout, mode=match_mode, flags=flags)
        history.append((mid, len(text), res.elapsed, res.hit_timeout))
        if res.hit_timeout or res.elapsed >= threshold:
            hi = mid
        else:
            lo = mid

    final_text = render_multi(prefix, units, hi, suffix)
    final_res = timed_match(pattern, final_text, hard_timeout, mode=match_mode, flags=flags)
    return ValidationResult(
        pattern=pattern, template_prefix=prefix, template_unit=unit_repr,
        template_suffix=suffix, threshold=threshold, match_mode=match_mode,
        achieved=True,
        repeats=hi, length=len(final_text), elapsed=final_res.elapsed,
        attack_string=final_text, history=history,
    )
