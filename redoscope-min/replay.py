#!/usr/bin/env python3
"""Replay the ReDoScope certifier on one pattern or on the benchmark.

The package next to this script (`redoscope/`) is the certifier exactly as it produced the paper's verdicts:
the eight modules of the verdict path, copied unmodified (see CHECKSUMS). Crawling, source extraction, repair
and the CLI are left out. Python 3.9+, standard library only, Linux or macOS (dynamic validation forks).

One pattern:

    python3 replay.py --regex '^(a+)+$'
    python3 replay.py --regex '\\s*,\\s*$' --flags i --validate

The benchmark (every row of data/benchmark/verdicts.jsonl.gz, or a fixed sample of it):

    python3 replay.py --benchmark ../data/benchmark/verdicts.jsonl.gz                # 200 regexes
    python3 replay.py --benchmark ../data/benchmark/verdicts.jsonl.gz --sample 1000  # up to 1000
    python3 replay.py --benchmark ../data/benchmark/verdicts.jsonl.gz --all --out replayed.jsonl.gz
    python3 ../verify.py --verdicts replayed.jsonl.gz        # rescore Table 6 from the replay

What is replayed exactly and what is not:

  * The growth class, the fitted degree and the candidate flag come from the deterministic step counter. They do
    not depend on the machine, the load or the clock, so a replay must reproduce them bit for bit.
  * The native verdict counts every exponential certificate directly. Polynomial and backreference findings
    count only after they slow down CPython's `re` on a real input (`--validate`, 1.75 s timeout, 250,000
    repetitions, the paper's setting). That step is timed, so its outcome can differ on a slower or busier host.
    Use few workers with `--validate`.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import gzip
import json
import multiprocessing as mp
import os
import random
import re
import sys
import time
import warnings

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
# CPython warns about a few benchmark regexes ("Possible nested set"); the warning does not affect matching.
warnings.filterwarnings("ignore", category=FutureWarning)
from redoscope import engine as E      # noqa: E402

# The benchmark run's settings (comparison harness, September 2026).
BUDGET = 2_000_000
VALIDATION = dict(validation_threshold=0.5, validation_max_repeats=250_000, validation_timeout=1.75)
FLAGS = {"i": re.IGNORECASE, "s": re.DOTALL, "m": re.MULTILINE, "x": re.VERBOSE, "a": re.ASCII}
SUPER_LINEAR = ("polynomial", "exponential")


def flags_int(s: str) -> int:
    v = 0
    for ch in s or "":
        v |= FLAGS.get(ch, 0)
    return v


def certify(pattern: str, flags: str, validate: bool) -> dict:
    """One verdict in the schema of verdicts.jsonl.gz (the `redoscope` field)."""
    try:
        res = E.certify_pattern(pattern, budget=BUDGET, flags=flags_int(flags),
                                validate_candidates=validate, **VALIDATION)
    except Exception as e:  # noqa: BLE001  (the benchmark run scored a crash as "error")
        return {"klass": "error", "degree": None, "vulnerable": False, "candidate": False,
                "risk_tier": "error", "backref_tier": "none", "backref_heuristic": False, "_error": str(e)[:80]}
    c = res.certificate
    klass = c.klass if c is not None else "none"
    return {
        "klass": klass,
        "degree": c.degree if c is not None else None,
        "base": c.base if c is not None else None,
        "curve": [[p.n, p.length, p.steps, p.exceeded] for p in c.curve] if c is not None else [],
        # Without --validate only the exponential part of the native verdict is known.
        "vulnerable": (res.risk_tier in ("confirmed", "confirmed_static", "validated")
                       or res.backref_tier == "validated"),
        "candidate": E.T.is_candidate(klass, res.risk_tier, res.risk_confidence, res.backref_tier),
        "risk_tier": res.risk_tier,
        "backref_tier": res.backref_tier,
        "backref_heuristic": any(e.get("kind") == "backref_heuristic" for e in (res.evidence or [])),
        "validated_run": validate,
    }


def _job(arg):
    i, pattern, flags, validate = arg
    t = time.perf_counter()
    v = certify(pattern, flags, validate)
    v["_seconds"] = round(time.perf_counter() - t, 3)
    return i, v


# ---------------------------------------------------------------- one pattern
def show(pattern: str, flags: str, validate: bool) -> None:
    v = certify(pattern, flags, validate)
    print(f"pattern     {pattern!r}  flags={flags or '-'}")
    if v["klass"] == "error":
        print(f"error       {v['_error']}")
        return
    print(f"class       {v['klass']}"
          + (f"  degree {v['degree']:.3f}" if v["klass"] in ("linear", "polynomial") and v["degree"] else "")
          + (f"  base {v['base']:.3f} per char" if v["klass"] == "exponential" and v["base"] else ""))
    if v["curve"]:
        print("curve       pumps  length      steps")
        for n, length, steps, exceeded in v["curve"]:
            print(f"            {n:5d} {length:7d} {steps:10,d}" + ("  (budget reached)" if exceeded else ""))
    print(f"candidate   {v['candidate']}")
    print(f"labels      risk={v['risk_tier']}  backref={v['backref_tier']}")
    if validate:
        print(f"native      {v['vulnerable']}  (after dynamic validation on this host)")
    elif v["klass"] == "exponential":
        print("native      True  (exponential certificates count without validation)")
    elif v["klass"] == "polynomial" or v["backref_tier"] != "none":
        print("native      run with --validate (polynomial and backreference findings need it)")
    else:
        print("native      False")


# ---------------------------------------------------------------- benchmark
def load(path):
    with gzip.open(path, "rt", encoding="utf-8") as f:
        return [json.loads(l) for l in f]


MAX_SAMPLE = 1000      # the fixed pool every --sample is drawn from


def _stratified(rows, idxs, n, seed=0):
    """Equal shares per shipped class, then the rest at random; deterministic for a given seed."""
    rng = random.Random(seed)
    by = {}
    for i in idxs:
        by.setdefault(rows[i]["redoscope"]["klass"], []).append(i)
    pick = []
    per = max(1, n // len(by))
    for k in sorted(by):
        idx = by[k][:]
        rng.shuffle(idx)
        pick += idx[:per]
    chosen = set(pick)
    rest = [i for i in idxs if i not in chosen]
    rng.shuffle(rest)
    return sorted((pick + rest[:max(0, n - len(pick))])[:n])


def sample(rows, n):
    """A fixed sample of n regexes covering every shipped class. Every n is drawn from the same pool of
    MAX_SAMPLE regexes, so a smaller sample is always a subset of a larger one."""
    pool = _stratified(rows, range(len(rows)), MAX_SAMPLE)
    return pool if n >= MAX_SAMPLE else _stratified(rows, pool, n)


def same_degree(a, b):
    if a is None or b is None:
        return a is b
    return a == b or abs(a - b) <= 1e-9 * max(1.0, abs(a))


def replay(path, idx, validate, workers, out):
    rows = load(path)
    idx = list(range(len(rows))) if idx is None else idx
    print(f"replaying {len(idx):,} of {len(rows):,} regexes, {workers} worker(s), "
          f"validation {'on' if validate else 'off'}")
    got, t0 = {}, time.time()
    ctx = mp.get_context("fork")
    with cf.ProcessPoolExecutor(max_workers=workers, mp_context=ctx) as ex:
        for k, (i, v) in enumerate(ex.map(_job, [(i, rows[i]["pattern"], rows[i]["flags"], validate)
                                               for i in idx], chunksize=4), 1):
            got[i] = v
            if k % 500 == 0 or k == len(idx):
                print(f"  {k:,}/{len(idx):,}  {time.time() - t0:,.0f} s", flush=True)

    fields = [("class", lambda s, r: s["klass"] == r["klass"]),
              ("degree", lambda s, r: same_degree(s.get("degree"), r.get("degree"))),
              ("candidate flag", lambda s, r: s["candidate"] == r["candidate"])]
    if validate:
        fields += [("native verdict", lambda s, r: s["vulnerable"] == r["vulnerable"]),
                   ("backreference label", lambda s, r: s["backref_tier"] == r["backref_tier"])]
    else:   # exponentials count without validation, so their native verdict is deterministic too
        fields += [("native verdict (exponentials)",
                    lambda s, r: r["klass"] != "exponential" or s["vulnerable"] == r["vulnerable"])]
    print("\nfield                           match    differ")
    diffs = []
    for name, eq in fields:
        bad = [i for i in idx if not eq(rows[i]["redoscope"], got[i])]
        diffs += [(name, i) for i in bad]
        print(f"{name:30s} {len(idx) - len(bad):7,d} {len(bad):9,d}")
    for name, i in diffs[:20]:
        s, r = rows[i]["redoscope"], got[i]
        print(f"  {name}: {rows[i]['pattern'][:60]!r}  shipped {s['klass']}/{s.get('degree')}/"
              f"{s['vulnerable']}  replay {r['klass']}/{r.get('degree')}/{r['vulnerable']}")
    secs = sorted(v["_seconds"] for v in got.values())
    print(f"\nper-regex time: median {secs[len(secs) // 2]:.2f} s, max {secs[-1]:.1f} s")

    if out:
        with gzip.open(out, "wt", encoding="utf-8") as f:
            for i in idx:
                v = {k: x for k, x in got[i].items() if not k.startswith("_") and k != "curve"}
                f.write(json.dumps({**{k: rows[i][k] for k in ("pattern", "flags", "source", "gt")},
                                    "redoscope": v}, separators=(",", ":")) + "\n")
        print(f"wrote {out} ({len(idx):,} rows); rescore with: python3 ../verify.py --verdicts {out}")
    det = [n for n, _ in fields if n in ("class", "degree", "candidate flag")]
    return 1 if any(n in det for n, _ in diffs) else 0


# ---------------------------------------------------------------- CVE corpus
ORDER = {"none": 0, "linear": 1, "counting": 1, "polynomial": 2, "exponential": 3}


def _cve_job(arg):
    pattern, flags, validate = arg
    try:
        res = E.certify_pattern(pattern, budget=BUDGET, flags=flags_int(flags),
                                validate_candidates=validate, **VALIDATION)
    except Exception:  # noqa: BLE001
        return (pattern, flags), ("error", False, False)
    klass = res.certificate.klass if res.certificate else "none"
    native = res.risk_tier in ("confirmed", "confirmed_static", "validated") or res.backref_tier == "validated"
    # The CVE section's candidate output is broader than the benchmark's: it also counts structural-fallback
    # labels and backreference evidence, because a CVE regex is known to be vulnerable.
    candidate = (klass in SUPER_LINEAR
                 or res.risk_tier in ("candidate", "confirmed", "confirmed_static", "validated")
                 or res.backref_tier in ("evidence", "candidate", "validated"))
    return (pattern, flags), (klass, candidate, native)


def _parses(pattern):
    try:
        E.R.parse(pattern, allow_backref=True)
        return True
    except Exception:  # noqa: BLE001
        return False


def replay_cve(path, validate, workers):
    allrows = load(path)
    rows = [r for r in allrows if _parses(r["regex"])]         # the CVE run scored the regexes the parser reads
    fixed = [r for r in rows if r.get("fixed_regex") and _parses(r["fixed_regex"])]
    todo = sorted({(r["regex"], r.get("flags") or "") for r in rows}
                  | {(r["fixed_regex"], r.get("fixed_flags") or "") for r in fixed})
    if len(rows) < len(allrows):
        print(f"{len(allrows) - len(rows)} of {len(allrows)} corpus regexes do not parse and are left out, as in the paper")
    print(f"replaying {len(rows)} CVE regexes and {len(fixed)} patched versions "
          f"({len(todo)} distinct), validation {'on' if validate else 'off'}")
    with cf.ProcessPoolExecutor(max_workers=workers, mp_context=mp.get_context("fork")) as ex:
        V = dict(ex.map(_cve_job, [(p, f, validate) for p, f in todo]))
    vul = [V[(r["regex"], r.get("flags") or "")] for r in rows]
    fix = [(V[(r["regex"], r.get("flags") or "")], V[(r["fixed_regex"], r.get("fixed_flags") or "")]) for r in fixed]
    cves = {r["cve"] for r in rows}
    covered = {r["cve"] for r, v in zip(rows, vul) if v[1]}
    out = {"n_regex": len(rows), "n_cve": len(cves), "det_candidate": sum(v[1] for v in vul),
           "cves_flagged": len(covered), "fixed_n": len(fixed),
           "fixed_flagged_candidate": sum(f[1] for _, f in fix),
           "fixed_reduced": sum(ORDER.get(f[0], 0) < ORDER.get(v[0], 0) for v, f in fix)}
    if validate:
        out["det_native"] = sum(v[2] for v in vul)
        out["fixed_flagged_native"] = sum(f[2] for _, f in fix)
    shipped = json.load(open(os.path.join(os.path.dirname(os.path.abspath(path)), "cve_validation.json")))
    print("\nfield                      replay  shipped")
    bad = 0
    for k, v in out.items():
        bad += v != shipped.get(k)
        print(f"{k:26s} {v:6d}  {shipped.get(k):7d}" + ("" if v == shipped.get(k) else "   DIFF"))
    if not validate:
        print("det_native / fixed_flagged_native need --validate (timed)")
    return 1 if bad else 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--regex", help="certify one pattern")
    g.add_argument("--benchmark", help="path to data/benchmark/verdicts.jsonl.gz")
    g.add_argument("--cve", help="path to data/cve/corpus.jsonl.gz (recomputes the CVE table)")
    ap.add_argument("--flags", default="", help="compile flags for --regex, from i, s, m, x")
    ap.add_argument("--validate", action="store_true", help="run dynamic validation (timed, host-dependent)")
    ap.add_argument("--sample", type=int, default=200,
                    help=f"benchmark: fixed sample size, 1 to {MAX_SAMPLE} (default 200); smaller samples are subsets of larger ones")
    ap.add_argument("--all", action="store_true", help="benchmark: replay every row")
    ap.add_argument("--workers", type=int, default=max(1, (os.cpu_count() or 2) - 1))
    ap.add_argument("--out", help="benchmark: write the replayed verdicts here (.jsonl.gz)")
    a = ap.parse_args()
    if a.regex is not None:
        show(a.regex, a.flags, a.validate)
        return 0
    if a.cve:
        return replay_cve(a.cve, a.validate, a.workers)
    if not a.all and not 1 <= a.sample <= MAX_SAMPLE:
        ap.error(f"--sample must be between 1 and {MAX_SAMPLE} (use --all for every regex)")
    rows = load(a.benchmark)
    idx = None if a.all else sample(rows, a.sample)
    return replay(a.benchmark, idx, a.validate, a.workers, a.out)


if __name__ == "__main__":
    sys.exit(main())
