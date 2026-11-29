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

The CVE corpus and repair synthesis (repair needs Python 3.11+, for atomic groups in CPython re):

    python3 replay.py --cve ../data/cve/corpus.jsonl.gz
    python3 replay.py --repair ../data/crawl/repair_eval.jsonl.gz                 # 200 findings
    python3 replay.py --repair ../data/crawl/repair_eval.jsonl.gz --all           # every finding: Figure 5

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


def _bench_class(r):
    return r["redoscope"]["klass"]


def _stratified(rows, idxs, n, seed=0, key=_bench_class):
    """Equal shares per shipped class, then the rest at random; deterministic for a given seed."""
    rng = random.Random(seed)
    by = {}
    for i in idxs:
        by.setdefault(key(rows[i]), []).append(i)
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


def sample(rows, n, key=_bench_class):
    """A fixed sample of n regexes covering every shipped class. Every n is drawn from the same pool of
    MAX_SAMPLE regexes, so a smaller sample is always a subset of a larger one."""
    pool = _stratified(rows, range(len(rows)), MAX_SAMPLE, key=key)
    return pool if n >= MAX_SAMPLE else _stratified(rows, pool, n, key=key)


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


# ---------------------------------------------------------------- repair synthesis (Figure 5)
REPAIR_BUDGET = 1_000_000          # the repair run's settings (repair evaluation, September 2026)
REPAIR_MAX_SAMPLES = 500
REPAIR_FIELDS = ("parsed", "orig_class", "has_target", "n_rewrites", "n_improved", "n_kept",
                 "n_improved_not_equiv", "best_repaired_class")


def repair_row(pattern):
    """The repair funnel for one pattern: wrap each ambiguous quantified body in an atomic group, re-certify,
    and keep a rewrite only if it lowers the class or degree and is sample-equivalent to the original."""
    from redoscope import repair as H
    try:
        ast = E.R.parse(pattern)
    except (E.R.RegexSyntaxError, E.R.UnsupportedFeature):
        return {"parsed": False}
    klass = lambda c: c.klass if c is not None else "none"
    original = E.certify_pattern(pattern, budget=REPAIR_BUDGET).certificate
    targets = H._repair_targets(ast)
    rec = {"parsed": True, "orig_class": klass(original), "has_target": bool(targets), "n_rewrites": 0,
           "n_improved": 0, "n_kept": 0, "n_improved_not_equiv": 0, "best_repaired_class": None}
    seen, best = {pattern}, (0, 0.0, 0.0)
    for idx, _ in targets:
        patched = H._wrap_quantifier_child(ast, idx)
        if patched is None:
            continue
        patched_pattern = H.render(patched)
        if patched_pattern in seen:
            continue
        seen.add(patched_pattern)
        try:
            repaired = E.certify_pattern(patched_pattern, budget=REPAIR_BUDGET).certificate
            eq, _ = H.sample_equivalent(pattern, patched_pattern, max_samples=REPAIR_MAX_SAMPLES)
        except Exception:  # noqa: BLE001
            continue
        rec["n_rewrites"] += 1
        score = H._improvement_score(original, repaired)
        if score > (0, 0.0, 0.0):
            rec["n_improved"] += 1
            if not eq:
                rec["n_improved_not_equiv"] += 1
            else:
                rec["n_kept"] += 1
                if score > best:
                    best, rec["best_repaired_class"] = score, klass(repaired)
    return rec


def _repair_job(arg):
    i, pattern = arg
    try:
        return i, repair_row(pattern)
    except Exception as e:  # noqa: BLE001
        return i, {"parsed": False, "_error": str(e)[:80]}


def _robust_map(fn, args, workers):
    """Process-pool map that survives a worker crash (a pathological pattern can overflow the C stack):
    after a crash, the remaining items run one per process and a crashing item is reported, not fatal."""
    ctx, out = mp.get_context("fork"), {}
    try:
        with cf.ProcessPoolExecutor(max_workers=workers, mp_context=ctx) as ex:
            for k, (i, v) in enumerate(ex.map(fn, args, chunksize=2), 1):
                out[i] = v
                if k % 200 == 0:
                    print(f"  {k:,}/{len(args):,}", flush=True)
    except cf.process.BrokenProcessPool:
        for a in args:
            if a[0] in out:
                continue
            try:
                with cf.ProcessPoolExecutor(max_workers=1, mp_context=ctx) as ex:
                    out[a[0]] = ex.submit(fn, a).result()[1]
            except cf.process.BrokenProcessPool:
                out[a[0]] = {"parsed": False, "_error": "worker crashed"}
    return out


def replay_repair(path, n, workers):
    if not H_ATOMIC():
        sys.exit("repair replay needs Python 3.11 or newer (atomic groups in CPython re)")
    rows = load(path)
    # Rows that parse but were scored "not parsed" hit the original run's per-host time limit (or crashed).
    # They keep that score, as in the paper; the replay reports how many there are.
    def parses(pattern):                      # the repair run's parser call (no backreferences)
        try:
            E.R.parse(pattern)
            return True
        except Exception:  # noqa: BLE001
            return False
    timed_out = {i for i, r in enumerate(rows) if not r["parsed"] and parses(r["pattern"])}
    runnable = [i for i in range(len(rows)) if i not in timed_out]
    if n is None:
        todo = runnable
    else:          # sample among the rows the replay runs, stratified by the shipped original class
        sub = [rows[i] for i in runnable]
        todo = [runnable[j] for j in sample(sub, n, key=lambda r: r.get("orig_class") or "unparsed")]
    print(f"replaying repair on {len(todo):,} of {len(rows):,} super-linear findings, {workers} worker(s)")
    if n is None and timed_out:
        print(f"{len(timed_out)} findings hit the original run's per-regex time limit and keep its score "
              "(not re-parsed), as in the paper")
    t0 = time.time()
    got = _robust_map(_repair_job, [(i, rows[i]["pattern"]) for i in todo], workers)
    print(f"  done in {time.time() - t0:,.0f} s")
    bad = [i for i in todo if any(got[i].get(k) != rows[i].get(k) for k in REPAIR_FIELDS if got[i].get("parsed")
                                  or k == "parsed")]
    print(f"\nall repair fields identical to the shipped results: {len(todo) - len(bad):,} / {len(todo):,}")
    for i in bad[:10]:
        print(f"  {rows[i]['pattern'][:60]!r}: shipped {[rows[i].get(k) for k in REPAIR_FIELDS]}, "
              f"replay {[got[i].get(k) for k in REPAIR_FIELDS]}")
    if n is None:      # the whole population: recompute Figure 5
        R = [dict(rows[i], **got[i]) if i in got else rows[i] for i in range(len(rows))]
        parsed = [r for r in R if r["parsed"]]
        tgt = [r for r in parsed if r["has_target"]]
        kept = [r for r in tgt if r["n_kept"] > 0]
        lin = [r for r in kept if r["best_repaired_class"] == "linear"]
        guard = [r for r in tgt if r["n_improved_not_equiv"] > 0]
        print("\nFigure 5 (repair funnel), recomputed:")
        print(f"  super-linear findings                 {len(R):,}")
        print(f"  re-parsed for rewriting               {len(parsed):,}")
        print(f"  atomic-group target                   {len(tgt):,}")
        print(f"  certified, sample-equivalent repair   {len(kept):,}")
        print(f"  linear after repair / still super-lin. {len(lin):,} / {len(kept) - len(lin):,}")
        print(f"  exponential->linear / polynomial->lin. {sum(r['orig_class'] == 'exponential' for r in lin)} / "
              f"{sum(r['orig_class'] == 'polynomial' for r in lin)}")
        print(f"  rewrites rejected by the guardrail    {sum(r['n_improved_not_equiv'] for r in guard)} "
              f"(in {len(guard)} regexes)")
    return 1 if bad else 0


def H_ATOMIC():
    from redoscope import repair as H
    return H.atomic_groups_supported()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--regex", help="certify one pattern")
    g.add_argument("--benchmark", help="path to data/benchmark/verdicts.jsonl.gz")
    g.add_argument("--cve", help="path to data/cve/corpus.jsonl.gz (recomputes the CVE table)")
    g.add_argument("--repair", help="path to data/crawl/repair_eval.jsonl.gz (replays repair synthesis; "
                                    "with --all, recomputes Figure 5)")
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
    if a.repair:
        if not a.all and not 1 <= a.sample <= MAX_SAMPLE:
            ap.error(f"--sample must be between 1 and {MAX_SAMPLE} (use --all for every regex)")
        return replay_repair(a.repair, None if a.all else a.sample, a.workers)
    if not a.all and not 1 <= a.sample <= MAX_SAMPLE:
        ap.error(f"--sample must be between 1 and {MAX_SAMPLE} (use --all for every regex)")
    rows = load(a.benchmark)
    idx = None if a.all else sample(rows, a.sample)
    return replay(a.benchmark, idx, a.validate, a.workers, a.out)


if __name__ == "__main__":
    sys.exit(main())
