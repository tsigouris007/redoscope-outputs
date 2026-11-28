#!/usr/bin/env python3
"""ReDoScope artifact: recompute every checked number of the paper from the shipped results and compare it with
the paper.

    python3 verify.py                                   # a few seconds, Python >= 3.9, standard library only
    python3 verify.py --verdicts replayed.jsonl.gz      # rescore ReDoScope from a replay (redoscope-min/replay.py)

1. Reads the raw results in data/ (benchmark verdicts of every tool and of the oracle, LLM-judge telemetry,
   per-package crawl results of both extraction front-ends, the step-budget, repair and CVE runs).
2. Computes every table, figure and in-text number of the paper (one function per paper element below).
3. Writes results.json (same keys as paper_numbers.json) and prints one line per paper element; any number that
   differs from paper_numbers.json is printed with both values. Exit code 0 when everything matches.

With --verdicts, ReDoScope's benchmark verdicts are replaced by the replayed ones. A replay of every regex is
checked against the paper like the shipped verdicts; a replay of a sample is compared with the shipped verdicts of
the same rows instead, since a sample cannot reproduce corpus-wide numbers.

Conventions used throughout (see README.md):
  coverage   a tool's verdict counts only if its class is not a non-verdict (unknown, error, abstain, incompatible);
             P/R/F1 are computed over the answered rows, naive-F1 scores a non-verdict as "not vulnerable".
  corpus     the 12,417 benchmark regexes that compile on at least one oracle engine.
  distinct   a regex is a (pattern, flags) pair, deduplicated within an ecosystem.
"""
import argparse, collections, gzip, json, os, statistics, sys

ROOT = os.path.dirname(os.path.abspath(__file__))
P = lambda *a: os.path.join(ROOT, *a)
NON_VERDICT = ("unknown", "error", "abstain", "incompatible", None)
SUPER = ("polynomial", "exponential")
TOOLS = ("redoscope", "regexploit", "rengar", "redoshunter", "rxxr2")
CANDIDATE_FIELD = {"redoscope": "candidate", "redoshunter": "detected"}
LLMS = (("google/gemma-4-31b-it", "gemma-4-31b-it"), ("qwen/qwen3.8-flash", "qwen3.8-flash"),
        ("openai/gpt-5.6-sol", "gpt-5.6-sol"))
ECOS = (("pypi", "PyPI"), ("npm", "npm"), ("java", "Maven"), ("go", "Go"), ("rust", "crates"), ("ruby", "Ruby"),
        ("php", "Packagist"))
OVERRIDE = None          # {(pattern, flags): redoscope verdict} from --verdicts


def jl(*a):
    with gzip.open(P("data", *a), "rt", encoding="utf-8") as f:
        return [json.loads(l) for l in f]


def J(*a):
    return json.load(open(P("data", *a), encoding="utf-8"))


def thou(n): return f"{n:,}"
def f2(x): return f"{x:.2f}"
def f3(x): return f"{x:.3f}"
def pct(x, d=1): return f"{100 * x:.{d}f}"
def signed(x, d=None): return ("0" if x == 0 else f"{x:+,}") if d is None else ("0" if round(x, d) == 0 else f"{x:+.{d}f}")


def prf(tp, fp, fn):
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    return p, r, (2 * p * r / (p + r) if p + r else 0.0)


def confusion(pairs):
    tp = fp = fn = tn = 0
    for g, pred in pairs:
        tp += g and pred; fp += (not g) and pred; fn += g and not pred; tn += (not g) and not pred
    return tp, fp, fn, tn


# ============================================================================ benchmark
_BENCH = None


def bench():
    """Compiled benchmark rows (the 12,417 regexes) plus the load count; ReDoScope replaced under --verdicts."""
    global _BENCH
    if _BENCH is None:
        rows = jl("benchmark", "verdicts.jsonl.gz")
        if OVERRIDE is not None:
            for r in rows:
                r["redoscope"] = OVERRIDE[(r["pattern"], r["flags"])]
        _BENCH = (len(rows), [r for r in rows if r["gt"]["compiled"]])
    return _BENCH


def answered(v): return v.get("klass") not in NON_VERDICT


def tool_block(rows, tool, field):
    pairs = [(r["gt"]["vulnerable"], r[tool]) for r in rows]
    ans = [(g, bool(v.get(field, v.get("vulnerable")))) for g, v in pairs if answered(v)]
    tp, fp, fn, tn = confusion(ans)
    p, r, f = prf(tp, fp, fn)
    naive = prf(*confusion([(g, answered(v) and bool(v.get(field, v.get("vulnerable")))) for g, v in pairs])[:3])[2]
    return dict(cov=len(ans) / len(pairs), tp=tp, fp=fp, fn=fn, tn=tn, p=p, r=r, f1=f, naive=naive)


def fmt_block(b):
    return {"TP": thou(b["tp"]), "FP": thou(b["fp"]), "FN": thou(b["fn"]), "TN": thou(b["tn"]),
            "Prec.": f3(b["p"]), "Rec.": f3(b["r"]), "F1": f3(b["f1"])}


def llm_final():
    """Last row per (model, regex, flags) -- the run is append-only, retries come later -- and every row (spend)."""
    final, every = {}, collections.defaultdict(list)
    for d in jl("benchmark", "llm_judges.jsonl.gz"):
        every[d["model"]].append(d)
        final[(d["model"], d["regex"], d.get("flags") or "")] = d
    return final, every


def llm_block(model, final, rows):
    ans = []
    for r in rows:
        d = final.get((model, r["pattern"], r["flags"] or ""))
        lab = ((d or {}).get("label") or "").strip().lower()
        if d and d.get("ok") and lab not in ("", "unsure"):
            ans.append((r["gt"]["vulnerable"], lab == "vulnerable", r["gt"]["klass"]))
    tp, fp, fn, tn = confusion([(g, p) for g, p, _ in ans])
    p, rc, f = prf(tp, fp, fn)
    return dict(cov=len(ans) / len(rows), tp=tp, fp=fp, fn=fn, tn=tn, p=p, r=rc, f1=f, naive=f, ans=ans)


def tab_compare():
    """Detection results: candidate and native blocks per analyzer; for the LLM judges, recall by class and cost."""
    n_loaded, rows = bench()
    out = {}
    names = {"redoscope": "ReDoScope", "regexploit": "regexploit", "rengar": "RENGAR", "redoshunter": "ReDoSHunter",
             "rxxr2": "RXXR2"}
    blocks = {}
    for t in TOOLS:
        c = tool_block(rows, t, CANDIDATE_FIELD.get(t, "vulnerable"))
        n = tool_block(rows, t, "vulnerable")
        blocks[t] = (c, n)
        out[names[t]] = {"Cov.": pct(n["cov"], 2) + "%",
                         **{f"cand {k}": v for k, v in fmt_block(c).items()},
                         **{f"nat {k}": v for k, v in fmt_block(n).items()}, "naive F1": f3(n["naive"])}
    final, every = llm_final()
    for m, name in LLMS:
        b = llm_block(m, final, rows)
        blocks[name] = (None, b)
        hit = collections.defaultdict(lambda: [0, 0])
        for g, flagged, k in b["ans"]:
            hit[k][0] += 1; hit[k][1] += int(flagged)
        F = [d for (mm, _, _), d in final.items() if mm == m]
        med = lambda k: statistics.median([(d.get(k) or 0) for d in F])
        out[name] = {"Cov.": pct(b["cov"], 2) + "%",
                     "Poly. rec.": f3(hit["polynomial"][1] / hit["polynomial"][0]),
                     "Exp. rec.": f3(hit["exponential"][1] / hit["exponential"][0]),
                     "Lat. (s)": f2(med("latency_s")), "Out tok.": f"{med('completion_tokens'):.0f}",
                     "Reas. tok.": f"{med('reasoning_tokens'):.0f}", "$/1k": f2(1000 * med("cost_usd")),
                     "Spend": "$" + f2(sum(d.get("cost_usd") or 0 for d in every[m])),
                     **{f"nat {k}": v for k, v in fmt_block(b).items()}, "naive F1": f3(b["naive"])}
        out[name]["_linear flagged"] = f"{hit['linear'][1]} / {hit['linear'][0]}"
    g = [r["gt"] for r in rows]
    gpt = blocks["gpt-5.6-sol"][1]
    rd, rh = blocks["redoscope"], blocks["redoshunter"]
    text = {
        "benchmark regexes loaded / compiled": f"{thou(n_loaded)} / {thou(len(rows))}",
        "oracle super-linear (polynomial / exponential)":
            f"{thou(sum(x['vulnerable'] for x in g))} ({thou(sum(x['klass'] == 'polynomial' for x in g))} / "
            f"{thou(sum(x['klass'] == 'exponential' for x in g))})",
        "ReDoSHunter static -> validated: precision ratio / F1 ratio":
            f"{rh[1]['p'] / rh[0]['p']:.2f} / {rh[1]['f1'] / rh[0]['f1']:.2f}",
        "gpt-5.6-sol flags this share of linear regexes": pct(gpt["fp"] / (gpt["fp"] + gpt["tn"]), 0) + "%",
        "fig:pr arrow: precision gain / recall change (candidate -> native)":
            f"{rd[1]['p'] - rd[0]['p']:+.2f} / {rd[1]['r'] - rd[0]['r']:+.2f}",
    }
    return out, text, blocks


def backref_info():
    """Not printed as numbers in the paper: where the native true positives come from (abstract claim on
    backreference validation). Reported, not compared."""
    _, rows = bench()
    tp = [r for r in rows if r["redoscope"]["vulnerable"] and r["gt"]["vulnerable"]]
    return {"native true positives": thou(len(tp)),
            "... whose certificate is not super-linear": thou(sum(r["redoscope"]["klass"] not in SUPER for r in tp)),
            "rows with a validated backreference label (all / true positives)":
                f"{sum(r['redoscope']['backref_tier'] == 'validated' for r in rows)} / "
                f"{sum(r['redoscope']['backref_tier'] == 'validated' for r in tp)}"}


def oracle_drift():
    """Two oracle runs months apart (July and September 2026) on the same 12,555 items."""
    a = {(r["pattern"], r["flags"]): r for r in jl("benchmark", "oracle_july2026.jsonl.gz")}
    b = {(r["pattern"], r["flags"]): r["gt"] for r in jl("benchmark", "verdicts.jsonl.gz")}
    k = set(a) & set(b)
    lab = sum((a[x]["compiled"], a[x]["vulnerable"]) != (b[x]["compiled"], b[x]["vulnerable"]) for x in k)
    cls = sum((a[x]["compiled"], a[x]["vulnerable"], a[x]["klass"]) != (b[x]["compiled"], b[x]["vulnerable"], b[x]["klass"])
              for x in k)
    return {"share of compile/vulnerable labels that differ between two oracle runs": pct(lab / len(k), 1) + "%",
            "_... including the growth class": pct(cls / len(k), 1) + "%"}


def tab_dablation():
    _, rows = bench()
    ans = [r for r in rows if answered(r["redoscope"])]
    out = {}
    for d in (1.0, 1.1, 1.2, 1.3, 1.4, 1.5, 1.6, 1.7, 1.8, 1.9, 2.0, 2.5, 3.0):
        pred = lambda v: v["klass"] == "exponential" or (v["degree"] is not None and v["degree"] >= d)
        tp, fp, fn, _ = confusion([(r["gt"]["vulnerable"], pred(r["redoscope"])) for r in ans])
        p, rc, f = prf(tp, fp, fn)
        out[f"{d:.1f}"] = [thou(tp), thou(fp), thou(fn), f3(p), f3(rc), f3(f)]
    degs = [r["redoscope"]["degree"] for r in rows if r["redoscope"]["degree"] is not None]
    text = {"patterns carrying a degree": thou(len(degs)),
            "share below 1.2 / at or above 1.8": f"{pct(sum(x < 1.2 for x in degs) / len(degs), 0)}% / "
                                                  f"{pct(sum(x >= 1.8 for x in degs) / len(degs), 0)}%",
            "share inside [1.3, 1.8)": pct(sum(1.3 <= x < 1.8 for x in degs) / len(degs), 1) + "%",
            "F1 rise across [1.3, 1.8)": f"{float(out['1.7'][5]) - float(out['1.3'][5]):.3f}"}
    return out, text


def fig_pr(t):
    pts = {}
    for k in ("ReDoScope", "RENGAR", "ReDoSHunter", "regexploit", "RXXR2", "gpt-5.6-sol", "qwen3.8-flash", "gemma-4-31b-it"):
        pts[k] = f"R {t[k]['nat Rec.']}, P {t[k]['nat Prec.']}"
    pts["ReDoScope candidate"] = f"R {t['ReDoScope']['cand Rec.']}, P {t['ReDoScope']['cand Prec.']}"
    pts["ReDoSHunter (static)"] = f"R {t['ReDoSHunter']['cand Rec.']}, P {t['ReDoSHunter']['cand Prec.']}"
    return pts


# ============================================================================ crawl
def crawl_arm(arm):
    stats = {}
    for p in jl("crawl", f"packages_{arm}.jsonl.gz"):
        s = stats.setdefault(p["ecosystem"], dict(ok=0, sites=0, sites_parsed=0, pk_super=0, distinct={}, per_pkg={}))
        if not p["ok"]:
            continue
        s["ok"] += 1
        s["sites"] += len(p["regexes"])
        s["sites_parsed"] += sum(x[3] for x in p["regexes"])
        s["per_pkg"][p["package"]] = len(p["regexes"])
        s["pk_super"] += any(x[2] in SUPER for x in p["regexes"])
        for pat, fl, k, ok in p["regexes"]:
            s["distinct"].setdefault((pat, fl), (k, ok))
    return stats


def eco_column(s):
    D = list(s["distinct"].values())
    c = collections.Counter(k for k, _ in D)
    denom = c["linear"] + c["polynomial"] + c["exponential"] + c["counting"] + c["none"]
    return {"Packages (ok)": s["ok"], "Regex sites": s["sites"], "Distinct regexes": len(D),
            "Parsed OK (%)": round(100 * s["sites_parsed"] / s["sites"], 2),     # site level, not distinct
            "Pkgs w/ super-lin.": s["pk_super"], "linear": c["linear"], "polynomial": c["polynomial"],
            "exponential": c["exponential"], "counting": c["counting"], "no candidate": c["none"],
            "unparsed": c["unparsed"], "not-a-regex": c["not-a-regex"],
            "super-linear (%)": round(100 * (c["polynomial"] + c["exponential"]) / denom, 2)}


def tab_corpus():
    H, A = crawl_arm("heuristic"), crawl_arm("ast")
    out = {}
    show = lambda k, v: f"{v:.2f}" if k.endswith("(%)") else thou(v)
    for eco, name in ECOS:
        h = eco_column(H[eco]) if eco in H else None
        a = eco_column(A[eco]) if eco in A else None
        if eco == "pypi":   # the PyPI front-end is parser-based (stdlib ast); its crawl arm is named "heuristic"
            out["PyPI AST"] = {k: show(k, v) for k, v in h.items()}
            continue
        out[f"{name} heur."] = {k: show(k, v) for k, v in h.items()}
        if a:
            out[f"{name} AST"] = {k: show(k, v) for k, v in a.items()}
            out[f"{name} Δ"] = {k: (signed(round(float(show(k, a[k])) - float(show(k, h[k])), 2), 2) if k.endswith("(%)")
                                    else signed(a[k] - h[k])) for k in h}
    hz = {e: eco_column(H[e]) for e, _ in ECOS}
    tot = lambda k: sum(c[k] for c in hz.values())
    deltas = [abs(float(out[f"{n} Δ"]["super-linear (%)"])) for e, n in ECOS if f"{n} Δ" in out]
    text = {
        "packages / regex sites / distinct regexes (heuristic arm, all ecosystems)":
            f"{thou(tot('Packages (ok)'))} / {thou(tot('Regex sites'))} / {thou(tot('Distinct regexes'))}",
        "npm mean regex sites per package": f"{H['npm']['sites'] / H['npm']['ok']:.0f}",
        "date-fns regex sites": thou(H["npm"]["per_pkg"].get("date-fns", 0)),
        "Rust regex sites / distinct / super-linear": f"{hz['rust']['Regex sites']} / {hz['rust']['Distinct regexes']} / "
                                                     f"{hz['rust']['polynomial'] + hz['rust']['exponential']}",
        "distinct counting regexes, all ecosystems": str(tot("counting")),
        "largest change of the super-linear rate between front-ends (points)": f"{max(deltas):.2f}",
        "npm not-a-regex heuristic -> AST (reduction)": f"{hz['npm']['not-a-regex']} -> {eco_column(A['npm'])['not-a-regex']} "
            f"({pct(1 - eco_column(A['npm'])['not-a-regex'] / hz['npm']['not-a-regex'], 0)}%)",
        "Ruby AST: more distinct patterns / exponentials heuristic -> AST":
            f"{pct(eco_column(A['ruby'])['Distinct regexes'] / hz['ruby']['Distinct regexes'] - 1, 1)}% / "
            f"{hz['ruby']['exponential']} -> {eco_column(A['ruby'])['exponential']}",
        "certified exponentials: Packagist / RubyGems / npm / PyPI / Maven (heuristic)":
            " / ".join(str(hz[e]["exponential"]) for e in ("php", "ruby", "npm", "pypi", "java")),
        "polynomial : exponential (all ecosystems)": f"{tot('polynomial') / tot('exponential'):.1f} : 1",
    }
    return out, text


def recert_text():
    """Re-certification of the distinct super-linear findings with the full certifier at the real flags
    (data/crawl/recertification.json, fast class -> full class), and the population it ran on (findings.jsonl.gz)."""
    fl = lambda s: sum({"i": 2, "m": 8, "s": 16, "x": 64, "a": 256}.get(c, 0) for c in (s or "")) if isinstance(s, str) else s
    pop = {(r["pattern"], fl(r["flags"])) for r in jl("crawl", "findings.jsonl.gz") if r["klass"] in SUPER}
    v = J("crawl", "recertification.json")
    po, ex = v["polynomial"], v["exponential"]
    sup = lambda d: d.get("polynomial", 0) + d.get("exponential", 0)
    n = sum(po.values()) + sum(ex.values())
    return {"distinct super-linear findings": f"{thou(len(pop))} (re-certified: {thou(n)})",
            "remain super-linear (all / polynomials / exponentials)":
                f"{pct((sup(po) + sup(ex)) / n, 0)}% / {pct(sup(po) / sum(po.values()), 0)}% / {pct(sup(ex) / sum(ex.values()), 0)}%",
            "collapse to linear": f"{po.get('linear', 0) + ex.get('linear', 0)} "
                                  f"({pct((po.get('linear', 0) + ex.get('linear', 0)) / n, 1)}%)",
            "exponential candidates: stay exponential / become polynomial":
                f"{thou(sum(ex.values()))}: {ex.get('exponential', 0)} / {ex.get('polynomial', 0)}"}


def tab_crawlrecog():
    rows = jl("crawl", "recognition.jsonl.gz")
    out = {}
    for k in ("exponential", "polynomial", "counting"):
        rs = [r for r in rows if r["klass"] == k]
        out[k] = {"N": thou(len(rs)), **{t: pct(sum(r["baselines"].get(t, False) for r in rs) / len(rs), 0) + "%"
                                         for t in ("regexploit", "rxxr2", "redoshunter", "rengar")}}
    return out


def tab_budget():
    rows = jl("crawl", "budget_rows.jsonl.gz")
    B = (1_000_000, 2_000_000, 4_000_000, 8_000_000, 16_000_000)
    by = collections.defaultdict(dict)
    for r in rows:
        by[(r["pattern"], r["flags"])][r["budget"]] = r
    out = {"exponential": {}, "polynomial": {}, "linear": {}, "non-verdict": {}, "changed vs. previous budget": {}}
    for b in B:
        c = collections.Counter(v[b]["klass"] if v[b]["klass"] in ("exponential", "polynomial", "linear") else "non-verdict"
                                for v in by.values())
        for k in ("exponential", "polynomial", "linear", "non-verdict"):
            out[k][f"{b // 10**6}M"] = thou(c[k])
    complete = {k: v for k, v in by.items() if all(v[b]["klass"] in ("exponential", "polynomial", "linear") for b in B)}
    for i, b in enumerate(B):
        out["changed vs. previous budget"][f"{b // 10**6}M"] = "—" if i == 0 else str(
            sum(v[b]["klass"] != v[B[i - 1]]["klass"] for v in complete.values()))
    same = [v for v in complete.values() if len({v[b]["klass"] for b in B}) == 1]
    cross = sum(len({v[b]["klass"] in SUPER for b in B}) > 1 for v in complete.values())
    late = sum(len({v[b]["klass"] for b in B if b >= 4_000_000}) > 1 for v in complete.values())
    spreads = sorted(max(v[b]["degree"] for b in B) - min(v[b]["degree"] for b in B) for v in same
                     if v[B[0]]["klass"] == "polynomial" and all(v[b]["degree"] is not None for b in B))
    text = {"regexes / non-verdicts / complete": f"{thou(len(by))} / {len(by) - len(complete)} / {thou(len(complete))}",
            "identical class at every budget": pct(len(same) / len(complete), 0) + "%",
            "class changes at or above 4M / linear<->super-linear crossings": f"{late} / {cross}",
            "degree spread across budgets: median / 99th percentile":
                f"{statistics.median(spreads):.2f} / {spreads[int(0.99 * (len(spreads) - 1))]:.2f}"}
    return out, text


def fig_repairfunnel():
    rows = jl("crawl", "repair_eval.jsonl.gz")
    parsed = [r for r in rows if r["parsed"]]
    tgt = [r for r in parsed if r["has_target"]]
    kept = [r for r in tgt if r["n_kept"] > 0]
    lin = [r for r in kept if r["best_repaired_class"] == "linear"]
    bad = [r for r in tgt if r["n_improved_not_equiv"] > 0]
    return {"super-linear findings": thou(len(rows)),
            "re-parsed for rewriting": f"{thou(len(parsed))} ({pct(len(parsed) / len(rows), 0)}%)",
            "atomic-group target": f"{len(tgt)} ({pct(len(tgt) / len(parsed), 0)}%)",
            "certified, sample-equivalent repair": f"{len(kept)} ({pct(len(kept) / len(tgt), 0)}%)",
            "linear after repair / reduced, still super-linear": f"{len(lin)} / {len(kept) - len(lin)}",
            "exponential->linear / polynomial->linear": f"{sum(r['orig_class'] == 'exponential' for r in lin)} / "
                                                         f"{sum(r['orig_class'] == 'polynomial' for r in lin)}",
            "rewrites rejected by the guardrail / regexes": f"{sum(r['n_improved_not_equiv'] for r in bad)} / {len(bad)}"}


# ============================================================================ sensitivity, CVE
def tab_sens(blocks):
    s = J("benchmark", "sensitivity_validation.json")["settings"]
    out = {f"{x['timeout']:.2f} s, {x['max_repeats']:,}": [f3(x["precision"]), f3(x["recall"]), f3(x["f1"])] for x in s}
    t = [x for x in s if x["max_repeats"] == 250_000]
    d = next(x for x in s if x["timeout"] == 1.75 and x["max_repeats"] == 250_000)
    m = next(x for x in s if x["max_repeats"] == 500_000)
    n = blocks["redoscope"][1]
    gap = max(abs(float(f3(n[a])) - float(f3(d[b]))) for a, b in (("p", "precision"), ("r", "recall"), ("f1", "f1")))
    text = {"largest move of P / R / F1 across the timeouts":
                " / ".join(f"{max(x[k] for x in t) - min(x[k] for x in t):.3f}" for k in ("precision", "recall", "f1")),
            "precision cost of doubling max_repeats (points)": f"{100 * (d['precision'] - m['precision']):.1f}",
            "largest gap between the default row and the detection table's native row": f"{gap:.3f}"}
    return out, text


def tab_cve():
    c = J("cve", "cve_validation.json")
    out = {"Vulnerable candidate": f"{c['det_candidate']} / {c['n_regex']}", "Vulnerable native": f"{c['det_native']} / {c['n_regex']}",
           "Patched candidate": f"{c['fixed_flagged_candidate']} / {c['fixed_n']}",
           "Patched native": f"{c['fixed_flagged_native']} / {c['fixed_n']}"}
    text = {"regexes / CVEs / patched regexes": f"{c['n_regex']} / {c['n_cve']} / {c['fixed_n']}",
            "CVEs covered by the candidate output": f"{c['cves_flagged']}/{c['n_cve']}",
            "candidate / native recall": f"{pct(c['det_candidate'] / c['n_regex'], 0)}% / {pct(c['det_native'] / c['n_regex'], 0)}%",
            "patched regexes certified at a lower class": str(c["fixed_reduced"])}
    return out, text


def cve_info():
    """Not compared: the corpus composition (the paper names its languages in prose)."""
    rows = jl("cve", "corpus.jsonl.gz")
    langs = collections.Counter(r["language"] for r in rows)
    return {"corpus rows by language": ", ".join(f"{k} {v}" for k, v in sorted(langs.items(), key=lambda x: -x[1])),
            "largest single project": "{} ({} rows)".format(*collections.Counter(r["project"] for r in rows).most_common(1)[0])}


# ============================================================================ compare
def compare(paper, comp, path=""):
    cells = []
    if isinstance(paper, dict):
        for k, v in paper.items():
            if k.startswith("_"):
                continue
            cells += compare(v, comp.get(k) if isinstance(comp, dict) else None, f"{path}/{k}")
    elif isinstance(paper, list):
        comp = comp if isinstance(comp, list) else [None] * len(paper)
        for i, v in enumerate(paper):
            cells += compare(v, comp[i] if i < len(comp) else None, f"{path}[{i}]")
    else:
        cells.append((path, paper, comp))
    return cells


def compute():
    res = {}
    t, tx, blocks = tab_compare()
    res["tab:corpus"], res["text:corpus"] = tab_corpus()
    res["text:recertification"] = recert_text()
    res["tab:dablation"], res["text:dablation"] = tab_dablation()
    res["tab:compare"], res["text:compare"] = t, tx
    res["text:oracle"] = oracle_drift()
    res["fig:pr"] = fig_pr(t)
    res["tab:crawlrecog"] = tab_crawlrecog()
    res["fig:repairfunnel"] = fig_repairfunnel()
    res["tab:budget"], res["text:budget"] = tab_budget()
    res["tab:sens"], res["text:sens"] = tab_sens(blocks)
    res["tab:cve"], res["text:cve"] = tab_cve()
    res["_info: backreference validation"] = backref_info()
    res["_info: CVE corpus"] = cve_info()
    return res


def sample_report(path, keys):
    """--verdicts with a sample: shipped vs replayed ReDoScope on the same rows."""
    rows = [r for r in jl("benchmark", "verdicts.jsonl.gz") if (r["pattern"], r["flags"]) in keys and r["gt"]["compiled"]]
    rep = [dict(r, redoscope=OVERRIDE[(r["pattern"], r["flags"])]) for r in rows]
    validated = all(v.get("validated_run") for v in OVERRIDE.values())
    print(f"{path}: {len(OVERRIDE):,} replayed rows, {len(rows):,} of them compile on the oracle; a sample, so it is "
          "compared with the shipped verdicts of the same rows, not with the paper.\n")
    print("                          shipped                  replayed")
    bad = 0
    for name, field in (("candidate", "candidate"), ("native", "vulnerable")):
        a, b = tool_block(rows, "redoscope", field), tool_block(rep, "redoscope", field)
        fa = "TP {tp:5d} FP {fp:5d} F1 {f1:.3f}".format(**a)
        fb = "TP {tp:5d} FP {fp:5d} F1 {f1:.3f}".format(**b)
        note = "" if fa == fb else ("   (validation not run)" if field == "vulnerable" and not validated else "   DIFF")
        bad += fa != fb and not (field == "vulnerable" and not validated)
        print(f"{name:12s}  {fa}   {fb}{note}")
    same = sum(r["redoscope"]["klass"] == q["redoscope"]["klass"] and r["redoscope"].get("degree") == q["redoscope"].get("degree")
               for r, q in zip(rows, rep))
    print(f"\nclass and degree identical: {same:,} / {len(rows):,}")
    return 1 if bad or same != len(rows) else 0


def main():
    global OVERRIDE
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--verdicts", help="ReDoScope verdicts from redoscope-min/replay.py --out (.jsonl.gz)")
    a = ap.parse_args()
    if a.verdicts:
        with gzip.open(a.verdicts, "rt", encoding="utf-8") as f:
            OVERRIDE = {(r["pattern"], r["flags"]): r["redoscope"] for r in map(json.loads, f)}
        total = len(jl("benchmark", "verdicts.jsonl.gz"))
        if len(OVERRIDE) < total:
            sys.exit(sample_report(a.verdicts, set(OVERRIDE)))
        if not all(v.get("validated_run") for v in OVERRIDE.values()):
            print("note: the replay ran without --validate, so ReDoScope's native polynomial verdicts are missing and "
                  "every number built on the native verdict will differ.\n")
    res = compute()
    out = "results.json" if OVERRIDE is None else "results.replayed.json"
    try:
        json.dump(res, open(P(out), "w"), indent=1, ensure_ascii=False)
    except OSError:
        out = "(not written: read-only directory)"
    paper = json.load(open(P("paper_numbers.json"), encoding="utf-8"))
    names = paper.get("_elements", {})
    total = bad = 0
    for el, v in paper.items():
        if el.startswith("_"):
            continue
        cells = compare(v, res.get(el, {}))
        d = [c for c in cells if c[1] != c[2]]
        total += len(cells); bad += len(d)
        print(f"{'OK  ' if not d else 'DIFF'} {names.get(el, el)}  [{el}]  ({len(cells) - len(d)}/{len(cells)})")
        for path, x, y in d:
            print(f"       {path}: paper {x!r}, computed {y!r}")
    for el in (k for k in res if k.startswith("_info")):
        print(f"\nINFO {el[7:]} (not printed as numbers in the paper)")
        for k, v in res[el].items():
            print(f"       {k}: {v}")
    print(f"\n{total - bad}/{total} numbers of the paper reproduced. Computed values: {out}")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
