# ReDoScope: artifact for verifying the paper

This repository accompanies *ReDoScope: Clock-Free Growth Certification for Regular-Expression Denial of Service*.
It supports two levels of verification, both offline and standard-library Python only (3.9 or newer; 3.11 or newer
for the repair replay):

1. **Audit** (`verify.py`, seconds): recompute every checked table, figure and in-text number from the shipped
   per-regex results and compare each with the value printed in the paper.
2. **Replay** (`redoscope-min/`, minutes to hours): re-run the ReDoScope certifier on one pattern, on the
   benchmark or on the CVE corpus, and check that it reproduces the shipped verdicts.

The paper's central claim is that the certificate is deterministic and hardware-independent. The replay is the
direct test of that claim: on any machine, the growth class, the fitted degree and the candidate flag must come out
bit for bit identical to the shipped ones.

## Quick start

```bash
python3 verify.py                                                   # audit, ~2 s

cd redoscope-min
python3 replay.py --regex '^(a+)+$'                                 # one pattern: curve and class
python3 replay.py --benchmark ../data/benchmark/verdicts.jsonl.gz   # fixed 200-regex sample, ~3 min on 10 cores
python3 replay.py --benchmark ../data/benchmark/verdicts.jsonl.gz --sample 1000   # up to 1,000, ~15 min
python3 replay.py --cve ../data/cve/corpus.jsonl.gz                 # CVE corpus table (Table 10), ~3 min
python3 replay.py --repair ../data/crawl/repair_eval.jsonl.gz       # repair synthesis, 200 findings, ~6 min
python3 replay.py --repair ../data/crawl/repair_eval.jsonl.gz --all # every finding: Figure 5, ~45 min on 10 cores
```

To rescore the paper from your own replay instead of the shipped verdicts:

```bash
cd redoscope-min
python3 replay.py --benchmark ../data/benchmark/verdicts.jsonl.gz --all --validate --workers 4 --out replayed.jsonl.gz
cd .. && python3 verify.py --verdicts redoscope-min/replayed.jsonl.gz
```

A full replay certifies all 12,555 benchmark regexes and takes a few hours. Dynamic validation (`--validate`) is
timed, so use fewer workers than cores. A replay of a sample is compared with the shipped verdicts of the same rows,
since a sample cannot reproduce corpus-wide numbers. Every `--sample N` (1 to 1,000) is drawn from one fixed pool
of 1,000 regexes that covers every class, so a smaller sample is always a subset of a larger one.

## What each part verifies

| Paper element | Audit (`verify.py`) | Replay (`redoscope-min`) |
|---|---|---|
| Table 3, corpus and extraction ablation | from per-package results | — (needs the crawl) |
| Table 4, degree-cut ablation | from benchmark verdicts | yes, via `--verdicts` |
| Table 6, detection results: ReDoScope rows | from benchmark verdicts | yes: candidate exactly, native with `--validate` |
| Table 6, other analyzers and LLM judges | from their recorded verdicts | — (needs the tools and the APIs) |
| Figure 4, precision-recall | from Table 6 | ReDoScope points, via `--verdicts` |
| Table 7, recognition of in-the-wild findings | from per-finding results | — |
| Figure 5, repair funnel | from per-finding results | yes, every number (`--repair --all`) |
| Table 8, step-budget ablation | from per-regex rows at five budgets | — |
| Table 9, validation parameters | from the stored run summary | — |
| Table 10, CVE corpus | from the stored run summary | yes, all eight counts (`--cve`) |
| Text: re-certification of crawl findings | from the stored run summary | — |

The output lists every paper element with its LaTeX label, e.g. `OK Table 6: Detection results [tab:compare]
(128/128)`, followed by every value that differs. Where the paper states a number only approximately in prose
("roughly 0.5%", "almost doubles"), `paper_numbers.json` records the stated value with a small tolerance, and the
stated and computed values and their difference are printed at the end of the element's line, e.g.
`- paper 0.50, computed 0.48 (diff -0.02)`.

## What is replayed exactly, and what is not

- **Exact.** The growth class, the fitted degree and the candidate flag come from the deterministic step counter.
  They do not depend on the machine, its load or the clock. We replayed the full 1,000-regex sample pool twice,
  under two different `PYTHONHASHSEED` values, and both runs matched the shipped verdicts on all 1,000 rows. Any
  `--sample N` is a subset of that pool.
- **Timed.** The native verdict counts exponential certificates directly. Polynomial and backreference findings
  count only after they slow down CPython's `re` on a real input (1.75 s timeout, 250,000 repetitions, the paper's
  setting). On a much slower or busier host, a borderline case can flip. On our host (4 workers), the validated
  replay of the 1,000-regex pool and of the CVE corpus matched the shipped results exactly.
- **Repair.** Rewriting, re-certification and the sample-equivalence check are deterministic. Replaying every
  finding matched all eight per-finding fields of the shipped repair run on 1,716 of 1,716 findings and reproduces
  every number of Figure 5. The other 11 findings hit the original run's per-regex time limit and were scored as not
  re-parsed; the replay keeps that score rather than running them without a limit.
- **Not replayable here.** The multi-engine oracle, the five baseline analyzers and the LLM judges need their own
  containers, engines or APIs; their outputs are shipped and audited. The crawl needs the registries. The
  validation-parameter sweep and the crawl re-certification stored summaries only. ReScue's row in Table 6 is scored
  on its own exponential-enriched subset; its raw output was not retained, so that row is not checked.

## Layout

| Path | Content |
|---|---|
| `verify.py` | The audit: one function per paper element, keyed by LaTeX label |
| `paper_numbers.json` | Every checked number as printed in the paper, keyed like `results.json` |
| `redoscope-min/redoscope/` | The certifier and repair synthesis: nine modules, unmodified (`CHECKSUMS`) |
| `redoscope-min/replay.py` | Replay one pattern, the benchmark, the CVE corpus or repair synthesis |
| `data/benchmark/verdicts.jsonl.gz` | RegexLib + Snort (12,555 items, 12,417 compile): oracle label and the verdict of ReDoScope, regexploit, RXXR2, ReDoSHunter and RENGAR per regex |
| `data/benchmark/oracle_july2026.jsonl.gz` | Oracle labels of an earlier run on the same items (oracle stability) |
| `data/benchmark/llm_judges.jsonl.gz` | Every LLM-judge query (retries included): model, regex, label, tokens, cost, latency; no free text |
| `data/benchmark/sensitivity_validation.json` | The five dynamic-validation settings (run summary) |
| `data/crawl/packages_{heuristic,ast}.jsonl.gz` | Top-1000 crawl of 7 registries, one row per package: every extracted regex with its certified class, for both extraction front-ends |
| `data/crawl/findings.jsonl.gz` | The distinct super-linear and counting findings of the crawl |
| `data/crawl/recognition.jsonl.gz` | Which baseline also flags each finding |
| `data/crawl/budget_rows.jsonl.gz` | Each finding certified at 1M, 2M, 4M, 8M and 16M steps |
| `data/crawl/repair_eval.jsonl.gz` | The repair attempt per finding |
| `data/crawl/recertification.json` | Full-certifier re-certification of the findings (run summary) |
| `data/cve/corpus.jsonl.gz` | The curated corpus of regexes from published ReDoS CVEs, with the patched regex where one exists |
| `data/cve/cve_validation.json` | The CVE run's counts (Table 10) |
| `reference/llm_judge_prompt.md` | The exact system and user prompt every LLM judge received |

## The certifier in `redoscope-min`

`redoscope-min/redoscope/` holds the modules that `certify_pattern` uses, copied byte for byte from the version
that produced the paper's verdicts: the regex parser (`regex_ast`), the step-counting matcher and growth fit
(`complexity`), the attack-template synthesis (`patterns`, `generator`), the backreference screen (`backref`), the
label precedence (`tiers`), CPython-based dynamic validation (`validator`) and the entry point (`engine`), plus
the atomic-group repair synthesis (`repair`). Crawling, per-language source extraction and the command-line
front-end are left out. `replay.py` calls
`certify_pattern` with the benchmark run's settings (2M step budget per curve; validation threshold 0.5 s, 1.75 s
timeout, 250,000 repetitions). Dynamic validation forks a process per timed match, so it needs Linux or macOS.
`--repair` follows the repair run: each ambiguous quantified body is wrapped in an atomic group, the rewrite is
re-certified at a 1M step budget, and it is kept only if it lowers the class or degree and agrees with the original
on 500 enumerated short inputs (CPython `re`, which supports atomic groups from 3.11).

## Scoring conventions

- **Coverage.** A tool's verdict counts only if its class is not a non-verdict (`unknown`, `error`, `abstain`,
  `incompatible`). P/R/F1 are computed over the answered rows. naive-F1 scores a non-verdict as "not vulnerable".
- **Corpus.** The 12,417 benchmark regexes that compile on at least one oracle engine. A regex is oracle-positive
  when one engine shows a super-linear growth fit or a timeout blow-up.
- **Candidate and native.** ReDoScope's candidate output is every regex with a polynomial or exponential
  certificate. Its native verdict keeps the exponential certificates and the polynomial and backreference findings
  that dynamic validation confirms. The CVE section uses a broader candidate output that also counts structural
  and backreference evidence, since every CVE regex is known to be vulnerable.
- **LLM judges.** The last row per (model, regex, flags) is the verdict, since the run is append-only and retries
  come later. An `unsure` answer is a non-verdict. Spend sums every row, retries included.
- **Crawl.** A regex is a (pattern, flags) pair, deduplicated within an ecosystem. "Parsed OK" is computed over
  regex sites. The PyPI front-end is parser-based (stdlib `ast`) although its crawl arm is named `heuristic`.

## What is not included

Disclosure material (triage notes, proofs of concept, report status) is not part of this artifact. The paper's
disclosure tables state the status of each report; they are not computed from data here. Paths and file names
inside packages, and the LLM judges' free-text answers, are removed; only the fields the scripts read are kept.

## AI Usage

This repository was created with Claude Opus 5.5, to help reviewers quickly verify every metric of the paper with a
single verification script.
