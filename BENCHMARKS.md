# Measured evolution, differentials, gains and losses

This file records what was measured, with denominators, and what was
not proven. A score without a denominator is not a claim of this
project. Measurements are from 2026-12-16/17 unless stated otherwise.
Public scores below use synthetic corpora and lab machines; they are
not production throughput, not real-traffic accuracy, and not a claim
of equivalence with any other engine.

## Version ladder

| Tree | Suite | CRS harness / ids | go-ftw PL4 (5,340) |
|---|---|---|---|
| `ba61caf` (public) | 241/241 | — | — |
| `8d8c71c` = public `de742cb` (consolidation) | 303/303 + 3 ignored | ids identical 502/502 at PL1 and PL4 | 5,336 raw; 5,339 with the then-current overrides |
| `eefacd0` = public `2aa97e4` (merge review) | 319/319 + 3 ignored, stable and MSRV 1.80 | ids identical 5,265/5,265 at PL1 and PL4 vs. the pre-merge tree | 5,336 raw; **5,340/5,340** with corrected platform overrides |

Clippy (`-D warnings`) and `cargo fmt --check` were clean on the
consolidation and merge-review trees. The suite count grew because
regression/differential tests were added, not because expectations
were edited to pass.

## CRS paranoia-level ladder (go-ftw, denominator 5,340 per run)

The official CRS go-ftw suite is written for paranoia level 4 (PL4):
a test that expects a log line from a PL3/PL4 rule fails by
construction when that rule is gated off at a lower level. A lower
percentage at PL1–PL3 is therefore the designed behaviour of the
ruleset, not by itself a defect of the engine. What is meaningful is
monotonicity, the composition of the remaining failures, and whether
any failure is new.

| Level | Tree | Raw | With platform overrides | Failures (raw) |
|---|---|---:|---:|---:|
| PL1 | `8d8c71c` | 3,593/5,340 (67.28%) | not run | 1,747 |
| PL2 | `eefacd0` | 4,760/5,340 (89.14%) | 4,764/5,340 (89.21%) | 580 |
| PL3 | `eefacd0` | 5,289/5,340 (99.04%) | 5,293/5,340 (99.12%) | 51 |
| PL4 | `8d8c71c` | 5,336/5,340 (99.93%) | 5,339/5,340 (old CONNECT override) | 4 |
| PL4 | merge-review tree | 5,336/5,340 (99.93%) | **5,340/5,340 (100%)** | 4 |

Reading the ladder (raw): PL1→PL2 +1,167 tests, PL2→PL3 +529,
PL3→PL4 +47. PL3 is 47 tests from the PL4 ceiling; those 47 are the
cases only PL4 rules unlock (plus the 4 platform cases in the raw
runs). Caveat: PL1 and the first PL4 row are the `8d8c71c` tree,
PL2/PL3 are `eefacd0`; the ladder mixes two trees at the ends, while
PL2 vs. PL3 is a same-tree comparison.

### Differential checks on the ladder

- Failure sets are nested and monotone: PL3 failures (51) ⊆ PL2
  failures (580) ⊆ PL1 failures (1,747). Zero new failures appeared
  at PL2 or PL3 relative to the level below.
- The 4 raw PL4 failures are identical across trees: `920100-4`,
  `920181-1`, `920430-5`, `920620-1` — platform/transport cases, not
  measured detection failures.
- Overrides rescue exactly those 4 cases at PL2, PL3 and PL4 and
  introduce 0 failures. The last PL4 case closed when the override
  was corrected from status 301 to 405: the proxy refuses `CONNECT`
  with 405 by default (`--allow-connect` is the opt-in), so the old
  expectation, not the engine, was stale.
- Remaining PL3 failures with overrides (47) are all PL4-gated:
  `944152` ×26, `942432` ×6, `942421` ×3, `920460` ×3, `920273` ×3,
  `920275` ×2, `920202` ×2, `920274` ×1, `921220` ×1.
- One run per level/configuration (0 skipped, 0 ignored); flakiness
  across repetitions was not measured. The perfect nesting and the
  exact 4/4 override rescue are the internal controls available.
- Topology: DetectionOnly through the proxy with a test backend.
  This does not measure blocking in production or any connector.

## Latency evolution (502-case CRS corpus, dedicated CPU)

Corpus: 502 cases, 640 rules, 6 rounds = 3,012 transactions per run,
two passes (second reversed), single pinned CPU. Decisions were
identical in every run below: 239/502 blocked at PL1, 401/502 at PL4.

| Tree / machine | PL1 p50 | PL4 p50 |
|---|---:|---:|
| `8d8c71c`, machine A | 614.8 / 629.1 µs (mean 622.0) | 970.8 / 873.4 µs (mean 922.1) |
| merge-review tree, machine B | 867.5 / 874.2 µs (mean 870.9) | 1,266.5 / 1,253.7 µs (mean 1,260.1) |

**Loss / unresolved regression, declared:** absolute p50 is about
+40% (PL1) and +37% (PL4) on machine B. Machine B was measurably
slower for every workload run on it (the same go-ftw PL4 run took
666.9 s vs. 448.9 s, +49%), and a same-machine control workload also
slowed by roughly a fifth to a quarter. Even after that control
adjustment, the merge-review tree looks about **12–18% relatively
slower in p50** in this bench. With one machine per tree and no
same-machine repetition, attribution to the tree versus machine
variance is **not closed**. We do not claim a latency improvement
from the merge review on this corpus; the targeted hot-path gains
below are separate, narrower measurements.

p95 (same runs): PL1 21,939 / 21,238 µs on machine B vs.
16,784 / 16,864 µs on machine A; PL4 36,635 / 34,058 µs vs.
25,521 / 24,915 µs. Same caveat.

Earlier dedicated measurements, for scale only (different corpus
passes, do not chain into a single trend line): full-CRS PL1 p50
1.27 ms and PL4 p50 1.87 ms (502 cases, 2026-12-16), RSS 45–47 MiB;
a 120 s PL4 proxy soak answered 147,012 requests at 1,225 req/s with
0 errors (100% blocked path, short window for slow leaks).

## Targeted gains (same-tree or same-machine A/B)

- **`@detectXSS` hostile input:** 256 KiB of unclosed-tag patterns
  went from 58.1 s (55.5 s in the review probe) to about 16 ms
  (3–14 ms across 16 hostile patterns); 64 KiB to 1.67–4.72 ms.
  Verdicts identical on 1,200,000 random markup cases and 32/32
  pinned cases. Before the fix, the default time budget turned each
  such request into ~1 s of CPU and a 503.
- **Aho-Corasick (`@pm`, regex literal prefilter), 108 points vs.
  `de742cb`:** short values 1.16–1.58×, long dense text mean 1.95×,
  short values with rare starter bytes mean 3.0× (up to 6.8×), long
  values with rare starters at parity (mean 1.02×). Differential vs.
  the previous automaton and a naive matcher: 320,000 cases, 0
  divergences. This 108-point bench was reported by the review and
  not independently re-run in full.
- **Regex captures / counted repetition (consolidation):** late-match
  capture extraction fell from 1.207 s to tens of microseconds;
  the nested counted-repetition cliff (about 8,400× from 8k to 16k)
  was removed. Differential vs. Go `regexp`: 453,486 comparable
  cases, 0 divergences in the expanded run (155,400/0 on the
  merge-review tree). A separate review claim of 322,200 cases with
  2 divergences attributed to a Go factoring bug was not re-run
  here and is not counted as our measurement.
- **Detectors vs. libinjection oracle:** 74,103 cases in the expanded
  run, 0 false negatives and 0 false positives against labels;
  CORUS-only and oracle-only divergences remain and are named in
  [LIMITATIONS.md](LIMITATIONS.md). Total equivalence is not claimed.
- **Body/parser fuzz:** 140,000 cases, 0 panics, 0 status-500
  responses, 0/14,000 non-deterministic re-runs (4-rule ruleset, not
  full CRS).
- **Hot-path A/B (`ba61caf` vs. `d15b01c`, 29 rules, 40,000
  requests, 3 interleaved rounds, identical verdicts):** throughput
  +15.0% (1 thread), +18.7% (4), +16.8% (8); `regex_bench`
  (200,000 ops) −18.1% with prefilter, −44.6% pure DFA. An
  independent replay on a contended VM confirmed the direction
  (+17.1% median throughput) with corpus-dependent magnitude.

## Losses and trade-offs (declared, not rounded away)

- **p50 latency on the 502-case corpus may have regressed 12–18%**
  relative to a same-machine control (above); attribution unresolved.
- **Transform growth cap:** a chain may grow a value at most
  `CorusTransformGrowthLimit` times (default 32; 1 MiB floor, 64 MiB
  ceiling) and then fails closed with 403. Legitimate expansive
  chains must raise the directive.
- **`CONNECT` is refused 405 by default**; a legitimate client that
  needs it must opt in (`--allow-connect`).
- **Persistent collections without identity** (SESSION/USER before
  `setsid`/`setuid`, empty keys) are transient per transaction and
  never persisted — a deliberate default change from fail-closed
  blocking; `CorusPersistNoIdentity Block` restores the old 400.
  Counters keyed on identity are unaffected.
- **Dynamic-regex cache** holds 128 compiled macro-built patterns
  per rule; rotations above that recompile part of the time (random
  eviction: ~63% hits at 160 patterns, ~38% at 200, ~20% at 256).
- **XML comments / processing instructions** are outside `XML:/*`
  by default (exact XPath semantics, anomaly recorded);
  `CorusXmlCommentsAsText On` opts into inspecting them there.
- **Rule-id/score coverage at PL2+** diverged from a reference
  evaluation in 73/502 PL4 cases in one internal differential while
  the final block/allow decision matched 1,070/1,070; blocking
  parity on that corpus is not the same as identical explanations.
- Small hostile-XSS and short Aho-Corasick paths measured 0.83× and
  0.95× in one consolidation probe; the merge-review Aho-Corasick
  rework above supersedes the second number on its own bench, and
  neither probe is a whole-engine claim.

## Not tested / not proven

- No known external user and no production connector; no real
  traffic, TLS, or prolonged operation.
- Partial XML; regex without `\p{...}`; Windows unmeasured.
- go-ftw: one run per paranoia level/configuration; PL1 with
  overrides not run; blocking-mode go-ftw not run.
- Latency: one machine per tree for the evolution table; 4/8-thread
  and long-soak behaviour of the merge-review tree not measured.
- The review's 322,200-case regex differential and 108-point
  Aho-Corasick bench are reported claims, not re-run measurements.

## Reproduce

```sh
cargo test --release --locked          # suite (319/319 + 3 ignored)
cargo clippy --release --all-targets --locked -- -D warnings
cargo fmt --check
```

MSRV is Rust 1.80; CI runs stable and MSRV on `ubuntu-latest`.
The go-ftw and 502-case numbers above need the pinned CRS v4
ruleset, the go-ftw runner, and a dedicated CPU; they are lab
measurements with the denominators stated, and re-running them on
another machine will move the absolute latencies.
