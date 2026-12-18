# Known limitations

This file declares what CORUS does **not** do, does not prove, or has
not yet measured. The numbers below are from 2026-12-16 (test suite
and CRS harness re-measured 2026-12-17, harness score unchanged) and
hold only within the stated denominators. A score without a
denominator is not a claim of this project.

## Maturity

- **No known external user.** No third-party deployment has been
  observed or reported as of this version. Lab use by the maintainer
  does not count as an external user.
- **No production connector.** There is no maintained integration for
  Caddy, Envoy, Traefik, or any other production server/proxy. What
  exists is the engine, the library, and a custom HTTP/1.1 proxy.
- No history of prolonged operation, public soak test, or incident
  report from real traffic. Production reliability is therefore not
  demonstrated.

## CRS/SecLang compatibility

- CRS v4 rule-by-rule harness: **5,261/5,265 raw (99.92%)**;
  5,265/5,265 only with documented overrides. The remaining 4 are
  platform/transport cases (920181-1, 920620-1, 920640-5, 921140-1),
  not measured detection failures — but the raw score is not 100%.
- Official go-ftw on dedicated CPU: **5,336/5,340 raw (99.93%)**;
  5,340/5,340 only with documented overrides. The remaining 4 are
  920100-4, 920181-1, 920430-5, and 920620-1.
- The overrides exist because strict transport validation (RFC 9112)
  diverges from the tests' platform expectations. Anyone depending on
  another server's tolerant behavior may see rejections that server
  would not make.
- Compatibility was measured on the locally pinned CRS v4, in PL4
  DetectionOnly in the harness/go-ftw. Other CRS versions, other
  SecLang rulesets, and arbitrary configurations do not have the same
  measured denominator.
- **Partial XML.** The XML processor does not cover the full space of
  documents, entities, and encodings that a complete XML parser
  covers. Do not treat XML inspection as equivalent to a reference
  XML parser.
- **Regex without `\p{...}`.** PCRE-style Unicode property classes
  are not supported. Rules that depend on them have no guaranteed
  equivalent behavior.

## SQLi/XSS detectors

- The detectors are custom and do **not** use libinjection. Total
  equivalence with libinjection is **not** claimed and does not hold.
- Comparison corpus: **19,503 cases** (503 from the libinjection-go
  v0.3.7 corpus + 19,000 generated with a fixed seed).
  - Labeled SQLi: **7,638 TP / 0 FN / 0 FP / 4,022 TN**.
    Divergences from the oracle: **708 CORUS-only × 271
    libinjection-only**.
  - Labeled XSS: **4,605 TP / 0 FN / 0 FP / 2,802 TN**.
    Divergences from the oracle: **216 CORUS-only × 417
    libinjection-only**.
- Part of the divergences is intentional: CORUS is stricter on
  comment/`#` truncation in quoted/numeric contexts and on
  fragments; the oracle is stricter on cases such as benign `data:`
  and nested comments in prose. A named divergence is not
  equivalence.
- The generated cases were written with knowledge of the detectors.
  They are a sanity and regression test, not an independent corpus:
  **0 FN/0 FP holds within that denominator, not in real traffic.**
- XSS: a benign conditional tag with an absolute same-site URL in
  `form`/`base`/`link` may be flagged, because the detector does not
  know the site's origin. This is a declared potential false
  positive.

## Performance

- Full CRS benchmark: 640 rules, **502 synthetic cases**, dedicated
  CPU, **one machine, one day**: PL1 p50 1.27 ms, PL4 p50
  1.87 ms, RSS 45–47 MiB. The merge-review tree measured PL1 p50
  ~871 us / PL4 ~1,260 us on a slower machine; after a same-machine
  control adjustment it looks 12-18% relatively slower than the
  consolidation tree, with attribution unresolved (one machine per
  tree). See [BENCHMARKS.md](BENCHMARKS.md) for the full ladder,
  including PL2 4,760/5,340 and PL3 5,289/5,340 raw go-ftw scores
  whose remaining failures are higher-paranoia-gated by design.
- The benchmark covers the engine with CRS, **without network,
  without TLS, and without a production connector**. It is not
  system throughput, does not include handshake, backend, or
  operating-system cost under real load, and must not be extrapolated
  to another machine or another corpus.
- Worst case and tail were measured in specific probes, not under
  continuous adversarial traffic. Linear-time regex and budgets bound
  known abuse classes; they do not prove the absence of any slow
  path.
- Engine hot-path A/B (2026-12-17, `rules/corus-baseline.conf`, 29
  rules, 40,000 synthetic requests, 3 interleaved rounds vs. `d15b01c`,
  WSL2 Intel i5-1145G7): throughput +15.0% (1t), +18.7% (4t), +16.8%
  (8t); `regex_bench` (200,000 ops) -18.1% with prefilter and -44.6%
  (1.80x) on pure DFA. Full 640-rule CRS v4 latency was not
  re-measured in this round.

## Proxy and resources

- **A slow body occupies a worker.** The `body_min_rate` mitigation
  (exposed in `corus proxy` via `--body-min-rate`) is opt-in and
  **disabled by default**; without enabling it and calibrating the
  rate, a client that sends the body slowly holds a worker until the
  applicable deadlines.
- Memory, time, and size limits are protective ceilings, not an
  availability guarantee under every attack pattern. Saturation of
  connections, workers, or the machine remains possible outside the
  measured scenarios.
- Uploads above the bytes retained for inspection and some encoded
  bodies may fall into a strict/rejection path instead of equivalent
  full inspection.

## Configurable trade-offs

- **Transform growth.** A transformation chain may grow a value at most
  `CorusTransformGrowthLimit` times (default 32; floor 1 MiB, absolute
  ceiling 64 MiB per step); past it the chain fails closed with 403
  (the deterministic cap; only the time budget answers 503).
  Legitimate chains that grow large values further need
  the directive raised.
- **Dynamic regex cache.** 128 compiled macro-built patterns per rule
  (16 MiB charged). Rotations longer than that recompile part of the
  time (random eviction: ~63% hits at 160 patterns, ~20% at 256).
- **XML comments / processing instructions** are outside `XML:/*` by
  default (exact XPath semantics, anomaly recorded); rules see them via
  `XML://comment()` / `XML://processing-instruction()`, or under
  `XML:/*` with `CorusXmlCommentsAsText On`.
- **Persistent collections without identity** (SESSION/USER before
  `setsid`/`setuid`, empty keys) are transient for the transaction and
  never persisted; `CorusPersistNoIdentity Block` fails closed instead.

## Build and CI

- Requires Rust ≥ 1.80. Both MSRV 1.80 (`cargo test --release --locked`)
  and stable (`fmt`, `clippy -D warnings`, `test`) run in public GitHub
  Actions on `ubuntu-latest` (verified green since 2026-12-17).
- The measured suite is **319/319** + 3 ignored benches (`cargo test --release --locked`, 2026-12-17),
  with `clippy --release --all-targets --locked -- -D warnings`, `fmt`
  clean, and zero `unwrap()`/`expect()`/`panic!()`/`unreachable!()`
  calls in production `src/`. This still does not cover every platform,
  architecture, or toolchain version.

## What we do not claim

- We do not claim total equivalence with libinjection, with a
  complete XML parser, or with any other WAF engine.
- We do not claim the absence of vulnerabilities, bypasses, or
  false positives/negatives outside the measured denominators.
- We do not claim production readiness: with no external user, no
  production connector, and no observed prolonged operation, the
  honest state is **an engine measured in the lab**.
