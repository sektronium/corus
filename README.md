# CORUS — Core Online Ruleset Unification System

A Web Application Firewall engine in Rust, compatible with SecLang
(ModSecurity) and the OWASP Core Rule Set v4, built for performance,
reliability, and security — measured, not promised.

- **Zero external dependencies** (Rust `std` only) and
  `#![forbid(unsafe_code)]` across the whole crate.
- **Custom linear-time regex engine** (RE2/Go syntax): no exponential
  backtracking by construction, with per-transaction memory and time
  budgets.
- **Fail-closed by default**: parser errors, exceeded limits,
  inconclusive evaluation, exhausted budgets, and internal panics block
  the request instead of letting it through.
- **Custom SQLi/XSS detectors**, without libinjection, measured
  against it as an oracle (total equivalence is not claimed;
  divergences are named in the reports).
- HTTP/1.1 proxy with strict RFC 9112 validation.

> Independent implementation. Not affiliated with the OWASP CRS.
> Project under development, with no known external users and no
> production connector (Caddy/Envoy/Traefik) as of this version.

## Measured scores (2026-12-16; test suite and CRS harness re-measured 2026-12-17)

| Measurement | Result |
|---|---|
| Automated test suite | **319/319** + 3 ignored benches (`cargo test --release --locked`, 2026-12-17), clippy `-D warnings` and fmt clean |
| CRS v4, rule-by-rule harness | **5,261/5,265 raw (99.92%)**; 5,265/5,265 with documented overrides; remaining 4 are platform cases, zero real detection failures |
| CRS v4, official go-ftw (dedicated CPU) | **5,336/5,340 raw (99.93%)**; 5,340/5,340 with overrides; PL ladder PL1 3,593 · PL2 4,760 · PL3 5,289 · PL4 5,336 raw (denominator 5,340; lower levels fail PL4-gated tests by design, failure sets nested, 0 new failures) |
| Full CRS benchmark (640 rules, 502 cases, dedicated CPU) | PL1 p50 **1.27 ms**; PL4 p50 **1.87 ms**; 502/502 cases evaluated; RSS 45–47 MiB |
| Detectors vs. libinjection (19,503 cases) | SQLi **7,638 TP/0 FN/0 FP/4,022 TN**; XSS **4,605/0/0/2,802** on labeled cases |

Evolution, differentials, gains **and losses** (including an unresolved
12–18% relative p50 regression candidate on the 502-case corpus) in
[BENCHMARKS.md](BENCHMARKS.md). Declared limits, with denominators, in
[LIMITATIONS.md](LIMITATIONS.md): no known external user, no
production connector, partial XML, regex without `\p{...}`, total
equivalence with libinjection does not hold, synthetic benchmark on
one machine/one day, platform overrides.

### Engine hot-path A/B (2026-12-17 vs. `d15b01c`)

Measured on `rules/corus-baseline.conf` (29 rules, 40,000 requests, 3 interleaved rounds, WSL2 Intel i5-1145G7; identical verdicts: `blocked=8000 (20.0%)`) and `examples/regex_bench` (200,000 ops, 10 CRS-style patterns x 10 inputs):

| Benchmark | Baseline (`d15b01c`) | Optimized | Delta |
| --- | --- | --- | --- |
| `corus bench` (1 thread) | 29,718 req/s · p50 29.4 µs · p99 65.5 µs | **34,185 req/s** · p50 25.8 µs · p99 58.1 µs | **+15.0%** throughput · **-12.2%** p50 · **-11.3%** p99 |
| `corus bench` (4 threads) | 77,179 req/s · p50 40.0 µs · p99 120.2 µs | **91,624 req/s** · p50 33.7 µs · p99 106.9 µs | **+18.7%** throughput · **-15.7%** p50 · **-11.1%** p99 |
| `corus bench` (8 threads) | 75,176 req/s · p50 90.2 µs · p99 205.0 µs | **87,820 req/s** · p50 79.8 µs · p99 179.3 µs | **+16.8%** throughput · **-11.5%** p50 · **-12.5%** p99 |
| `regex_bench` (with prefilter) | 120.0 ns/op (5 matches) | **98.3 ns/op** (5 matches) | **-18.1%** (1.22x) |
| `regex_bench` (pure DFA, no prefilter) | 275.2 ns/op (5 matches) | **152.5 ns/op** (5 matches) | **-44.6%** (1.80x) |

## Build and test

Requires Rust ≥ 1.80.

```sh
cargo test --release
cargo build --release
```

## Credit

sektronium / Failure Labs.

## License

Apache-2.0 — see `LICENSE`.
