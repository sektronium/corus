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
| Automated test suite | **236/236** (`cargo test --release`), clippy `-D warnings` and fmt clean |
| CRS v4, rule-by-rule harness | **5,261/5,265 raw (99.92%)**; 5,265/5,265 with documented overrides; remaining 4 are platform cases, zero real detection failures |
| CRS v4, official go-ftw (dedicated CPU) | **5,336/5,340 raw (99.93%)**; 5,340/5,340 with overrides |
| Full CRS benchmark (640 rules, 502 cases, dedicated CPU) | PL1 p50 **1.27 ms**; PL4 p50 **1.87 ms**; 502/502 cases evaluated; RSS 45–47 MiB |
| Detectors vs. libinjection (19,503 cases) | SQLi **7,638 TP/0 FN/0 FP/4,022 TN**; XSS **4,605/0/0/2,802** on labeled cases |

Declared limits, with denominators, in
[LIMITATIONS.md](LIMITATIONS.md): no known external user, no
production connector, partial XML, regex without `\p{...}`, total
equivalence with libinjection does not hold, synthetic benchmark on
one machine/one day, platform overrides, and MSRV 1.80 CI not yet run
externally.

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
