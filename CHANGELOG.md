# Changelog

## 0.1.0 — unreleased

- SecLang/CRS v4 engine in Rust, zero dependencies, custom
  linear-time regex, custom SQLi/XSS detectors, HTTP/1.1 proxy with
  strict RFC 9112 validation.
- Measured CRS compatibility: harness 5,261/5,265 raw, official
  go-ftw 5,336/5,340 raw (100% with documented platform overrides),
  test suite 224/224 on 2026-12-16.
- Standards-compatibility and performance refinements integrated on
  2026-12-17: test suite 236/236 (`cargo test --release`), CRS
  harness unchanged at 5,261/5,265 raw.
- P0–P3 hardening, audit, and refinement integrated, with measurement
  reports and declared limits.
- Apache-2.0 license.

## [Unreleased]

### Performance
- **Zero-allocation warm lazy DFA (`src/regex/dfa.rs`):** cache initial state ID and per-state EOI match verdicts; reuse scratch buffer in `DfaCache::step` (`regex_bench` pure DFA: `275.2` -> `152.5 ns/op`, **-44.6% / 1.80x**; with prefilter: `120.0` -> `98.3 ns/op`, **-18.1%**).
- **Sharded regex cache pool (`src/regex/mod.rs`):** replace single `Mutex` cache pool with 16 cache-line-aligned shards (`#[repr(align(64))]`) indexed per thread to cut multi-core contention.
- **Per-transaction allocation & contention reduction (`src/transaction.rs`, `src/eval.rs`):** lazy `TIME*` (`OnceLock`) and inline `[u8; 24]` `UNIQUE_ID`, inline `SmallPort`, `Cow<'static, [u8]>` defaults/methods/protocols/small counts, batched thread-local TX sequence counter (no `WafInner` false sharing), thread-local `Transaction` buffer recycling on `Drop`, lazy `audit_parts`, and empty-phase/non-cloning `Arc` fast paths (`corus bench` 29-rule baseline, 40k reqs, 3 interleaved rounds vs. `d15b01c`: **+15.0%** 1t, **+18.7%** 4t, **+16.8%** 8t; p50 **-12.2% / -15.7% / -11.5%**).

### Security & Hardening
- **Zero `unwrap()` / `unreachable!()` in production `src/`:** eliminated all remaining production panic-prone calls across `multipart.rs`, `persist.rs`, `regex/backtrack.rs`, `transforms.rs`, and `xss.rs`.
- **CLI proxy & eval hardening (`src/bin/corus.rs`):** exposed `--body-min-rate` (slow-POST mitigation) and `--forwarded-for` (edge header sanitization) in `corus proxy`; hardened `parse_raw` chunked decoder arithmetic with `saturating_add`.

### Tests & Documentation
- Added `tests/wave1_regressions.rs` and `tests/wave2_regressions.rs` (**241/241** tests passing under `cargo test --release --locked`).
- Updated `README.md` and `LIMITATIONS.md` with public MSRV 1.80 CI verification status and measured A/B denominators.
