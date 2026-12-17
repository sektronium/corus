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

### Candidate-hunt fixes (2026-12-17)
- Security: inconclusive evaluation is resolved before any `allow`
  scope; bodies without/unknown Content-Type fall back to inspection
  with an anomaly instead of blinding ARGS; 26 more identity and 10
  more override headers stripped at the edge; persistent-collection
  eviction is segmented so floods cannot flush established counters;
  `setvar` auto-initializes collections from natural identity;
  expansive transform chains are capped before allocating;
  `SecArgumentsLimit` is a true total enforced in phase 1; silent
  SecLang residuals (duplicate singleton actions, unknown macros,
  non-forward `skipAfter`, divergent no-op directives, phase-5
  disruptive actions, ...) are load errors; XML comment/PI content is
  inspectable and malformed forms are parse errors; CONNECT is
  refused 405 by default (`allow_connect` / `--allow-connect` opt-in);
  `t:cmdLine` folds fullwidth shell syntax.
- Performance: capture extraction no longer restarts per position
  (late-match alternation 1.207 s -> tens of microseconds; nested
  counted repetition cliff removed); warm DFA states are shared
  across workers; dynamic-regex cache is bounded by entries and
  bytes; SWAR scans for `@contains`, Aho-Corasick root skipping, and
  detector hot paths (differential-verified, 80,000 cases, 0
  mismatches); proxy dispatch/per-IP/audit lock scope reduced.
- Tests: five new regression/differential suites
  (`tests/fix_*.rs`); suite **295/295** (+3 ignored benches),
  clippy/fmt clean, MSRV 1.80 check clean, CRS harness unchanged at
  5,261/5,265 raw.

### Consolidation (2026-12-17)
- Regex capture spans: the compact capture program no longer emits a
  counted repetition inside an unbounded loop, where re-entry through
  the loop back edge reported a longer leftmost-first span than the
  reference semantics (12 minimized differential cases, now pinned in
  `tests/regex_go_parity.rs`); the is-match program keeps the fast
  counted form everywhere.
- Shared literal scans: static @rx prefilter literals (and short @pm
  phrase lists) are grouped by transformation chain into one
  Aho-Corasick automaton, so a large value is scanned once per chain
  instead of once per rule; verdicts are differential-tested against
  per-rule evaluation (`tests/shared_scan.rs`).
- CLI proxy fails closed on client identity headers by default (edge
  mode, matching the library default); passing them through is the
  explicit `--trusted-chain` opt-in.

### Tests & Documentation
- Added `tests/wave1_regressions.rs` and `tests/wave2_regressions.rs` (**241/241** tests passing under `cargo test --release --locked`).
- Updated `README.md` and `LIMITATIONS.md` with public MSRV 1.80 CI verification status and measured A/B denominators.
