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

### Measured evolution documented (2026-12-17/18)
- Added `BENCHMARKS.md`: version ladder (`ba61caf` 241/241 ->
  consolidation 303/303 -> merge review 319/319), CRS paranoia-level
  ladder on go-ftw (PL1 3,593 · PL2 4,760 · PL3 5,289 · PL4 5,336
  raw, denominator 5,340; PL4 5,340/5,340 with corrected CONNECT-405
  override; failure sets nested PL3 subset PL2 subset PL1, 0 new
  failures), latency evolution on the 502-case corpus with the
  declared unresolved 12-18% relative p50 regression candidate
  (one machine per tree, attribution not closed), targeted gains,
  losses/trade-offs, and what was not tested.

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

### Merge review (2026-12-17, against `de742cb`)
- `@detectXSS` is linear again: every `<tag` inside an unclosed tag
  restarted an attribute scan to the end of the input (64 KiB of `<a `
  3.2 s, 256 KiB 55.5 s; with the default budget each such request
  burned 1 s of CPU and ended in 503). Attribute scans now share a
  memo keyed by position, tag class and `<link>` flags (exact: a
  `<link>`/`<form>`/`<base>`/`<meta>` scan never stops where an
  ordinary tag's scan passed), inactive until the scans have re-read
  the input once, so small payloads pay nothing (no allocation).
  256 KiB of any of 16 hostile patterns: 3–14 ms. Verdicts identical
  to `de742cb` on 1,200,000 random markup cases.
- Aho-Corasick (`@pm`, regex literal prefilter): states renumbered so
  a match is one compare on the load chain (no flag masking), short
  values take a plain loop, and root skipping gives up after a few
  short skips per 8 KiB chunk (dense text stopped paying a probe per
  starter byte); values of any length are skipped when every starter
  is a byte ordinary text rarely holds (`<`, `%`, `'`, ...). Versus
  `de742cb` (108 points): short values 1.16–1.58x, long dense text
  mean 1.95x, short values with rare starters mean 3.0x (up to 6.8x),
  long values with rare starters at parity (mean 1.02x); differential
  vs `de742cb`, the r4 automaton and a naive matcher: 320,000 cases,
  0 divergences.
- SESSION/USER (any persistent collection) without identity no longer
  fails closed on every first visit: the collection is transient for
  that transaction (never persisted, `persist_not_initialized`
  anomaly kept). `CorusPersistNoIdentity Block` restores the old 400.
  Fixed: `setsid`/`setuid`/`initcol` expanding to an empty key opened
  one record shared by every such client (six anonymous requests ->
  429 for every later first visit).
- `CorusTransformGrowthLimit` (default 32, 1..4096; floor 1 MiB and
  ceiling 64 MiB unchanged) lets rulesets with legitimate expansive
  chains raise the fail-closed growth cap.
- Dynamic-regex cache: random eviction instead of LRU (rotating 160
  patterns through 128 slots: ~63% hits instead of 0%; 200: ~38%),
  O(1) hits (no reordering memmove), running byte sums.
- `CorusXmlCommentsAsText On` also offers XML comment/PI content under
  `XML:/*`, so CRS-style rules alone inspect it (default off: exact
  XPath semantics, content under `//comment()`/
  `//processing-instruction()` with an anomaly).
- Re-verified: full regex differential vs Go `regexp` (322,200
  cases, 4 generators; the only 2 divergences are a Go `regexp/syntax` factoring bug
  that treats `(?i:a)` and `A` as the same prefix -- CORUS agrees with
  Python `re`), CRS ids and scores identical to `de742cb` on 535
  cases x PL1/PL4; suite **319/319** + 3 ignored on the integrated tree (review +
  VM candidates), clippy/fmt clean. Integration note: the transform
  growth cap keeps the deterministic 403 answer (only the time
  budget answers 503), and `CorusTransformGrowthLimit` raises that
  same cap.

### Tests & Documentation
- Added `tests/wave1_regressions.rs` and `tests/wave2_regressions.rs` (**241/241** tests passing under `cargo test --release --locked`).
- Updated `README.md` and `LIMITATIONS.md` with public MSRV 1.80 CI verification status and measured A/B denominators.
