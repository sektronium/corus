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
