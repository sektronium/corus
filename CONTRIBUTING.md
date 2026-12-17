# Contributing

- Every fix starts with a failing test that reproduces the defect.
- Never loosen fail-closed behavior to make a test pass; a platform
  divergence becomes a documented override, not a silent exception.
- Invariants: zero external dependencies, `#![forbid(unsafe_code)]`,
  `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check`
  clean, Rust ≥ 1.80.
- Changes to defaults, limits, or policy only with a measured A/B
  (same harness, same machine, same day), including negative results.
- Every number in a PR states machine, date, and command; scores
  always carry their denominator.
- Do not edit a test expectation to make the suite pass: fix the code
  or report the failure.
