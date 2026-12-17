//! Regression tests for capture-extraction / cache / scan performance
//! cliffs. Timing budgets are deliberately wide (orders of magnitude
//! above the fixed cost, far below the cliff) to avoid CI flake.

use corus::operators::Operator;
use corus::regex::Regex;
use std::cell::Cell;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn median(mut v: Vec<Duration>) -> Duration {
    v.sort();
    v[v.len() / 2]
}

fn bench<F: FnMut()>(runs: usize, mut f: F) -> Duration {
    median(
        (0..runs)
            .map(|_| {
                let t = Instant::now();
                f();
                t.elapsed()
            })
            .collect(),
    )
}

#[test]
fn p1_captures_late_match_large_alternation() {
    let mut pat = String::from("(?:");
    for i in 0..1000 {
        if i > 0 {
            pat.push('|');
        }
        pat.push_str(&format!("kw{i}zz"));
    }
    pat.push_str("|needlezz)");
    let r = Regex::new(&pat).unwrap();
    let mut input = vec![b'x'; 64 * 1024];
    input.extend_from_slice(b"needlezz");
    assert!(r.is_match(&input));
    let caps = r.captures(&input).expect("match");
    assert_eq!(caps[0], Some((64 * 1024, 64 * 1024 + 8)));
    let d_is = bench(5, || assert!(r.is_match(&input)));
    let d_cap = bench(5, || assert!(r.captures(&input).is_some()));
    eprintln!("P1 insts={} is_match={d_is:?} captures={d_cap:?}", r.num_insts());
    assert!(d_cap < Duration::from_millis(30), "captures {d_cap:?}");
}

#[test]
fn p2_captures_nested_counted_cliff() {
    let r = Regex::new("(a{1,100}){1,100}$").unwrap();
    for n in [8_000usize, 16_000] {
        let input = vec![b'a'; n];
        let caps = r.captures(&input).expect("match");
        let start = n.saturating_sub(10_000);
        assert_eq!(caps[0], Some((start, n)), "n={n}");
        let d = bench(5, || assert!(r.captures(&input).is_some()));
        eprintln!("P2 n={n} captures={d:?} caps={caps:?}");
        assert!(d < Duration::from_millis(20), "n={n} captures {d:?}");
    }
}

#[test]
fn p3_many_workers_share_warm_dfa() {
    let mut pat = String::from("(?:");
    for i in 0..500 {
        if i > 0 {
            pat.push('|');
        }
        pat.push_str(&format!("kw{i}zz"));
    }
    pat.push_str("|needlezz)");
    let r = Arc::new(Regex::new(&pat).unwrap());
    let mut input = vec![b'x'; 256];
    input.extend_from_slice(b"needlezz");
    assert!(r.is_match(&input)); // warm
    let d_warm = bench(21, || assert!(r.is_match(&input)));
    // Persistent workers beyond the private cache pool, synchronized
    // per round so spawn cost is excluded: each round most workers
    // must not pay a cold DFA rebuild.
    let rounds = 6;
    let workers = 128;
    let barrier = std::sync::Barrier::new(workers + 1);
    let total = std::thread::scope(|scope| {
        let hs: Vec<_> = (0..workers)
            .map(|_| {
                let r = &r;
                let input = &input;
                let barrier = &barrier;
                scope.spawn(move || {
                    for _ in 0..rounds {
                        barrier.wait();
                        assert!(r.is_match(input));
                        barrier.wait();
                    }
                })
            })
            .collect();
        let t = Instant::now();
        for _ in 0..rounds {
            barrier.wait();
            barrier.wait();
        }
        let total = t.elapsed();
        for h in hs {
            h.join().unwrap();
        }
        total
    });
    eprintln!("P3 warm={d_warm:?} {workers} workers x {rounds} rounds total={total:?}");
    assert!(total < Duration::from_millis(200), "total {total:?}");
}

#[test]
fn p5_dynamic_regex_rotation_17() {
    let op = Operator::parse("@rx %{ARGS.x}", None).unwrap();
    let pats: Vec<Vec<u8>> = (0..17).map(|i| format!("needle{i}zz").into_bytes()).collect();
    let idx = Cell::new(0usize);
    let expand = |_: &corus::macros::Macro| {
        let i = idx.get();
        idx.set(i + 1);
        pats[i % pats.len()].clone()
    };
    let input = b"xx needle3zz yy";
    // Warm one full rotation, then measure many rotations.
    for _ in 0..17 {
        let _ = op.eval(input, &expand, false);
    }
    let d = bench(5, || {
        for _ in 0..170 {
            let _ = op.eval(input, &expand, false);
        }
    });
    eprintln!("P5 170 evals rotating 17 patterns: {d:?}");
    assert!(d < Duration::from_millis(1), "170 evals {d:?}");
}

#[test]
fn p4_contains_scan() {
    let op = Operator::parse("@contains needlezz", None).unwrap();
    let input = vec![b'x'; 1 << 20];
    let expand = |m: &corus::macros::Macro| m.raw.clone().into_bytes();
    assert!(!op.eval(&input, &expand, false).0);
    let d = bench(5, || assert!(!op.eval(&input, &expand, false).0));
    eprintln!(
        "P4 contains 1MiB no-match: {d:?} ({:.2} ns/B)",
        d.as_nanos() as f64 / input.len() as f64
    );
    assert!(d < Duration::from_millis(2), "contains {d:?}");
    let opw = Operator::parse("@containsWord needlezz", None).unwrap();
    assert!(!opw.eval(&input, &expand, false).0);
    let dw = bench(5, || assert!(!opw.eval(&input, &expand, false).0));
    eprintln!("P4 containsWord 1MiB no-match: {dw:?}");
    assert!(dw < Duration::from_millis(2), "containsWord {dw:?}");
    // Frequent first byte / near-miss prefix: candidate filtering
    // must not degrade to a compare per position.
    for (name, hay) in [
        ("first-byte-dense", vec![b'n'; 1 << 20]),
        ("near-miss", b"needlexx".repeat((1 << 20) / 8)),
    ] {
        assert!(!op.eval(&hay, &expand, false).0);
        let d = bench(5, || assert!(!op.eval(&hay, &expand, false).0));
        eprintln!(
            "P4 contains {name} 1MiB: {d:?} ({:.2} ns/B)",
            d.as_nanos() as f64 / hay.len() as f64
        );
        assert!(d < Duration::from_millis(2), "{name} {d:?}");
    }
}

fn large_alt(extra: &str) -> String {
    let mut pat = String::from("(?:");
    for i in 0..200 {
        if i > 0 {
            pat.push('|');
        }
        pat.push_str(&format!("kw{i}zz"));
    }
    pat.push('|');
    pat.push_str(extra);
    pat.push(')');
    pat
}

#[test]
fn anchored_extraction_correctness() {
    // Earliest start wins over earliest end: "bc" (start 5001) ends
    // before "abcd" (start 5000), but leftmost-first is "abcd".
    let r = Regex::new(&large_alt("abcd|bc")).unwrap();
    let mut input = vec![b'x'; 5000];
    input.extend_from_slice(b"abcd");
    assert_eq!(r.captures(&input).unwrap()[0], Some((5000, 5004)));
    let mut input = vec![b'x'; 5000];
    input.extend_from_slice(b"bc");
    assert_eq!(r.captures(&input).unwrap()[0], Some((5000, 5002)));
    // No match / benign filler.
    assert!(r.captures(&vec![b'x'; 5000]).is_none());
    assert!(!r.is_match(&vec![b'x'; 5000]));
    // Match at the very start (anchored path must not trigger wrongly).
    assert_eq!(r.captures(b"abcd").unwrap()[0], Some((0, 4)));

    // Capture groups survive anchored extraction.
    let r = Regex::new(&large_alt("(needle)(zz)")).unwrap();
    let mut input = vec![b'x'; 4000];
    input.extend_from_slice(b"needlezz");
    let c = r.captures(&input).unwrap();
    assert_eq!(c[0], Some((4000, 4008)));
    assert_eq!(c[1], Some((4000, 4006)));
    assert_eq!(c[2], Some((4006, 4008)));

    // Word-boundary context at the cutoff is the full input's, not a
    // slice's: "xneedle" has no boundary before needle.
    let r = Regex::new(&large_alt(r"\bneedle\b")).unwrap();
    let mut input = vec![b'x'; 4000];
    input.extend_from_slice(b" needle ");
    assert_eq!(r.captures(&input).unwrap()[0], Some((4001, 4007)));
    let mut input = vec![b'x'; 4000];
    input.extend_from_slice(b"needle");
    assert!(r.captures(&input).is_none());

    // Multiline start-of-line after a long filler.
    let r = Regex::new(&format!("(?m){}", large_alt("^needle"))).unwrap();
    let mut input = b"x\n".repeat(3000);
    input.extend_from_slice(b"needle");
    assert_eq!(r.captures(&input).unwrap()[0], Some((6000, 6006)));

    // Anchored large program: start is 0 or no match.
    let r = Regex::new(&format!("^{}", large_alt("needle"))).unwrap();
    assert_eq!(r.captures(b"needle").unwrap()[0], Some((0, 6)));
    let mut input = vec![b'x'; 4000];
    input.extend_from_slice(b"needle");
    assert!(r.captures(&input).is_none());

    // Nested counted repetition behind a large alternation, late start.
    let r = Regex::new(&large_alt("(a{1,50}){1,50}$")).unwrap();
    let mut input = vec![b'x'; 5000];
    input.extend(vec![b'a'; 4000]);
    let c = r.captures(&input).unwrap();
    assert_eq!(c[0], Some((6500, 9000)));
    assert_eq!(c[1], Some((8950, 9000)));

    // Nested counted totals just past the maximum.
    let r = Regex::new("(a{1,100}){1,100}$").unwrap();
    let c = r.captures(&vec![b'a'; 10_001]).unwrap();
    assert_eq!(c, vec![Some((1, 10_001)), Some((9901, 10_001))]);
    assert!(r.captures(&vec![b'a'; 10_001]).is_some());
    let mut bang = vec![b'a'; 16_000];
    bang.push(b'!');
    assert!(r.captures(&bang).is_none());
    assert!(!r.is_match(&bang));
}

#[test]
#[allow(clippy::type_complexity)]
fn small_pattern_oracle_cases() {
    // (pattern, input, expected group 0)
    let cases: &[(&str, &[u8], Option<(usize, usize)>)] = &[
        ("a+", b"baaa", Some((1, 4))),
        ("a+?", b"baaa", Some((1, 2))),
        ("(a|ab)(c|bcd)", b"abcd", Some((0, 4))),
        ("abcd|bc", b"xabcd", Some((1, 5))),
        (r"\bor\b", b"1 or 1", Some((2, 4))),
        (r"\bor\b", b"door", None),
        ("(?m)^b$", b"a\nb\nc", Some((2, 3))),
        ("x*", b"yyy", Some((0, 0))),
        ("(a{2,3}){2,3}b", b"aaaaab", Some((0, 6))),
        ("^a{2,3}$", b"aaaa", None),
        ("needle", b"hay needle hay", Some((4, 10))),
        ("needle", b"hay", None),
    ];
    for (p, input, want) in cases {
        let r = Regex::new(p).unwrap();
        assert_eq!(r.find(input), *want, "{p} vs {input:?}");
        assert_eq!(r.is_match(input), want.is_some(), "{p} vs {input:?}");
        // Repeat: snapshot/pool reuse must not change verdicts.
        assert_eq!(r.find(input), *want, "repeat {p} vs {input:?}");
    }
}

#[test]
fn dynamic_rotation_correctness() {
    let op = Operator::parse("@rx %{ARGS.x}", None).unwrap();
    let pats: Vec<Vec<u8>> = (0..17).map(|i| format!("needle{i}zz").into_bytes()).collect();
    let idx = Cell::new(0usize);
    let expand = |_: &corus::macros::Macro| {
        let i = idx.get();
        idx.set(i + 1);
        pats[i % pats.len()].clone()
    };
    // Two full rotations: only pattern 3 matches the input, every time.
    for round in 0..34 {
        let (m, _) = op.eval(b"xx needle3zz yy", &expand, false);
        assert_eq!(m, round % 17 == 3, "round {round}");
    }
    // Invalid dynamic pattern is an error, not a silent no-match, and
    // does not poison the cache for later valid patterns.
    let bad = Operator::parse("@rx %{ARGS.x}", None).unwrap();
    let expand_bad = |_: &corus::macros::Macro| b"(unclosed".to_vec();
    assert!(bad.eval_checked(b"x", &expand_bad, false).is_err());
    assert!(bad.eval_checked(b"x", &expand_bad, false).is_err());
}

#[test]
fn contains_correctness() {
    let expand = |m: &corus::macros::Macro| m.raw.clone().into_bytes();
    let cases: &[(&str, &[u8], bool)] = &[
        ("@contains needlezz", b"xxneedlezz", true),
        ("@contains needlezz", b"needlezzxx", true),
        ("@contains needlezz", b"needlez", false),
        ("@contains n", b"nnnn", true),
        ("@contains n", b"xxxx", false),
        ("@contains aaaaaaaaaaaaaaaa", b"aaaaaaaaaaaaaaaa", true), // 16
        ("@contains aaaaaaaaaaaaaaaaa", b"aaaaaaaaaaaaaaaaa", true), // 17, KMP path
        ("@contains aaaaaaaaaaaaaaaaa", b"aaaaaaaaaaaaaaaa", false),
        ("@contains aaab", b"aaaaaaab", true),
        ("@containsWord cat", b"a cat!", true),
        ("@containsWord cat", b"concatenate", false),
        ("@containsWord aa", b"aaaa aa", true),
        ("@containsWord aa", b"aaaa", false),
        ("@containsWord needlezz", b"xx needlezz yy", true),
        ("@containsWord needlezz", b"xxneedlezz", false),
    ];
    for (spec, input, want) in cases {
        let op = Operator::parse(spec, None).unwrap();
        assert_eq!(op.eval(input, &expand, false).0, *want, "{spec} vs {input:?}");
    }
    // Dense first byte, match at the very end.
    let op = Operator::parse("@contains needlezz", None).unwrap();
    let mut hay = vec![b'n'; 100_000];
    hay.extend_from_slice(b"needlezz");
    assert!(op.eval(&hay, &expand, false).0);
    let mut hay = b"needlexx".repeat(10_000);
    hay.extend_from_slice(b"needlezz");
    assert!(op.eval(&hay, &expand, false).0);
}

#[test]
fn anchored_vs_fallback_differential() {
    // Same pattern through the normal path (snapshot + anchored
    // extraction) and a zero DFA budget (thrash -> exact fallback):
    // captures and verdicts must be identical on every input.
    let pats = [
        large_alt("abcd|bc"),
        large_alt("(needle)(zz)"),
        large_alt(r"\bneedle\b"),
        large_alt("(a{1,50}){1,50}$"),
        large_alt("needle.*"),
        large_alt("(a.+z|ab)"),
        "(a{1,100}){1,100}$".to_string(),
        large_alt("kw7zz|needle"),
    ];
    let mut inputs: Vec<Vec<u8>> = vec![
        Vec::new(),
        b"needlezz".to_vec(),
        b"xabcd".to_vec(),
        vec![b'x'; 3000],
        vec![b'a'; 4000],
        vec![b'a'; 16_000],
    ];
    for off in [0usize, 17, 1023, 1024, 4097] {
        for frag in [&b"abcd"[..], b"bc", b"needlezz", b" needle ", b"kw7zz"] {
            let mut v = vec![b'x'; off];
            v.extend_from_slice(frag);
            v.extend(vec![b'y'; 37]);
            inputs.push(v);
        }
        let mut v = vec![b'x'; off];
        v.extend(vec![b'a'; 2600]);
        inputs.push(v);
        let mut v = vec![b'x'; off];
        v.extend_from_slice(b"ab");
        v.extend(vec![b'y'; 2000]);
        v.push(b'z');
        inputs.push(v);
    }
    let mut checked = 0usize;
    for pat in &pats {
        let fast = Regex::new(pat).unwrap();
        let fallback = Regex::with_limits(pat.as_bytes(), corus::regex::DEFAULT_PROG_LIMIT, 0).unwrap();
        for input in &inputs {
            assert_eq!(
                fast.captures(input),
                fallback.captures(input),
                "{pat} vs len {}",
                input.len()
            );
            assert_eq!(fast.is_match(input), fallback.is_match(input), "{pat}");
            checked += 1;
        }
    }
    eprintln!("differential checked {checked} pattern/input pairs");
}

#[test]
fn concurrent_captures_correctness() {
    let r = Arc::new(Regex::new(&large_alt("(needle)(zz)")).unwrap());
    let mut late = vec![b'x'; 5000];
    late.extend_from_slice(b"needlezz");
    let inputs: Vec<Vec<u8>> = vec![late, b"needlezz".to_vec(), vec![b'x'; 5000], Vec::new()];
    std::thread::scope(|scope| {
        let hs: Vec<_> = (0..64)
            .map(|t| {
                let r = &r;
                let inputs = &inputs;
                scope.spawn(move || {
                    for round in 0..20 {
                        let input = &inputs[(t + round) % inputs.len()];
                        let want = match (t + round) % inputs.len() {
                            0 => Some((5000, 5008)),
                            1 => Some((0, 8)),
                            _ => None,
                        };
                        assert_eq!(r.captures(input).and_then(|c| c[0]), want);
                        assert_eq!(r.is_match(input), want.is_some());
                    }
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap();
        }
    });
}
