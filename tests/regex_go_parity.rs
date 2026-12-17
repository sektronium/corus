//! Leftmost-first spans must equal Go's regexp spans (the reference @rx
//! semantics). Regression: the compact capture program turned a lazy
//! unbounded repetition inside another loop into a Count instruction,
//! whose re-entry through the loop's back edge is not pruned the way the
//! expanded program prunes its inner loop state, so `(.*?)*x` reported a
//! longer span than Go (12 cases from the differential, minimized; the
//! expected spans are Go's, plus 2 former Go quirks that current Go
//! agrees on).
use corus::regex::Regex;

#[test]
fn lazy_count_inside_loop_matches_go_spans() {
    type Case = (&'static str, &'static str, Option<(usize, usize)>);
    let cases: &[Case] = &[
        ("((.*?)*[a-c])", "_cb", Some((0, 2))),
        ("(([^A]*?())*)b", "-bb", Some((0, 2))),
        ("([^]]*?)*[c]", " cc", Some((0, 2))),
        ("(c|([B_]*?a*))+", "aB_", Some((0, 2))),
        ("(([^a]|[a]*?)*)", "Baa", Some((0, 2))),
        ("(([^a-c]|[a-c]*?)*)", "Abc", Some((0, 2))),
        ("(\\B(?i:[^a-c]|[a-c]*?)*)", " BA", Some((0, 2))),
        ("[a](((.*?)*)\\w)", "a.1b", Some((0, 3))),
        ("((c)((.*?)*)\\w)", "c.ab", Some((0, 3))),
        ("(\\S*?)*([^a-c])", "b-B", Some((0, 2))),
        ("(([a]|[^a]*?))*[^a]{1}", "a9  ", Some((0, 3))),
        ("(\\w*?)*x", "axx", Some((0, 2))),
        // Former Go quirks; current Go agrees with these verdicts.
        ("(?i:a)a|A([^W])", "a ", None),
        ("B|(?i:B)(?:)", "b", Some((0, 1))),
    ];
    for (p, input, want) in cases {
        let r = Regex::new(p).unwrap();
        assert_eq!(r.is_match(input.as_bytes()), want.is_some(), "{p} {input:?}");
        let got = r.captures(input.as_bytes()).and_then(|c| c[0]);
        assert_eq!(got, *want, "{p} on {input:?}");
    }
}

#[test]
fn count_outside_loops_keeps_fast_spans() {
    // Not inside a loop: the compact Count stays (fast path) and the span
    // is Go's.
    let r = Regex::new("(a+)b").unwrap();
    let mut big = vec![b'a'; 200_000];
    big.push(b'b');
    let c = r.captures(&big).expect("matches");
    assert_eq!(c[0], Some((0, 200_001)));
    assert_eq!(c[1], Some((0, 200_000)));
    let lazy = Regex::new("x(.{0,40}?)y").unwrap();
    let c = lazy.captures(b"--x0123y456y").expect("matches");
    assert_eq!(c[0], Some((2, 8)));
}
