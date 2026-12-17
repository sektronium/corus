//! Wave 1 regression tests: cached DFA start/EOI state accuracy and
//! sharded regex cache concurrency.
use corus::regex::Regex;
use std::sync::Arc;

#[test]
fn dfa_cached_start_and_eoi_match_anchors_and_boundaries() {
    let cases = [
        (
            r"^abc$",
            vec![
                (b"".as_slice(), false),
                (b"abc".as_slice(), true),
                (b"abcd".as_slice(), false),
                (b"xabc".as_slice(), false),
            ],
        ),
        (
            r"(?m)^foo$",
            vec![
                (b"foo".as_slice(), true),
                (b"bar\nfoo\nbaz".as_slice(), true),
                (b"foobar".as_slice(), false),
            ],
        ),
        (
            r"\bselect\b",
            vec![
                (b"select".as_slice(), true),
                (b"select 1".as_slice(), true),
                (b"selected".as_slice(), false),
                (b"".as_slice(), false),
            ],
        ),
        (
            r"\Ahello\z",
            vec![
                (b"hello".as_slice(), true),
                (b"hello\n".as_slice(), false),
                (b"\nhello".as_slice(), false),
            ],
        ),
        (
            r"^$",
            vec![
                (b"".as_slice(), true),
                (b"\n".as_slice(), false),
                (b"a".as_slice(), false),
            ],
        ),
    ];
    for (pat, inputs) in &cases {
        let re = Regex::new(pat).unwrap();
        let raw = Regex::new(pat).unwrap().without_prefilter();
        // Run multiple rounds so start + EOI caches are warm on round >= 1.
        for round in 0..4 {
            for (inp, want) in inputs {
                assert_eq!(re.is_match(inp), *want, "pat={pat} round={round} inp={inp:?}");
                assert_eq!(raw.is_match(inp), *want, "raw pat={pat} round={round} inp={inp:?}");
            }
        }
    }
}

#[test]
fn sharded_regex_pool_concurrent_verdicts_stay_exact() {
    let re = Arc::new(Regex::new(r"(?i)\b(?:union\s+select|drop\s+table|sleep\s*\()").unwrap());
    let hs: Vec<_> = (0..16)
        .map(|tid| {
            let r = re.clone();
            std::thread::spawn(move || {
                for i in 0..500 {
                    let atk = format!("id={tid}&q=1 UNION SELECT {i}");
                    let ok = format!("id={tid}&q=hello world {i}");
                    assert!(r.is_match(atk.as_bytes()));
                    assert!(!r.is_match(ok.as_bytes()));
                }
            })
        })
        .collect();
    for h in hs {
        h.join().unwrap();
    }
}
