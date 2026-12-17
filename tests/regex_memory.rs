//! Memory bounds of the regex engine under concurrency. Single test (one
//! process for this file): it changes process-wide budgets and reads the
//! global counters, which no other test may disturb.
use corus::regex::{backtrack_memory_in_use, dfa_memory_in_use, set_backtrack_memory_limit, Regex, DEFAULT_PROG_LIMIT};
use std::sync::Arc;

fn sql_alternation() -> String {
    let words = [
        "abs",
        "ascii",
        "benchmark",
        "char",
        "concat",
        "count",
        "database",
        "date",
        "decode",
        "elt",
        "extractvalue",
        "format",
        "group_concat",
        "hex",
        "if",
        "ifnull",
        "insert",
        "instr",
        "left",
        "length",
        "load_file",
        "lower",
        "md5",
        "mid",
        "now",
        "ord",
        "position",
        "replace",
        "right",
        "sleep",
        "substr",
        "substring",
        "time",
        "updatexml",
        "upper",
        "user",
        "version",
    ];
    let mut alt = Vec::new();
    for w in words {
        for suffix in ["", "_x", "_y", "_z", "_w", "_v", "_k", "_q", "_j", "_p"] {
            alt.push(format!("{w}{suffix}"));
        }
    }
    format!("(?i)\\b(?:{})\\s*\\(", alt.join("|"))
}

#[test]
fn regex_memory_is_bounded_and_released() {
    // 1. Large literal alternation: DFA-first, never the backtracker-first
    //    path (P3 regression: 30-270x slower on benign traffic).
    let alt = Regex::new(&sql_alternation()).unwrap();
    assert!(alt.num_insts() > 2048, "{}", alt.num_insts());
    assert!(!alt.backtracker_first());
    let nested = Regex::new("(a{1,40}){1,60}$").unwrap();
    assert!(nested.backtracker_first());
    let benign = b"select the best time (morning) to update your user data and format the date; ".repeat(13);
    assert!(alt.is_match(&benign)); // "time (" matches
    #[cfg(not(debug_assertions))]
    {
        let no = b"select the best time to update your user data and format the date; ".repeat(13);
        assert!(!alt.is_match(&no));
        let t = std::time::Instant::now();
        for _ in 0..200 {
            assert!(!alt.is_match(&no));
        }
        let per = t.elapsed() / 200;
        assert!(per.as_micros() < 400, "large alternation no-match: {per:?} per call");
    }

    // 2. Backtracker budget: under a 1 MiB process-wide ceiling the
    //    answer stays exact (compact search fits, or the exact fallback
    //    decides) and every reserved byte comes back.
    set_backtrack_memory_limit(1 << 20);
    let input = vec![b'a'; 4000];
    let base = backtrack_memory_in_use();
    assert_eq!(base, 0);
    // at most 40 x 60 = 2400 a's before $: leftmost match starts at 1600
    let c = nested.captures(&input).expect("matches");
    assert_eq!(c[0], Some((1600, 4000)));
    assert_eq!(backtrack_memory_in_use(), 0);

    // 3. Concurrency cannot multiply backtracker memory: 8 threads, all
    //    correct, budget never leaked.
    let nested = Arc::new(nested);
    let hs: Vec<_> = (0..8)
        .map(|i| {
            let r = nested.clone();
            std::thread::spawn(move || {
                let n = 500 + 100 * i;
                let v = vec![b'a'; n];
                let c = r.captures(&v).expect("matches");
                assert_eq!(c[0], Some((0, n)));
                let mut bad = v.clone();
                bad.push(b'!');
                assert!(r.captures(&bad).is_none());
            })
        })
        .collect();
    for h in hs {
        h.join().unwrap();
    }
    assert_eq!(backtrack_memory_in_use(), 0);

    // 2b. Frame stack is charged and loop-exit frames are compressed:
    //     \w+ captures over 1 MiB would otherwise stack ~16 MiB of
    //     frames per search; the answer stays exact and reserved bytes
    //     come back.
    let word = Regex::new(r"(\w+)").unwrap();
    let big = vec![b'a'; 1 << 20];
    let c = word.captures(&big).expect("matches");
    assert_eq!(c[0], Some((0, 1 << 20)));
    assert_eq!(backtrack_memory_in_use(), 0);

    // 2c. Large alternation captures with the match at the end of
    //     64 KiB: visited growth hits the small per-call ceiling, the
    //     Pike VM finishes exactly, nothing stays reserved.
    let mut late = b"select the best moment to update your user data; ".repeat(1300);
    late.truncate(65_000);
    late.extend_from_slice(b" and sleep(5)");
    let c = alt.captures(&late).expect("matches at the end");
    assert_eq!(&late[c[0].unwrap().0..c[0].unwrap().1], b"sleep(");
    assert_eq!(backtrack_memory_in_use(), 0);
    set_backtrack_memory_limit(64 << 20);

    // 4. Bit-parallel table: built once per regex (not per thread cache),
    //    charged to the DFA budget and released when the regex drops.
    let before = dfa_memory_in_use();
    let thrash = Arc::new(Regex::with_limits(b"(a|b)*a(a|b){12}c", DEFAULT_PROG_LIMIT, 0).unwrap());
    let body: Vec<u8> = (0..20_000u32)
        .map(|i| if (i * 7919) % 3 == 0 { b'a' } else { b'b' })
        .collect();
    let hs: Vec<_> = (0..4)
        .map(|_| {
            let r = thrash.clone();
            let b = body.clone();
            std::thread::spawn(move || assert!(!r.is_match(&b)))
        })
        .collect();
    for h in hs {
        h.join().unwrap();
    }
    let with_table = dfa_memory_in_use() - before;
    assert!(with_table > 0, "table reserved in the budget");
    assert!(with_table <= (2 << 20) + 4096, "a single table: {with_table}");
    assert!(thrash.is_match(b"xxababababababac"));
    drop(thrash);
    assert_eq!(dfa_memory_in_use(), before);
}
