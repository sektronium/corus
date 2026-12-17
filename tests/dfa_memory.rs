//! The lazy-DFA caches of all regexes share one process-wide ceiling
//! (CorusDfaMemoryLimit). A state explosion beyond it degrades to the Pike VM
//! (same answers, linear time) instead of growing memory. Own test binary:
//! the ceiling is global.
use corus::regex::{dfa_memory_in_use, set_dfa_memory_limit, Regex};

#[test]
fn dfa_memory_is_capped_globally_and_answers_stay_exact() {
    set_dfa_memory_limit(1 << 20);
    // (a|b)*a(a|b){12}c has ~2^13 DFA states: far beyond 1 MiB
    let pats: Vec<String> = (8..14).map(|n| format!("(a|b)*a(a|b){{{n}}}c")).collect();
    let fast: Vec<Regex> = pats.iter().map(|p| Regex::new(p).unwrap()).collect();
    let slow: Vec<Regex> = pats
        .iter()
        .map(|p| Regex::with_limits(p.as_bytes(), 1 << 20, 0).unwrap())
        .collect();
    let mut seed = 0x9e3779b97f4a7c15u64;
    let mut peak = 0;
    for round in 0..300 {
        let len = 200 + (round * 37) % 3000;
        let input: Vec<u8> = (0..len)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                match seed % 23 {
                    0 => b'c',
                    x if x % 2 == 0 => b'a',
                    _ => b'b',
                }
            })
            .collect();
        for (f, s) in fast.iter().zip(&slow) {
            assert_eq!(f.is_match(&input), s.is_match(&input), "round {round}");
            peak = peak.max(dfa_memory_in_use());
        }
    }
    assert!(peak <= 1 << 20, "DFA memory {peak} > cap");
    assert!(peak > 0);
}
