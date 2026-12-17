//! Pathological DFA-state-explosion regexes: default engine vs DFA budget 0
//! (forces the bit-parallel / Pike VM fallback path).
use corus::regex::Regex;
use std::time::Instant;

fn main() {
    let mut seed = 7u64;
    let body: Vec<u8> = (0..(1usize << 20))
        .map(|_| {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            if (seed >> 33) & 1 == 0 {
                b'a'
            } else {
                b'b'
            }
        })
        .collect();
    for n in [14, 18, 23] {
        let p = format!("(a|b)*a(a|b){{{n}}}c");
        let r = Regex::new(&p).unwrap();
        let t0 = Instant::now();
        let m = r.is_match(&body);
        let a = t0.elapsed();
        let v = Regex::with_limits(p.as_bytes(), 1 << 20, 0).unwrap();
        let t0 = Instant::now();
        let m2 = v.is_match(&body);
        let b = t0.elapsed();
        println!("n={n}: default {a:?} ({m}), fallback-only {b:?} ({m2})");
    }
}
