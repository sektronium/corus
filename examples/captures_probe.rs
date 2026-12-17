//! Probe of the captures/PikeVM residual with nested bounded repetition.
//! The pattern (a{1,100}){1,100}$ expands to ~20k instructions, no prefilter.
//! Measures is_match and captures matching and not matching, n=4000,
//! plus a hostile CRS-like rule that matches (double-scan cost).
use corus::regex::Regex;
use std::time::Instant;

fn bench(label: &str, iters: usize, mut f: impl FnMut() -> bool) {
    // warmup (warms the DFA/Pike cache)
    for _ in 0..3 {
        std::hint::black_box(f());
    }
    let mut acc = 0usize;
    let t = Instant::now();
    for _ in 0..iters {
        acc += f() as usize;
    }
    let el = t.elapsed();
    println!(
        "{label}: {iters} iters, {acc} true, total {:?}, {:.2} us/op",
        el,
        el.as_nanos() as f64 / iters as f64 / 1000.0
    );
}

fn main() {
    let re = Regex::new("(a{1,100}){1,100}$").unwrap();
    println!("insts={} prefilter={}", re.num_insts(), re.has_prefilter());
    let matching = vec![b'a'; 4000];
    let mut non_matching = vec![b'a'; 4000];
    non_matching.push(b'!');
    bench("is_match match   ", 200, || re.is_match(&matching));
    bench("is_match no-match", 200, || re.is_match(&non_matching));
    bench("captures match   ", 20, || re.captures(&matching).is_some());
    bench("captures no-match", 20, || re.captures(&non_matching).is_some());

    // Hostile CRS-like rule that matches (capture on the hot path).
    let crs = Regex::new(r"(?i)(union\s+(all\s+)?select|select\s+.+\s+from)").unwrap();
    let hostile = b"1 UNION ALL SELECT password FROM users -- ".repeat(4);
    bench("crs captures match", 20_000, || crs.captures(&hostile).is_some());
    bench("crs captures no   ", 20_000, || {
        crs.captures(b"hello world, benign request").is_some()
    });
}
