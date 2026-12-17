//! CORUS side of the regex micro-benchmark (see tools/regex_bench).
use corus::regex::Regex;

fn lines(p: &str) -> Vec<String> {
    std::fs::read_to_string(p)
        .unwrap()
        .lines()
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect()
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let nopf = std::env::var("CORUS_NO_PREFILTER").is_ok();
    let pats: Vec<Regex> = lines(&a[1])
        .iter()
        .map(|p| {
            let r = Regex::new(p).unwrap();
            if nopf {
                r.without_prefilter()
            } else {
                r
            }
        })
        .collect();
    let ins = lines(&a[2]);
    let iters = 2000;
    let mut matches = 0usize;
    let t = std::time::Instant::now();
    for _ in 0..iters {
        for re in &pats {
            for i in &ins {
                if re.is_match(i.as_bytes()) {
                    matches += 1;
                }
            }
        }
    }
    let el = t.elapsed();
    let ops = iters * pats.len() * ins.len();
    let tag = if nopf { " (no prefilter)" } else { "" };
    println!(
        "corus-regex{tag}: {ops} ops, {} matches, {:.1} ns/op",
        matches / iters,
        el.as_nanos() as f64 / ops as f64
    );
}
