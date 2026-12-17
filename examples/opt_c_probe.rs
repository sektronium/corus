//! Arm C: reproduces the anchored captures no-match residual + component p50.
use corus::regex::Regex;
use std::time::Instant;

fn bench(label: &str, iters: usize, mut f: impl FnMut() -> bool) {
    for _ in 0..3 {
        std::hint::black_box(f());
    }
    let mut times: Vec<u128> = Vec::with_capacity(iters);
    let mut acc = 0usize;
    for _ in 0..iters {
        let t = Instant::now();
        acc += f() as usize;
        times.push(t.elapsed().as_nanos());
    }
    times.sort_unstable();
    let p50 = times[times.len() / 2] as f64 / 1000.0;
    let mean = times.iter().sum::<u128>() as f64 / iters as f64 / 1000.0;
    println!("{label}: iters={iters} true={acc} p50={p50:.2}us mean={mean:.2}us");
}

fn main() {
    let anchored = Regex::new("^(a{1,100}){1,100}$").unwrap();
    let unanchored = Regex::new("(a{1,100}){1,100}$").unwrap();
    let matching = vec![b'a'; 4000];
    let mut bang = vec![b'a'; 4000];
    bang.push(b'!');
    // no-match by excess: 10001 a's (> 100*100)
    let too_many = vec![b'a'; 10_001];
    println!(
        "anchored insts={} prefilter={}",
        anchored.num_insts(),
        anchored.has_prefilter()
    );
    bench("anch is_match match  ", 200, || anchored.is_match(&matching));
    bench("anch is_match no     ", 200, || anchored.is_match(&bang));
    bench("anch captures match  ", 200, || anchored.captures(&matching).is_some());
    bench("anch captures no     ", 50, || anchored.captures(&bang).is_some());
    bench("anch captures excess ", 50, || anchored.captures(&too_many).is_some());
    bench("unanch captures no   ", 200, || unanchored.captures(&bang).is_some());
    bench("unanch captures match", 200, || {
        unanchored.captures(&matching).is_some()
    });

    // Anchored variants: lazy, non-capturing, class, counted alternation
    for (p, inp) in [
        ("^(a{1,100}?){1,100}$", &bang),
        ("^(?:a{1,100}){1,100}$", &bang),
        ("^([a-z]{1,100}){1,100}$", &bang),
        ("^(a{2,100}){1,100}$", &bang),
        ("^(a{1,100}){1,100}b$", &matching),
    ] {
        let r = Regex::new(p).unwrap();
        bench(&format!("anch captures no {p}"), 20, || r.captures(inp).is_some());
        bench(&format!("anch is_match no {p}"), 100, || r.is_match(inp));
    }

    // component p50: CRS-like rule + benign/hostile
    let crs = Regex::new(r"(?i)(union\s+(all\s+)?select|select\s+.+\s+from)").unwrap();
    let hostile = b"1 UNION ALL SELECT password FROM users -- ".repeat(4);
    bench("crs captures match", 20_000, || crs.captures(&hostile).is_some());
    bench("crs captures no   ", 20_000, || {
        crs.captures(b"hello world, benign request").is_some()
    });
    bench("crs is_match no   ", 20_000, || {
        crs.is_match(b"hello world, benign request")
    });
}
