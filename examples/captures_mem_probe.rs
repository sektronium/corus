//! Peak RSS and time of concurrent captures: a CRS-like capture rule
//! (large alternation) over 64 KiB values whose match sits at the end.
//! usage: cargo run --release --example captures_mem_probe [threads]
use corus::regex::{backtrack_memory_in_use, Regex};
use std::sync::Arc;
use std::time::Instant;

fn hwm_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmHWM:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse().ok())
        })
        .unwrap_or(0)
}

fn main() {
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
        for s in ["", "_a", "_b", "_c", "_d", "_e", "_f"] {
            alt.push(format!("{w}{s}"));
        }
    }
    let re = Arc::new(Regex::new(&format!("(?i)\\b(?:{})\\s*\\(", alt.join("|"))).unwrap());
    let mut input = b"select the best moment to update your user data and format the date; ".repeat(950);
    input.truncate(65_000);
    input.extend_from_slice(b" and sleep(5)");
    let input = Arc::new(input);
    let threads: usize = std::env::args().nth(1).and_then(|a| a.parse().ok()).unwrap_or(8);
    let base = hwm_kib();
    let t0 = Instant::now();
    let hs: Vec<_> = (0..threads)
        .map(|_| {
            let (re, input) = (re.clone(), input.clone());
            std::thread::spawn(move || {
                for _ in 0..10 {
                    assert!(re.captures(&input).is_some());
                }
            })
        })
        .collect();
    for h in hs {
        h.join().unwrap();
    }
    let el = t0.elapsed().as_secs_f64() * 1e3;
    println!(
        "insts={} threads={threads} calls={} | {:.1} ms ({:.2} ms/call) | peak RSS +{} MiB | backtracker in use at end: {} B",
        re.num_insts(),
        threads * 10,
        el,
        el / (threads * 10) as f64,
        hwm_kib().saturating_sub(base) / 1024,
        backtrack_memory_in_use()
    );
}
