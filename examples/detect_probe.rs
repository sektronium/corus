//! Reads hex-encoded inputs (one per line) on stdin and prints
//! `<sqli 0/1> <xss 0/1>` per line. Used by the libinjection
//! differential in tools/hardening/detect_diff.py.
use std::io::BufRead;

fn unhex(s: &str) -> Vec<u8> {
    let b = s.trim().as_bytes();
    let val = |c: u8| match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => 0,
    };
    b.chunks(2)
        .filter(|c| c.len() == 2)
        .map(|c| val(c[0]) * 16 + val(c[1]))
        .collect()
}

fn main() {
    let stdin = std::io::stdin();
    for line in stdin.lock().lines() {
        let line = line.unwrap_or_default();
        let input = unhex(&line);
        println!(
            "{} {}",
            corus::sqli::detect(&input).is_some() as u8,
            corus::xss::detect(&input).is_some() as u8
        );
    }
}
