//! Differential harness (CORUS side). Same I/O format as tools/regex_diff/main.go.
use corus::regex::Regex;
use std::collections::HashMap;
use std::io::{BufRead, Write};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap_or(0))
        .collect()
}

fn main() {
    let stdin = std::io::stdin();
    let mut out = std::io::BufWriter::new(std::io::stdout());
    let mut cache: HashMap<Vec<u8>, Option<Regex>> = HashMap::new();
    for line in stdin.lock().lines() {
        let line = line.unwrap();
        let mut it = line.splitn(2, '\t');
        let p = unhex(it.next().unwrap_or(""));
        let input = unhex(it.next().unwrap_or(""));
        let re = cache.entry(p.clone()).or_insert_with(|| Regex::from_bytes(&p).ok());
        match re {
            None => writeln!(out, "E").unwrap(),
            Some(re) => {
                let m = re.is_match(&input);
                let f = re.find(&input);
                if m != f.is_some() {
                    writeln!(out, "INCONSISTENT is_match={m} find={f:?}").unwrap();
                } else if let Some((s, e)) = f {
                    writeln!(out, "1 {s} {e}").unwrap();
                } else {
                    writeln!(out, "0").unwrap();
                }
            }
        }
    }
}
