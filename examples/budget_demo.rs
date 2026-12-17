//! Worst-case CPU per transaction with and without CorusTimeBudget.
//! cargo run --release --example budget_demo
use corus::Waf;
use std::time::Instant;

fn run(budget_ms: u64, rules: &str, body: &[u8]) -> (f64, bool, String) {
    let w = Waf::new(&format!(
        "SecRuleEngine On\nSecRequestBodyAccess On\nSecRequestBodyLimit 8000000\n\
         SecRequestBodyNoFilesLimit 8000000\nCorusTimeBudget {budget_ms}\n{rules}"
    ))
    .unwrap();
    let mut tx = w.new_transaction();
    let t0 = Instant::now();
    tx.process_uri(b"/", "POST", "HTTP/1.1");
    tx.add_request_header(b"Content-Type", b"application/x-www-form-urlencoded");
    let mut it = tx.process_request_headers();
    if it.is_none() {
        it = tx.write_request_body(body);
    }
    if it.is_none() {
        it = tx.process_request_body();
    }
    let ms = t0.elapsed().as_secs_f64() * 1e3;
    let st = it
        .map(|i| format!("{} {}", i.status, i.data))
        .unwrap_or_else(|| "pass".into());
    (
        ms,
        tx.collection("PARSER_ANOMALIES")
            .iter()
            .any(|(k, _)| *k == b"time_budget_exhausted"),
        st,
    )
}

fn main() {
    // DFA state explosion: the lazy DFA thrashes and the Pike VM takes over
    // (linear, but with a large constant): the known "slow regex" class.
    let rules: String = (14..24)
        .map(|n| format!("SecRule ARGS:x \"@rx (a|b)*a(a|b){{{n}}}c\" \"id:{n},phase:2,pass,nolog\"\n"))
        .collect();
    let mut seed = 7u64;
    let mut body = b"x=".to_vec();
    body.extend((0..(1usize << 20)).map(|_| {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        if (seed >> 33) & 1 == 0 {
            b'a'
        } else {
            b'b'
        }
    }));
    for budget in [0u64, 250, 50] {
        let (ms, hit, st) = run(budget, &rules, &body);
        println!("CorusTimeBudget {budget:>4} ms -> {ms:8.1} ms, budget hit: {hit}, result: {st}");
    }
}
