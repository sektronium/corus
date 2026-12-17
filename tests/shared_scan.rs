//! Shared literal scans (one Aho-Corasick pass per value and transformation
//! chain answers every @rx prefilter of that chain) must not change any
//! verdict: each rule must match exactly when its regex matches the
//! transformed value, for values above and below the shared-scan size.
use corus::regex::Regex;
use corus::transforms::Transform;
use corus::Waf;
use std::collections::BTreeSet;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

const WORDS: &[&str] = &[
    "select", "union", "script", "alert", "passwd", "exec", "onload", "sleep", "drop", "eval",
];
const CHAINS: &[&str] = &[
    "",
    ",t:lowercase",
    ",t:urlDecodeUni",
    ",t:urlDecodeUni,t:lowercase",
    ",t:removeWhitespace",
];

fn pattern(r: &mut Rng) -> String {
    let w = WORDS[r.below(WORDS.len())];
    match r.below(6) {
        0 => w.to_string(),
        1 => format!("(?i){w}\\s*\\("),
        2 => format!("(?:{}|{})", w, WORDS[r.below(WORDS.len())]),
        3 => format!("\\b{w}[^a-z]"),
        4 => format!("(?i)({w})(\\d+)"),
        _ => format!("{w}.{{0,8}}{}", WORDS[r.below(WORDS.len())]),
    }
}

fn value(r: &mut Rng, big: bool) -> String {
    let mut v = String::new();
    let target = if big { 1024 + r.below(6000) } else { r.below(300) };
    while v.len() < target {
        match r.below(9) {
            0 => v.push_str(WORDS[r.below(WORDS.len())]),
            1 => v.push_str(&WORDS[r.below(WORDS.len())].to_uppercase()),
            2 => v.push_str("%20"),
            3 => v.push('('),
            4 => v.push_str(" 42"),
            5 => v.push_str("%53ELECT"),
            _ => v.push_str("lorem ipsum "),
        }
    }
    v
}

#[test]
fn shared_scan_never_changes_a_verdict() {
    let mut r = Rng(0x5DEECE66D);
    for round in 0..60 {
        let nrules = 4 + r.below(12);
        let mut conf = String::from("SecRuleEngine DetectionOnly\nSecRequestBodyAccess On\n");
        let mut rules = Vec::new();
        for i in 0..nrules {
            let p = pattern(&mut r);
            let chain = CHAINS[r.below(CHAINS.len())];
            let neg = r.below(5) == 0;
            let cap = if r.below(3) == 0 { ",capture" } else { "" };
            conf.push_str(&format!(
                "SecRule ARGS \"{}@rx {}\" \"id:{},phase:2,pass,log,t:none{}{}\"\n",
                if neg { "!" } else { "" },
                p,
                100 + i,
                chain,
                cap
            ));
            rules.push((100 + i as i64, p, chain, neg));
        }
        let waf = Waf::new(&conf).unwrap_or_else(|e| panic!("{e}\n{conf}"));
        for _ in 0..8 {
            let nvals = 1 + r.below(3);
            let mut vals = Vec::new();
            for _ in 0..nvals {
                let big = r.below(3) != 0;
                vals.push(value(&mut r, big));
            }
            let body = vals
                .iter()
                .enumerate()
                .map(|(i, v)| format!("a{i}={v}"))
                .collect::<Vec<_>>()
                .join("&");
            let mut tx = waf.new_transaction();
            tx.process_uri(b"/", "POST", "HTTP/1.1");
            tx.add_request_header(b"Content-Type", b"application/x-www-form-urlencoded");
            assert!(tx.process_request_headers().is_none());
            let _ = tx.write_request_body(body.as_bytes());
            let _ = tx.process_request_body();
            let got: BTreeSet<i64> = tx.matched_rules().iter().map(|m| m.id).collect();
            // expected: evaluate each rule directly on the decoded values
            let mut want = BTreeSet::new();
            for (id, p, chain, neg) in &rules {
                let re = Regex::new(p).unwrap();
                let ts: Vec<Transform> = chain
                    .split(",t:")
                    .filter(|t| !t.is_empty())
                    .map(|t| Transform::from_name(t).unwrap())
                    .collect();
                let mut hit = false;
                for v in &vals {
                    // the urlencoded parser decodes the value once (as the WAF does)
                    let mut cur = Transform::UrlDecode.apply(v.as_bytes()).into_owned();
                    for t in &ts {
                        cur = t.apply(&cur).into_owned();
                    }
                    if re.is_match(&cur) != *neg {
                        hit = true;
                    }
                }
                if hit {
                    want.insert(*id);
                }
            }
            assert_eq!(
                got,
                want,
                "round {round}\n{conf}\nbody={}",
                &body[..body.len().min(300)]
            );
        }
    }
}

fn run_args(waf: &Waf, body: &str) -> BTreeSet<i64> {
    let mut tx = waf.new_transaction();
    tx.process_uri(b"/", "POST", "HTTP/1.1");
    tx.add_request_header(b"Content-Type", b"application/x-www-form-urlencoded");
    assert!(tx.process_request_headers().is_none());
    let _ = tx.write_request_body(body.as_bytes());
    let _ = tx.process_request_body();
    tx.matched_rules().iter().map(|m| m.id).collect()
}

#[test]
fn shared_scan_built_and_pm_neg_capture_agree_on_large_values() {
    // Same chain (t:none) for every rule: @rx, negated @rx, capture @rx
    // and a short @pm must all be answered by the shared scan on values
    // above the shared-scan threshold, with unchanged verdicts.
    let conf = "SecRuleEngine DetectionOnly\nSecRequestBodyAccess On\n\
        SecRule ARGS \"@rx (?i)select\\s+from\" \"id:1,phase:2,pass,log,t:none\"\n\
        SecRule ARGS \"!@rx (?i)union\\s+select\" \"id:2,phase:2,pass,log,t:none\"\n\
        SecRule ARGS \"@rx (?i)(script)(\\d+)\" \"id:3,phase:2,pass,log,t:none,capture\"\n\
        SecRule ARGS \"@pm passwd shadow\" \"id:4,phase:2,pass,log,t:none\"\n\
        SecRule ARGS \"@rx (?i)onload\\s*=\" \"id:5,phase:2,pass,log,t:none,multimatch\"\n";
    let waf = Waf::new(conf).unwrap();
    let (automata, sets, bytes) = waf.shared_scan_stats();
    assert!(automata >= 1 && sets >= 4 && bytes > 0, "{automata} {sets} {bytes}");
    let pad = "lorem+".repeat(200); // > 256 B, no literal of any rule
                                    // benign large: only the negated rule fires
    assert_eq!(run_args(&waf, &format!("a={pad}")), BTreeSet::from([2]));
    // hostile large: 1,3,4 fire; negated 2 does not (union select present)
    let body = format!("a={pad}SELECT+FROM+union+select+script42+passwd+onload=");
    assert_eq!(run_args(&waf, &body), BTreeSet::from([1, 3, 4, 5]));
    // small values keep the per-regex path, same verdicts
    assert_eq!(run_args(&waf, "a=hello"), BTreeSet::from([2]));
    assert_eq!(run_args(&waf, "a=select+from"), BTreeSet::from([1, 2]));
}

#[test]
fn shared_scan_cache_never_leaks_across_transactions() {
    // Transactions recycle buffers on the same thread: a cached bitset
    // from one transaction must never answer the next one.
    let conf = "SecRuleEngine DetectionOnly\nSecRequestBodyAccess On\n\
        SecRule ARGS \"@rx (?i)select\" \"id:1,phase:2,pass,log,t:none\"\n\
        SecRule ARGS \"@rx (?i)union\" \"id:2,phase:2,pass,log,t:none\"\n";
    let waf = Waf::new(conf).unwrap();
    let pad = "x".repeat(600);
    for _ in 0..4 {
        assert_eq!(run_args(&waf, &format!("a={pad}select")), BTreeSet::from([1]));
        assert_eq!(run_args(&waf, &format!("a={pad}")), BTreeSet::new());
        assert_eq!(run_args(&waf, &format!("a={pad}union")), BTreeSet::from([2]));
        assert_eq!(run_args(&waf, &format!("a={pad}")), BTreeSet::new());
    }
}
