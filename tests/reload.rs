//! Hot reload: in-flight transactions keep their rules, a broken reload keeps
//! the old rules, and replaced rule sets are freed (no Close(), no leak).
use corus::regex::dfa_memory_in_use;
use corus::{ReloadableWaf, Waf};

fn rules(word: &str) -> String {
    format!(
        "SecRuleEngine On\nSecRule ARGS \"@rx (?i){word}[a-z]*\\d\" \"id:1,phase:1,deny,status:403\"\n\
         SecRule REQUEST_HEADERS \"@rx (a|b)*a(a|b){{9}}c\" \"id:2,phase:1,pass,nolog\""
    )
}

fn blocked(rw: &ReloadableWaf, q: &str) -> bool {
    let mut tx = rw.new_transaction();
    tx.process_uri(format!("/?q={q}").as_bytes(), "GET", "HTTP/1.1");
    tx.add_request_header(b"X-Noise", b"abababababababbabababababaabababababbab");
    tx.process_request_headers().is_some()
}

#[test]
fn reload_is_atomic_safe_and_leak_free() {
    let rw = ReloadableWaf::new(Waf::new(&rules("alpha")).unwrap());
    assert!(blocked(&rw, "alphaxyz1"));
    let baseline = dfa_memory_in_use();

    // in-flight transaction keeps the rules it started with
    let mut inflight = rw.new_transaction();
    inflight.process_uri(b"/?q=alphaz9", "GET", "HTTP/1.1");
    rw.reload(|| Waf::new(&rules("beta"))).unwrap();
    assert!(inflight.process_request_headers().is_some());
    drop(inflight);
    assert!(blocked(&rw, "betaq7") && !blocked(&rw, "alphaz9"));

    // a reload that does not compile keeps serving the previous rules
    assert!(rw
        .reload(|| Waf::new("SecRule ARGS \"@rx a**\" \"id:9,phase:1,deny\""))
        .is_err());
    assert!(rw.reload(|| Waf::new("SecRuleEngine Bogus")).is_err());
    assert!(blocked(&rw, "betaq7"));
    assert_eq!(rw.generation(), 1);

    // 300 reloads under traffic: DFA caches of replaced rule sets are freed
    for i in 0..300 {
        let w = if i % 2 == 0 { "gamma" } else { "delta" };
        rw.reload(|| Waf::new(&rules(w))).unwrap();
        assert!(blocked(&rw, &format!("{w}k{}", i % 10)));
    }
    let after = dfa_memory_in_use();
    println!("DFA bytes in use: baseline={baseline} after-300-reloads={after}");
    assert!(
        after <= baseline.max(1) * 3,
        "DFA memory grew across reloads: {baseline} -> {after}"
    );
    assert_eq!(rw.generation(), 301);
}
