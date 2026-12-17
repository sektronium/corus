//! Regression tests: persistent-collection bounds, SecLang load validation,
//! sanitize* redaction, selector case sensitivity, reload preserving persist.
use corus::audit::AuditWriter;
use corus::persist::PersistStore;
use corus::rule::SetOp;
use corus::variables::VarKind;
use corus::{ReloadableWaf, Waf};
use std::path::Path;

fn get(w: &Waf, uri: &str) -> (Option<corus::Interruption>, corus::Transaction) {
    let mut tx = w.new_transaction();
    tx.process_connection("10.0.0.1", 5555, "10.0.0.2", 80);
    tx.process_uri(uri.as_bytes(), "GET", "HTTP/1.1");
    tx.add_request_header(b"Host", b"example.com");
    let it = tx.process_request_headers().or_else(|| tx.process_request_body());
    (it, tx)
}

// ---------------------------------------------------------------- persist

#[test]
fn persist_update_respects_record_cap() {
    let s = PersistStore::new(64, 60);
    for i in 0..5000 {
        s.update(VarKind::Ip, format!("k{i}").as_bytes(), b"hits", SetOp::Add, b"1");
    }
    assert!(s.len() <= 64, "update() created {} records with cap 64", s.len());
    for i in 0..5000 {
        s.load(VarKind::Ip, format!("L{i}").as_bytes());
    }
    assert!(s.len() <= 64, "load() created {} records with cap 64", s.len());
}

#[test]
fn persist_zero_max_records_is_clamped_not_unbounded() {
    let s = PersistStore::new(0, 60);
    for i in 0..100 {
        s.update(VarKind::Ip, format!("k{i}").as_bytes(), b"hits", SetOp::Add, b"1");
    }
    assert!(
        s.len() <= 1,
        "max_records=0 must clamp to a tiny bound, got {}",
        s.len()
    );
    assert!(Waf::new("CorusCollectionMaxRecords 0\nSecRule ARGS \"@rx x\" \"id:1,phase:1,deny\"").is_err());
}

#[test]
fn persist_vars_bytes_key_value_caps() {
    let s = PersistStore::new(64, 60);
    s.load(VarKind::Ip, b"1.2.3.4");
    for i in 0..1000 {
        s.update(VarKind::Ip, b"1.2.3.4", format!("v{i}").as_bytes(), SetOp::Set, b"x");
    }
    let snap = s.load(VarKind::Ip, b"1.2.3.4");
    assert!(snap.len() <= 260, "vars per record unbounded: {}", snap.len());

    // 1 MiB value / var name / key are rejected, not stored
    let big = vec![b'A'; 1 << 20];
    s.update(VarKind::Ip, b"1.2.3.4", b"big", SetOp::Set, &big);
    assert!(!s.load(VarKind::Ip, b"1.2.3.4").contains_key(&b"big"[..]));
    s.update(VarKind::Ip, b"1.2.3.4", &big, SetOp::Set, b"x");
    assert!(s.load(VarKind::Ip, b"1.2.3.4").keys().all(|k| k.len() <= 1024));
    let before = s.len();
    s.update(VarKind::Ip, &big, b"hits", SetOp::Set, b"1");
    assert_eq!(s.len(), before, "oversize key created a record");
    assert!(!s.load(VarKind::Ip, &big).contains_key(&b"hits"[..]));

    // rejected oversize write preserves the old value
    s.update(VarKind::Ip, b"9.9.9.9", b"keep", SetOp::Set, b"old");
    s.update(VarKind::Ip, b"9.9.9.9", b"keep", SetOp::Set, &big);
    assert_eq!(
        s.load(VarKind::Ip, b"9.9.9.9").get(&b"keep"[..]).map(|v| v.as_slice()),
        Some(&b"old"[..])
    );

    // total bytes per record bounded even with many medium values
    let s2 = PersistStore::new(64, 60);
    s2.load(VarKind::Ip, b"5.6.7.8");
    let chunk = vec![b'B'; 4096];
    for i in 0..100 {
        s2.update(VarKind::Ip, b"5.6.7.8", format!("w{i}").as_bytes(), SetOp::Set, &chunk);
    }
    let total: usize = s2
        .load(VarKind::Ip, b"5.6.7.8")
        .iter()
        .map(|(k, v)| k.len() + v.len())
        .sum();
    assert!(total <= 128 * 1024, "record bytes unbounded: {total}");
}

#[test]
fn persist_expired_var_not_resurrected_and_stale_expiry_cleared() {
    let s = PersistStore::new(64, 60);
    s.load(VarKind::Ip, b"1.1.1.1");
    s.update(VarKind::Ip, b"1.1.1.1", b"hits", SetOp::Set, b"5");
    s.expire(VarKind::Ip, b"1.1.1.1", b"hits", 0);
    // a later expirevar must not resurrect the expired value
    s.expire(VarKind::Ip, b"1.1.1.1", b"hits", 3600);
    assert!(!s.load(VarKind::Ip, b"1.1.1.1").contains_key(&b"hits"[..]));
    // writing after expiry starts fresh and is not killed by the stale expiry
    s.update(VarKind::Ip, b"1.1.1.1", b"hits", SetOp::Add, b"1");
    assert_eq!(
        s.load(VarKind::Ip, b"1.1.1.1").get(&b"hits"[..]).map(|v| v.as_slice()),
        Some(&b"1"[..])
    );
}

#[test]
fn persist_update_respects_record_ttl() {
    let s = PersistStore::new(64, 1);
    s.update(VarKind::Ip, b"2.2.2.2", b"old", SetOp::Set, b"1");
    std::thread::sleep(std::time::Duration::from_millis(1100));
    s.update(VarKind::Ip, b"2.2.2.2", b"new", SetOp::Set, b"2");
    let snap = s.load(VarKind::Ip, b"2.2.2.2");
    assert!(
        !snap.contains_key(&b"old"[..]),
        "expired record resurrected by update()"
    );
    assert_eq!(snap.get(&b"new"[..]).map(|v| v.as_slice()), Some(&b"2"[..]));
}

#[test]
fn expirevar_giant_secs_does_not_panic() {
    let s = PersistStore::new(64, 60);
    s.load(VarKind::Ip, b"3.3.3.3");
    s.update(VarKind::Ip, b"3.3.3.3", b"hits", SetOp::Set, b"7");
    s.expire(VarKind::Ip, b"3.3.3.3", b"hits", u64::MAX);
    assert_eq!(
        s.load(VarKind::Ip, b"3.3.3.3").get(&b"hits"[..]).map(|v| v.as_slice()),
        Some(&b"7"[..])
    );
    // through SecLang: giant expirevar must not turn into a fail-open bypass
    let w = Waf::new(
        "SecRuleEngine On\n\
         SecAction \"id:1,phase:1,pass,nolog,initcol:ip=%{REMOTE_ADDR},setvar:ip.hits=+1,expirevar:ip.hits=99999999999999999999\"\n\
         SecRule IP:HITS \"@ge 1\" \"id:2,phase:1,deny,status:429\"",
    )
    .unwrap();
    let (it, _) = get(&w, "/");
    assert_eq!(it.map(|i| i.status), Some(429));
}

#[test]
fn corus_time_budget_range_validated_at_load() {
    assert!(Waf::new("CorusTimeBudget 999999999999\nSecRule ARGS \"@rx x\" \"id:1,phase:1,deny\"").is_err());
    assert!(Waf::new("CorusTimeBudget 60001\nSecRule ARGS \"@rx x\" \"id:1,phase:1,deny\"").is_err());
    assert!(Waf::new("CorusTimeBudget 0\nSecRule ARGS \"@rx x\" \"id:1,phase:1,deny\"").is_ok());
    assert!(Waf::new("CorusTimeBudget 60000\nSecRule ARGS \"@rx x\" \"id:1,phase:1,deny\"").is_ok());
}

// ---------------------------------------------------------------- seclang

#[test]
fn include_glob_zero_matches_is_load_error() {
    let dir = std::env::temp_dir().join(format!("corus-inc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let pat = dir.join("*.conf");
    let r = Waf::new(&format!(
        "Include {}\nSecRule ARGS \"@rx x\" \"id:1,phase:1,deny\"",
        pat.display()
    ));
    assert!(r.is_err(), "glob with zero matches must not load silently");
    std::fs::write(dir.join("a.conf"), "SecRule ARGS \"@rx y\" \"id:7,phase:1,deny\"\n").unwrap();
    let w = Waf::new(&format!("Include {}", pat.display())).unwrap();
    assert_eq!(w.rule_count(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn skipafter_unknown_marker_is_load_error() {
    assert!(Waf::new(
        "SecRule ARGS \"@rx x\" \"id:1,phase:1,pass,skipAfter:NOPE\"\nSecRule ARGS \"@rx y\" \"id:2,phase:1,deny\""
    )
    .is_err());
    assert!(Waf::new(
        "SecRule ARGS \"@rx x\" \"id:1,phase:1,pass,skipAfter:END\"\nSecRule ARGS \"@rx y\" \"id:2,phase:1,deny\"\nSecMarker END"
    )
    .is_ok());
    // skipAfter to an existing rule id is also a valid target
    assert!(Waf::new(
        "SecRule ARGS \"@rx x\" \"id:1,phase:1,pass,skipAfter:2\"\nSecRule ARGS \"@rx y\" \"id:2,phase:1,deny\""
    )
    .is_ok());
}

#[test]
fn remove_by_id_tag_msg_unknown_is_load_error() {
    let base = "SecRule ARGS \"@rx x\" \"id:100,phase:1,deny,tag:'attack-xss',msg:'hello world'\"\n";
    assert!(Waf::new(&format!("{base}SecRuleRemoveById 999")).is_err());
    assert!(Waf::new(&format!("{base}SecRuleRemoveById 100")).is_ok());
    assert!(
        Waf::new(&format!("{base}SecRuleRemoveById 90-110")).is_ok(),
        "range with a hit"
    );
    assert!(Waf::new(&format!("{base}SecRuleRemoveByTag nosuchtag")).is_err());
    assert!(Waf::new(&format!("{base}SecRuleRemoveByTag attack-xss")).is_ok());
    assert!(Waf::new(&format!("{base}SecRuleRemoveByMsg nosuchmsg")).is_err());
    assert!(Waf::new(&format!("{base}SecRuleRemoveByMsg hello")).is_ok());
}

#[test]
fn empty_target_is_load_error_but_update_exclusion_ok() {
    assert!(Waf::new("SecRule \"\" \"@rx x\" \"id:1,phase:1,deny\"").is_err());
    assert!(Waf::new("SecRule \"!ARGS:password\" \"@rx x\" \"id:1,phase:1,deny\"").is_err());
    // CRS idiom: adding only an exclusion via UpdateTarget stays valid
    assert!(
        Waf::new("SecRule ARGS \"@rx x\" \"id:1,phase:1,deny\"\nSecRuleUpdateTargetById 1 \"!ARGS:password\"").is_ok()
    );
}

#[test]
fn duplicate_target_specs_deduped() {
    let w = Waf::new(
        "SecRuleEngine On\nSecRule ARGS|ARGS \"@rx x\" \"id:1,phase:1,pass,nolog,setvar:tx.n=+1\"\n\
         SecRule ARGS:a|ARGS:a \"@rx x\" \"id:2,phase:1,pass,nolog,setvar:tx.m=+1\"",
    )
    .unwrap();
    let (_, tx) = get(&w, "/?a=x");
    assert_eq!(tx.tx_var("n"), Some(&b"1"[..]), "ARGS|ARGS doubled actions");
    assert_eq!(tx.tx_var("m"), Some(&b"1"[..]));
}

#[test]
fn directive_arity_validated() {
    for bad in [
        "SecRuleEngine On Extra",
        "SecMarker END EXTRA",
        "SecRule ARGS \"@rx x\" \"id:1,phase:1,deny\" extra",
        "SecAction \"id:1,phase:1,pass\" extra",
        "SecResponseBodyMimeTypesClear x",
        "SecRuleRemoveByTag sometag extra",
        "Include a.conf b.conf",
        "CorusTimeBudget 100 200",
        "SecAuditLogParts ABIJDEFHZ extra",
    ] {
        let src = format!("SecRule ARGS \"@rx x\" \"id:9,phase:1,deny,tag:'sometag'\"\n{bad}");
        assert!(Waf::new(&src).is_err(), "extra args accepted: {bad}");
    }
}

// ---------------------------------------------------------------- sanitize

#[test]
fn sanitize_arg_and_headers_redact_audit_and_error_log() {
    let w = Waf::new(
        "SecRuleEngine On\nSecRequestBodyAccess On\nSecAuditEngine On\nSecAuditLogParts ABIJDEFHZ\n\
         SecRule ARGS:password \"@rx .\" \"id:1,phase:1,pass,log,msg:'login %{ARGS.password}',logdata:'pw=%{MATCHED_VAR}',sanitizeArg:password,sanitizeRequestHeader:Authorization\"\n\
         SecRule ARGS \"@contains supersecret123\" \"id:2,phase:1,pass,log,msg:'matched secret rule'\"",
    )
    .unwrap();
    let mut tx = w.new_transaction();
    tx.process_connection("10.0.0.1", 5555, "10.0.0.2", 80);
    tx.process_uri(b"/login?password=supersecret123&user=bob", "POST", "HTTP/1.1");
    tx.add_request_header(b"Host", b"example.com");
    tx.add_request_header(b"Authorization", b"Bearer toksecret456");
    tx.add_request_header(b"Content-Type", b"application/x-www-form-urlencoded");
    tx.process_request_headers();
    tx.write_request_body(b"password=supersecret123&user=bob");
    tx.process_request_body();
    tx.add_response_header(b"Content-Type", b"text/html");
    tx.process_response_headers(200, "HTTP/1.1");
    tx.process_response_body();
    tx.process_logging();
    let j = tx.audit_json();
    assert!(!j.contains("supersecret123"), "secret in audit_json: {j}");
    assert!(!j.contains("toksecret456"), "header secret in audit_json: {j}");
    assert!(j.contains("bob"), "non-secret data kept: {j}");
    let lines = tx.error_log_lines().join("\n");
    assert!(!lines.contains("supersecret123"), "secret in error log: {lines}");
    assert!(
        !lines.contains("password=supersecret"),
        "secret in error log uri: {lines}"
    );
}

#[test]
fn sanitize_matched_and_response_header() {
    let w = Waf::new(
        "SecRuleEngine On\nSecResponseBodyAccess On\nSecAuditEngine On\n\
         SecRule ARGS \"@contains matchedsecret789\" \"id:1,phase:1,pass,log,msg:'m %{MATCHED_VAR}',sanitizeMatched\"\n\
         SecRule RESPONSE_HEADERS:Set-Cookie \"@rx .\" \"id:2,phase:3,pass,log,msg:'cookie',sanitizeResponseHeader:Set-Cookie\"",
    )
    .unwrap();
    let mut tx = w.new_transaction();
    tx.process_uri(b"/?q=matchedsecret789", "GET", "HTTP/1.1");
    tx.add_request_header(b"Host", b"example.com");
    tx.process_request_headers();
    tx.process_request_body();
    tx.add_response_header(b"Content-Type", b"text/html");
    tx.add_response_header(b"Set-Cookie", b"session=cookiesecret000; HttpOnly");
    tx.process_response_headers(200, "HTTP/1.1");
    tx.write_response_body(b"<html>ok</html>");
    tx.process_response_body();
    tx.process_logging();
    let j = tx.audit_json();
    assert!(!j.contains("matchedsecret789"), "matched secret in audit: {j}");
    assert!(!j.contains("cookiesecret000"), "response header secret in audit: {j}");
    let lines = tx.error_log_lines().join("\n");
    assert!(
        !lines.contains("matchedsecret789"),
        "matched secret in error log: {lines}"
    );
}

#[test]
fn audit_writer_errors_are_counted() {
    let w = AuditWriter::open(Path::new("/dev/full")).unwrap();
    assert!(!w.write("{\"x\":1}"), "write to /dev/full must report failure");
    assert!(w.error_count() >= 1);
    assert!(w.last_error().is_some());
}

// ---------------------------------------------------------------- selectors

#[test]
fn selector_keys_case_sensitive_except_headers_and_tx() {
    // exclusion ARGS:!password must not exclude Password
    let w =
        Waf::new("SecRuleEngine On\nSecRule ARGS|!ARGS:password \"@rx bad\" \"id:1,phase:1,deny,status:403\"").unwrap();
    assert!(get(&w, "/?password=bad").0.is_none(), "exact exclusion");
    assert_eq!(
        get(&w, "/?Password=bad").0.map(|i| i.status),
        Some(403),
        "Password not excluded"
    );
    // specific arg selector is exact too
    let w = Waf::new("SecRuleEngine On\nSecRule ARGS:password \"@rx bad\" \"id:1,phase:1,deny,status:403\"").unwrap();
    assert!(get(&w, "/?Password=bad").0.is_none());
    assert!(get(&w, "/?password=bad").0.is_some());
    // UTF-8 key matches exactly (split_targets must be char-safe)
    let w = Waf::new("SecRuleEngine On\nSecRule ARGS:café \"@rx bad\" \"id:1,phase:1,deny,status:403\"").unwrap();
    assert!(get(&w, "/?caf%C3%A9=bad").0.is_some(), "café key must match");
    assert!(get(&w, "/?cafe=bad").0.is_none());
    let w = Waf::new("SecRuleEngine On\nSecRule ARGS|!ARGS:café \"@rx bad\" \"id:1,phase:1,deny,status:403\"").unwrap();
    assert!(get(&w, "/?caf%C3%A9=bad").0.is_none(), "café exclusion");
    assert!(get(&w, "/?other=bad").0.is_some());
    // headers stay case-insensitive, TX stays case-insensitive
    let w = Waf::new(
        "SecRuleEngine On\nSecAction \"id:1,phase:1,pass,nolog,setvar:tx.Foo=bar\"\n\
         SecRule TX:FOO \"@streq bar\" \"id:2,phase:1,pass,nolog,setvar:tx.hit=1\"\n\
         SecRule REQUEST_HEADERS:x-custom \"@streq v\" \"id:3,phase:1,deny,status:409\"",
    )
    .unwrap();
    let mut tx = w.new_transaction();
    tx.process_uri(b"/", "GET", "HTTP/1.1");
    tx.add_request_header(b"X-CUSTOM", b"v");
    let it = tx.process_request_headers();
    assert_eq!(tx.tx_var("hit"), Some(&b"1"[..]), "TX selector case-insensitive");
    assert_eq!(it.map(|i| i.status), Some(409), "header selector case-insensitive");
}

// ---------------------------------------------------------------- reload

#[test]
fn reload_preserves_persistent_collections() {
    let rules = "SecRuleEngine On\n\
        SecAction \"id:1,phase:1,pass,nolog,initcol:ip=%{REMOTE_ADDR},setvar:ip.hits=+1\"\n\
        SecRule IP:HITS \"@gt 3\" \"id:2,phase:1,deny,status:429\"";
    let rw = ReloadableWaf::new(Waf::new(rules).unwrap());
    let hit = |rw: &ReloadableWaf| {
        let mut tx = rw.new_transaction();
        tx.process_connection("10.0.0.1", 5555, "10.0.0.2", 80);
        tx.process_uri(b"/", "GET", "HTTP/1.1");
        tx.process_request_headers().map(|i| i.status)
    };
    assert_eq!(hit(&rw), None);
    assert_eq!(hit(&rw), None);
    rw.reload(|| Waf::new(rules)).unwrap();
    assert_eq!(hit(&rw), None, "third hit still allowed");
    assert_eq!(hit(&rw), Some(429), "counter survived reload (4th hit blocked)");
}

#[test]
fn extra_hardening_cases() {
    // skipAfter to a rule id in another phase is still an orphan
    assert!(Waf::new(
        "SecRule ARGS \"@rx x\" \"id:1,phase:1,pass,skipAfter:2\"\nSecRule ARGS \"@rx y\" \"id:2,phase:2,deny\""
    )
    .is_err());
    // macro key case preserved inside setvar name templates
    let w = Waf::new(
        "SecRuleEngine On\nSecRule ARGS:Password \"@rx ^(.+)$\" \"id:1,phase:1,pass,nolog,capture,setvar:tx.copy=%{ARGS.Password}\"",
    )
    .unwrap();
    let (_, tx) = get(&w, "/?Password=ExactCase1&password=lowercase1");
    assert_eq!(tx.tx_var("copy"), Some(&b"ExactCase1"[..]));
    // sanitizeMatchedBytes keeps only the declared prefix in matched data,
    // and the full value is scrubbed from msg/uri
    let w = Waf::new(
        "SecRuleEngine On\nSecRule ARGS \"@contains bytesecret999\" \"id:1,phase:1,pass,log,msg:'v=%{MATCHED_VAR}',sanitizeMatchedBytes:4\"",
    )
    .unwrap();
    let (_, tx) = get(&w, "/?q=xxbytesecret999yy");
    let j = tx.audit_json();
    assert!(!j.contains("bytesecret999"), "{j}");
    assert!(j.contains("xxby***"), "prefix kept: {j}");
    // short secret: structured pair redaction still covers uri/body
    let w =
        Waf::new("SecRuleEngine On\nSecRule ARGS:pin \"@rx .\" \"id:1,phase:1,pass,log,msg:'pin',sanitizeArg:pin\"")
            .unwrap();
    let (_, tx) = get(&w, "/login?pin=42&user=bob");
    let j = tx.audit_json();
    assert!(j.contains("pin=***"), "{j}");
    assert!(!j.contains("pin=42"), "{j}");
    // audit write failures surface on the Waf
    let w = Waf::new(
        "SecRuleEngine On\nSecAuditEngine On\nSecAuditLog /dev/full\nSecRule ARGS \"@rx x\" \"id:1,phase:1,pass,log,msg:'m'\"",
    )
    .unwrap();
    let (_, mut tx) = get(&w, "/?a=x");
    tx.process_logging();
    assert!(w.audit_error_count() >= 1);
    // replace_fresh explicitly resets collections
    let rules = "SecRuleEngine On\n\
        SecAction \"id:1,phase:1,pass,nolog,initcol:ip=%{REMOTE_ADDR},setvar:ip.hits=+1\"\n\
        SecRule IP:HITS \"@gt 1\" \"id:2,phase:1,deny,status:429\"";
    let rw = ReloadableWaf::new(Waf::new(rules).unwrap());
    let hit = |rw: &ReloadableWaf| {
        let mut tx = rw.new_transaction();
        tx.process_connection("10.0.0.1", 5555, "10.0.0.2", 80);
        tx.process_uri(b"/", "GET", "HTTP/1.1");
        tx.process_request_headers().map(|i| i.status)
    };
    assert_eq!(hit(&rw), None);
    rw.replace_fresh(Waf::new(rules).unwrap());
    assert_eq!(hit(&rw), None, "fresh store: first hit again");
    assert_eq!(hit(&rw), Some(429));
}
