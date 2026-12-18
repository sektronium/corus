//! Regression tests for engine security candidates 01, 02, 05, 07, 08, 09.
//! Each hostile variant is paired with a benign / control-that-blocks case.
use corus::{Interruption, Transaction, Waf};

fn waf(rules: &str) -> Waf {
    Waf::new(&format!("SecRuleEngine On\nSecRequestBodyAccess On\n{rules}")).unwrap_or_else(|e| panic!("{e}"))
}

fn anomalies(tx: &Transaction) -> Vec<String> {
    tx.collection("PARSER_ANOMALIES")
        .into_iter()
        .map(|(k, _)| String::from_utf8_lossy(k).into_owned())
        .collect()
}

/// Runs phase 1, then (only if it passed) phase 2. Returns both results so
/// tests can pin *which* phase blocks.
fn run(
    w: &Waf,
    method: &str,
    uri: &[u8],
    headers: &[(&[u8], &[u8])],
    body: &[u8],
) -> (Option<Interruption>, Option<Interruption>, Transaction) {
    let mut tx = w.new_transaction();
    tx.process_connection("192.0.2.10", 40000, "192.0.2.1", 443);
    tx.process_uri(uri, method, "HTTP/1.1");
    for (k, v) in headers {
        tx.add_request_header(k, v);
    }
    let p1 = tx.process_request_headers();
    let p2 = if p1.is_none() {
        tx.write_request_body(body).or_else(|| tx.process_request_body())
    } else {
        None
    };
    (p1, p2, tx)
}

fn get(w: &Waf, uri: &[u8]) -> (Option<Interruption>, Option<Interruption>, Transaction) {
    run(w, "GET", uri, &[], b"")
}

// ------------------------------------------------------------------ 01

const INCONCLUSIVE: &str = r#"SecRule ARGS:x "@rx %{ARGS.p}" "id:5,phase:1,pass,nolog""#;
const BAD_PAT_URI: &[u8] = b"/?x=aaa&p=a**";

#[test]
fn c01_allow_does_not_swallow_inconclusive() {
    // Control: inconclusive evaluation alone blocks (400) in phase 1.
    let (p1, _, tx) = get(&waf(INCONCLUSIVE), BAD_PAT_URI);
    assert_eq!(p1.unwrap().status, 400);
    assert!(anomalies(&tx).contains(&"evaluation_inconclusive".into()));
    // Benign control: a valid dynamic pattern passes.
    let (p1, p2, _) = get(&waf(INCONCLUSIVE), b"/?x=hello&p=h.l");
    assert!(p1.is_none() && p2.is_none());

    for scope in ["allow", "allow:request", "allow:phase"] {
        let rules = format!(
            "{INCONCLUSIVE}\nSecRule REQUEST_URI \"@beginsWith /\" \"id:6,phase:1,{scope},nolog\"\n\
             SecRule ARGS \"@rx .\" \"id:7,phase:2,deny,status:403\""
        );
        let (p1, p2, tx) = get(&waf(&rules), BAD_PAT_URI);
        let it = p1.unwrap_or_else(|| panic!("{scope} swallowed inconclusive (p2={p2:?})"));
        assert_eq!(it.status, 400, "{scope}: {it:?}");
        assert!(anomalies(&tx).contains(&"evaluation_inconclusive".into()), "{scope}");
        // Benign: the same allow still bypasses the phase-2 deny when
        // evaluation was conclusive (allow:phase only bypasses phase 1).
        let (p1, p2, _) = get(&waf(&rules), b"/?x=hello&p=h.l");
        assert!(p1.is_none(), "{scope} benign p1 {p1:?}");
        if scope == "allow:phase" {
            assert_eq!(p2.unwrap().rule_id, 7);
        } else {
            assert!(p2.is_none(), "{scope} benign p2 {p2:?}");
        }
    }
}

#[test]
fn c01_inconclusive_after_allow_phase_still_blocks() {
    // allow:phase in phase 1 must not hide an inconclusive phase 2.
    let rules = "SecRule REQUEST_URI \"@beginsWith /\" \"id:6,phase:1,allow:phase,nolog\"\n\
                 SecRule ARGS:x \"@rx %{ARGS.p}\" \"id:5,phase:2,pass,nolog\"";
    let (p1, p2, _) = get(&waf(rules), BAD_PAT_URI);
    assert!(p1.is_none());
    assert_eq!(p2.unwrap().status, 400);
    let (p1, p2, _) = get(&waf(rules), b"/?x=hello&p=h.l");
    assert!(p1.is_none() && p2.is_none());
}

#[test]
fn c01_detection_only_allow_records_and_continues() {
    let rules = format!(
        "SecRuleEngine DetectionOnly\n{INCONCLUSIVE}\n\
         SecRule REQUEST_URI \"@beginsWith /\" \"id:6,phase:1,allow,nolog\"\n\
         SecRule ARGS:x \"@rx aaa\" \"id:7,phase:1,deny,status:403,log,msg:'seen'\""
    );
    let w = Waf::new(&format!("SecRequestBodyAccess On\n{rules}")).unwrap();
    let (p1, p2, tx) = get(&w, BAD_PAT_URI);
    assert!(p1.is_none() && p2.is_none(), "DetectionOnly must not block");
    assert!(anomalies(&tx).contains(&"evaluation_inconclusive".into()));
    assert!(
        tx.matched_rules().iter().any(|m| m.id == 7),
        "rules after allow must still log in DetectionOnly: {:?}",
        tx.matched_rules().iter().map(|m| m.id).collect::<Vec<_>>()
    );
}

#[test]
fn c01_strict_off_allow_passes_but_records() {
    let rules = format!(
        "CorusStrictMode Off\n{INCONCLUSIVE}\n\
         SecRule REQUEST_URI \"@beginsWith /\" \"id:6,phase:1,allow,nolog\""
    );
    let (p1, p2, tx) = get(&waf(&rules), BAD_PAT_URI);
    assert!(p1.is_none() && p2.is_none());
    assert!(anomalies(&tx).contains(&"evaluation_inconclusive".into()));
}

// ------------------------------------------------------------------ 02

const SQLI_ARGS: &str = r#"SecRule ARGS "@detectSQLi" "id:1,phase:2,deny,status:403""#;
const SQLI_BODY: &[u8] = b"q=1%27%20or%20%271%27%3D%271";

#[test]
fn c02_unknown_or_missing_content_type_falls_back() {
    let variants: &[Option<&[u8]>] = &[
        None,
        Some(b""),
        Some(b"text/plain"),
        Some(b"application/octet-stream"),
        Some(b"application/x-unknown"),
        Some(b"foo"),
        Some(b"application/vnd.example"),
        Some(b"text/plain; charset=utf-8"),
    ];
    for ct in variants {
        let hdrs: Vec<(&[u8], &[u8])> = match ct {
            Some(v) => vec![(b"Content-Type", v)],
            None => vec![],
        };
        let (p1, p2, tx) = run(&waf(SQLI_ARGS), "POST", b"/submit", &hdrs, SQLI_BODY);
        assert!(p1.is_none(), "{ct:?} p1 {p1:?}");
        assert_eq!(
            p2.unwrap_or_else(|| panic!("{ct:?} hostile body passed")).rule_id,
            1,
            "{ct:?}"
        );
        let a = anomalies(&tx);
        assert!(
            a.iter()
                .any(|x| x == "missing_content_type" || x == "unknown_content_type"),
            "{ct:?} anomalies {a:?}"
        );
        assert_eq!(tx.collection("ARGS_POST").len(), 1, "{ct:?}");
        // Benign body under the same Content-Type still passes.
        let (p1, p2, _) = run(&waf(SQLI_ARGS), "POST", b"/submit", &hdrs, b"q=hello&city=paris");
        assert!(p1.is_none() && p2.is_none(), "{ct:?} benign blocked {p2:?}");
    }
}

#[test]
fn c02_known_content_type_has_no_unknown_anomaly() {
    for ct in [
        &b"application/x-www-form-urlencoded"[..],
        b"application/json",
        b"text/xml",
    ] {
        let body: &[u8] = if ct == b"application/json" {
            br#"{"q":"hello"}"#
        } else if ct == b"text/xml" {
            b"<r><q>hello</q></r>"
        } else {
            b"q=hello"
        };
        let (_, p2, tx) = run(&waf(SQLI_ARGS), "POST", b"/", &[(b"Content-Type", ct)], body);
        assert!(p2.is_none(), "{ct:?} benign {p2:?}");
        let a = anomalies(&tx);
        assert!(!a.iter().any(|x| x.contains("content_type")), "{ct:?} anomalies {a:?}");
    }
    // Empty body without Content-Type is not an anomaly (plain GET/POST).
    let (_, p2, tx) = run(&waf(SQLI_ARGS), "POST", b"/", &[], b"");
    assert!(p2.is_none());
    assert!(!anomalies(&tx).iter().any(|x| x.contains("content_type")));
}

#[test]
fn c02_sniffed_json_and_xml_under_unknown_content_type() {
    // JSON body mislabelled as text/plain: ARGS must still see it.
    let (_, p2, _) = run(
        &waf(SQLI_ARGS),
        "POST",
        b"/",
        &[(b"Content-Type", b"text/plain")],
        br#"{"q":"1' or '1'='1"}"#,
    );
    assert_eq!(p2.unwrap().rule_id, 1);
    let (_, p2, _) = run(
        &waf(SQLI_ARGS),
        "POST",
        b"/",
        &[(b"Content-Type", b"text/plain")],
        br#"{"q":"hello"}"#,
    );
    assert!(p2.is_none(), "benign JSON {p2:?}");
    // XML body without Content-Type: XML:/* must still see it.
    let xml_rule = r#"SecRule XML:/* "@detectSQLi" "id:2,phase:2,deny,status:403""#;
    let (_, p2, tx) = run(&waf(xml_rule), "POST", b"/", &[], b"<r><q>1' or '1'='1</q></r>");
    assert_eq!(p2.unwrap().rule_id, 2);
    assert!(anomalies(&tx).contains(&"missing_content_type".into()));
    let (_, p2, _) = run(&waf(xml_rule), "POST", b"/", &[], b"<r><q>hello</q></r>");
    assert!(p2.is_none(), "benign XML {p2:?}");
}

#[test]
fn c02_request_body_inspectable_and_forced_raw_is_explicit() {
    let raw_rule = r#"SecRule REQUEST_BODY "@contains or '1'" "id:3,phase:2,deny,status:403""#;
    // No Content-Type: REQUEST_BODY carries the raw body.
    let (_, p2, _) = run(&waf(raw_rule), "POST", b"/", &[], b"q=1 or '1'='1");
    assert_eq!(p2.unwrap().rule_id, 3);
    // Explicit ctl:requestBodyProcessor=RAW is an operator choice: no
    // fallback parsing and no unknown-type anomaly, REQUEST_BODY still works.
    let rules = format!(
        "SecRule REQUEST_URI \"@beginsWith /\" \"id:9,phase:1,pass,nolog,ctl:requestBodyProcessor=RAW\"\n{SQLI_ARGS}\n{raw_rule}"
    );
    let (_, p2, tx) = run(&waf(&rules), "POST", b"/", &[], b"q=1 or '1'='1");
    assert_eq!(p2.unwrap().rule_id, 3);
    assert!(tx.collection("ARGS_POST").is_empty());
    assert!(!anomalies(&tx).iter().any(|x| x.contains("content_type")));
}

// ------------------------------------------------------------------ 05

fn counter_waf(coll: &str, check_first: bool) -> Waf {
    let upper = coll.to_ascii_uppercase();
    let inc = format!("SecAction \"id:1,phase:1,pass,nolog,setvar:{coll}.hits=+1\"");
    let chk = format!("SecRule {upper}:HITS \"@gt 3\" \"id:2,phase:1,deny,status:429\"");
    if check_first {
        waf(&format!("{chk}\n{inc}"))
    } else {
        waf(&format!("{inc}\n{chk}"))
    }
}

#[test]
fn c05_uninitialized_collections_auto_init() {
    // ip (REMOTE_ADDR), global (shared), resource (REQUEST_FILENAME):
    // a counter without initcol must count, not silently stay dead.
    for coll in ["ip", "global", "resource"] {
        for check_first in [false, true] {
            let w = counter_waf(coll, check_first);
            // Increment-then-check blocks on hit 4; check-then-increment
            // sees the stored value first and blocks on hit 5. Either
            // way the counter is alive across transactions.
            let passes = if check_first { 4 } else { 3 };
            for i in 0..passes {
                let (p1, p2, tx) = get(&w, b"/login");
                assert!(
                    p1.is_none() && p2.is_none(),
                    "{coll} check_first={check_first} hit {i}: {p1:?}"
                );
                assert!(
                    !anomalies(&tx).contains(&"persist_not_initialized".into()),
                    "{coll} anomalies {:?}",
                    anomalies(&tx)
                );
            }
            let (p1, _, _) = get(&w, b"/login");
            assert_eq!(
                p1.unwrap_or_else(|| panic!("{coll} check_first={check_first} counter dead"))
                    .status,
                429,
                "{coll} check_first={check_first}"
            );
        }
    }
    // Isolation: a different IP / resource has its own counter.
    let w = counter_waf("ip", false);
    for _ in 0..4 {
        let _ = get(&w, b"/login");
    }
    let mut tx = w.new_transaction();
    tx.process_connection("192.0.2.99", 40000, "192.0.2.1", 443);
    tx.process_uri(b"/login", "GET", "HTTP/1.1");
    assert!(
        tx.process_request_headers().is_none(),
        "other IP must not inherit the counter"
    );
    let w = counter_waf("resource", false);
    for _ in 0..4 {
        let _ = get(&w, b"/login");
    }
    let (p1, _, _) = get(&w, b"/other");
    assert!(p1.is_none(), "other resource must not inherit the counter");
}

#[test]
fn c05_user_auto_inits_from_auth_session_without_id_is_loud() {
    // USER identity from Basic auth (REMOTE_USER): counter works.
    let w = counter_waf("user", false);
    let auth: &[(&[u8], &[u8])] = &[(b"Authorization", b"Basic YWxpY2U6c2VjcmV0")]; // alice:secret
    for i in 0..3 {
        let (p1, _, _) = run(&w, "GET", b"/login", auth, b"");
        assert!(p1.is_none(), "user hit {i} {p1:?}");
    }
    let (p1, _, _) = run(&w, "GET", b"/login", auth, b"");
    assert_eq!(p1.unwrap().status, 429);
    // No identity at all (session/user): never a shared bucket and never
    // silent (anomaly). Default: a transient per-transaction collection
    // (the request passes; nothing is persisted, so no client can reach
    // another's counter). `CorusPersistNoIdentity Block` keeps the loud
    // fail-closed behavior.
    for coll in ["session", "user"] {
        let w = counter_waf(coll, false);
        for _ in 0..6 {
            let (p1, _, tx) = get(&w, b"/login");
            assert!(p1.is_none(), "{coll} without identity must not block: {p1:?}");
            assert!(anomalies(&tx).contains(&"persist_not_initialized".into()), "{coll}");
        }
        let upper = coll.to_ascii_uppercase();
        let w = waf(&format!(
            "CorusPersistNoIdentity Block\n\
             SecAction \"id:1,phase:1,pass,nolog,setvar:{coll}.hits=+1\"\n\
             SecRule {upper}:HITS \"@gt 3\" \"id:2,phase:1,deny,status:429\""
        ));
        let (p1, _, tx) = get(&w, b"/login");
        let it = p1.unwrap_or_else(|| panic!("{coll} Block mode silently passed"));
        assert_eq!(it.status, 400, "{coll}: {it:?}");
        assert!(anomalies(&tx).contains(&"persist_not_initialized".into()), "{coll}");
    }
    // setsid still initializes SESSION explicitly and counts.
    let w = waf(
        "SecAction \"id:1,phase:1,pass,nolog,setsid:abc123,setvar:session.hits=+1\"\n\
         SecRule SESSION:HITS \"@gt 3\" \"id:2,phase:1,deny,status:429\"",
    );
    for _ in 0..3 {
        assert!(get(&w, b"/").0.is_none());
    }
    assert_eq!(get(&w, b"/").0.unwrap().status, 429);
}

#[test]
fn c05_expire_and_deprecate_auto_init() {
    let w = waf(
        "SecAction \"id:1,phase:1,pass,nolog,setvar:ip.hits=+1,expirevar:ip.hits=60,deprecatevar:ip.hits=1/3600\"\n\
         SecRule IP:HITS \"@gt 3\" \"id:2,phase:1,deny,status:429\"",
    );
    for _ in 0..3 {
        let (p1, _, tx) = get(&w, b"/");
        assert!(p1.is_none(), "{p1:?}");
        assert!(!anomalies(&tx).contains(&"persist_not_initialized".into()));
    }
    assert_eq!(get(&w, b"/").0.unwrap().status, 429);
}

// ------------------------------------------------------------------ 07

#[test]
fn c07_get_arguments_limit_blocks_in_phase1() {
    let w = waf("SecArgumentsLimit 3");
    let (p1, _, tx) = get(&w, b"/?a=1&b=2&c=3&d=4");
    let it = p1.expect("GET argument limit must block in phase 1, not phase 2");
    assert_eq!(it.status, 400);
    assert_eq!(tx.variable("ARGUMENTS_LIMIT_REACHED"), Some(&b"1"[..]));
    // Exactly at the limit passes both phases.
    let (p1, p2, _) = get(&w, b"/?a=1&b=2&c=3");
    assert!(p1.is_none() && p2.is_none());
    // Path parameters count too.
    let (p1, _, _) = get(&w, b"/x;a=1;b=2;c=3;d=4");
    assert_eq!(p1.expect("path-arg limit must block in phase 1").status, 400);
    // allow:request does not cancel the limit.
    let w = waf("SecArgumentsLimit 3\nSecRule REQUEST_URI \"@beginsWith /\" \"id:1,phase:1,allow:request,nolog\"");
    let (p1, _, _) = get(&w, b"/?a=1&b=2&c=3&d=4");
    assert_eq!(p1.expect("allow must not cancel argument limit").status, 400);
    let (p1, p2, _) = get(&w, b"/?a=1&b=2");
    assert!(p1.is_none() && p2.is_none(), "benign allow {p1:?} {p2:?}");
}

#[test]
fn c07_strict_off_limit_is_visible_to_phase1_rules() {
    let w = waf("CorusStrictMode Off\nSecArgumentsLimit 3\n\
         SecRule ARGUMENTS_LIMIT_REACHED \"@eq 1\" \"id:1,phase:1,deny,status:400\"");
    let (p1, _, _) = get(&w, b"/?a=1&b=2&c=3&d=4");
    assert_eq!(p1.unwrap().rule_id, 1);
    let (p1, p2, _) = get(&w, b"/?a=1&b=2");
    assert!(p1.is_none() && p2.is_none());
}

#[test]
fn c07_combined_get_and_post_arguments_limit() {
    let w = waf("SecArgumentsLimit 3");
    let ct: &[(&[u8], &[u8])] = &[(b"Content-Type", b"application/x-www-form-urlencoded")];
    // 2 GET + 2 POST > 3: blocks (phase 2, when the body is known).
    let (p1, p2, _) = run(&w, "POST", b"/?a=1&b=2", ct, b"c=3&d=4");
    assert!(p1.is_none());
    assert_eq!(p2.expect("combined limit must block").status, 400);
    // 2 GET + 1 POST == 3 passes.
    let (p1, p2, _) = run(&w, "POST", b"/?a=1&b=2", ct, b"c=3");
    assert!(p1.is_none() && p2.is_none(), "benign combined {p2:?}");
    // Unknown Content-Type fallback arguments count as well.
    let (p1, p2, _) = run(&w, "POST", b"/?a=1&b=2", &[], b"c=3&d=4");
    assert!(p1.is_none());
    assert_eq!(p2.expect("fallback combined limit must block").status, 400);
}

// ------------------------------------------------------------------ 08

fn load_err(rules: &str) -> bool {
    Waf::new(&format!("SecRuleEngine On\nSecRequestBodyAccess On\n{rules}")).is_err()
}

#[test]
fn c08_skipafter_must_point_forward() {
    // Orphan (already loud), self, earlier rule id, and a marker defined
    // before the rule all skip the rest of the phase including the deny.
    for rules in [
        "SecRule ARGS \"@rx x\" \"id:1,phase:1,pass,skipAfter:NOPE\"\nSecRule ARGS \"@rx x\" \"id:2,phase:1,deny\"",
        "SecRule ARGS \"@rx x\" \"id:1,phase:1,pass,skipAfter:1\"\nSecRule ARGS \"@rx x\" \"id:2,phase:1,deny\"",
        "SecRule ARGS \"@rx a\" \"id:1,phase:1,pass\"\nSecRule ARGS \"@rx x\" \"id:2,phase:1,pass,skipAfter:1\"\nSecRule ARGS \"@rx x\" \"id:3,phase:1,deny\"",
        "SecMarker END\nSecRule ARGS \"@rx x\" \"id:1,phase:1,pass,skipAfter:END\"\nSecRule ARGS \"@rx x\" \"id:2,phase:1,deny\"",
        // via SecRuleUpdateActionById as well
        "SecRule ARGS \"@rx x\" \"id:1,phase:1,pass\"\nSecRule ARGS \"@rx x\" \"id:2,phase:1,deny\"\nSecRuleUpdateActionById 1 \"skipAfter:1\"",
    ] {
        assert!(load_err(rules), "must be a load error: {rules}");
    }
    // Forward marker / forward rule id still load and work.
    let w = waf(
        "SecRule REQUEST_FILENAME \"@beginsWith /health\" \"id:1,phase:1,pass,nolog,skipAfter:END\"\n\
         SecRule ARGS \"@rx .\" \"id:2,phase:1,deny\"\nSecMarker END",
    );
    assert!(get(&w, b"/health?x=1").0.is_none());
    assert_eq!(get(&w, b"/other?x=1").0.unwrap().rule_id, 2);
    assert!(!load_err(
        "SecRule ARGS \"@rx x\" \"id:1,phase:1,pass,skipAfter:2\"\nSecRule ARGS \"@rx x\" \"id:2,phase:1,deny\""
    ));
}

#[test]
fn c08_duplicate_singleton_actions_are_load_errors() {
    for actions in [
        "id:1,phase:1,deny,pass",
        "id:1,phase:1,pass,deny",
        "id:1,phase:1,deny,allow",
        "id:1,phase:1,deny,status:403,status:404",
        "id:1,phase:1,deny,msg:'a',msg:'b'",
        "id:1,phase:1,deny,logdata:'a',logdata:'b'",
        "id:1,phase:1,deny,severity:2,severity:3",
        "id:1,phase:1,pass,skip:1,skipAfter:END",
        "id:1,phase:1,pass,skip:1,skip:2",
        "id:1,phase:1,deny,log,nolog",
        "id:1,phase:1,deny,auditlog,noauditlog",
        "id:1,phase:1,deny,rev:'1',rev:'2'",
        "id:1,phase:1,deny,ver:'1',ver:'2'",
        "id:1,phase:1,deny,maturity:1,maturity:2",
        "id:1,phase:1,deny,accuracy:1,accuracy:2",
        "id:1,phase:1,deny,chain,chain",
        "id:1,phase:1,deny,capture,capture",
    ] {
        let rules = format!("SecRule ARGS \"@rx x\" \"{actions}\"\nSecMarker END");
        assert!(load_err(&rules), "duplicate must be a load error: {actions}");
    }
    // CRS idioms that are not duplicates still load.
    for actions in [
        "id:1,phase:1,deny,nolog,auditlog,msg:'a',severity:'CRITICAL',tag:'a',tag:'b',setvar:tx.x=1,setvar:tx.y=2",
        "id:1,phase:1,block,log,noauditlog,t:none,t:lowercase,t:lowercase",
    ] {
        assert!(
            !load_err(&format!("SecRule ARGS \"@rx x\" \"{actions}\"")),
            "must load: {actions}"
        );
    }
}

#[test]
fn c08_noop_directives_validate_arity_and_values() {
    for rules in [
        "SecPcreMatchLimit abc",
        "SecPcreMatchLimitRecursion -1",
        "SecRequestBodyInMemoryLimit lots",
        "SecStatusEngine Maybe",
        "SecDataDir",
        "SecDataDir /tmp extra",
        "SecTmpDir /tmp extra",
        "SecUploadFileMode xyz",
        "SecAuditLogDirMode xyz",
        "SecAuditLogFileMode xyz",
        "SecCookieV0Separator ,",
    ] {
        assert!(load_err(rules), "must be a load error: {rules}");
    }
    // Recommended-configuration values still load.
    assert!(!load_err(
        "SecDataDir /tmp/\nSecTmpDir /tmp/\nSecUploadDir /tmp/\nSecPcreMatchLimit 1000\n\
         SecPcreMatchLimitRecursion 1000\nSecRequestBodyInMemoryLimit 131072\n\
         SecStatusEngine Off\nSecUploadFileMode 0600\nSecCookieV0Separator ;"
    ));
}

#[test]
fn c08_ignored_ctl_and_bad_mime_types_are_load_errors() {
    for rules in [
        "SecRule ARGS \"@rx x\" \"id:1,phase:1,pass,ctl:hashEngine=On\"",
        "SecRule ARGS \"@rx x\" \"id:1,phase:1,pass,ctl:hashEnforcement=On\"",
        "SecRule ARGS \"@rx x\" \"id:1,phase:1,pass,ctl:debugLogLevel=3\"",
        "SecResponseBodyMimeType",
        "SecResponseBodyMimeType textplain",
        "SecResponseBodyMimeType text/",
        "SecResponseBodyMimeType /html",
        "SecResponseBodyMimeType text/html bogus",
    ] {
        assert!(load_err(rules), "must be a load error: {rules}");
    }
    assert!(!load_err(
        "SecRule ARGS \"@rx x\" \"id:1,phase:1,pass,ctl:hashEngine=Off,ctl:debugLogLevel=0\"\n\
         SecResponseBodyMimeType text/plain text/html application/json text/*"
    ));
}

#[test]
fn c08_unknown_macros_are_load_errors() {
    for rules in [
        "SecRule ARGS \"@rx x\" \"id:1,phase:1,deny,msg:'%{BOGUS.x}'\"",
        "SecAction \"id:1,phase:1,pass,setvar:tx.x=%{NOPE}\"",
        "SecRule ARGS \"@rx x\" \"id:1,phase:1,deny,msg:'%{REQUEST_METHOD.x}'\"",
        "SecRule ARGS \"@rx x\" \"id:1,phase:1,deny,msg:'%{TX.x'\"",
        "SecRule ARGS \"@rx x\" \"id:1,phase:1,redirect:%{BOGUS}\"",
    ] {
        assert!(load_err(rules), "must be a load error: {rules}");
    }
    assert!(!load_err(
        "SecRule ARGS \"@rx x\" \"id:1,phase:1,deny,msg:'%{MATCHED_VAR} %{TX.0} %{rule.id} %{ARGS.q} %{REQUEST_METHOD}'\""
    ));
}

#[test]
fn c08_phase5_disruptive_numeric_marker_scalar_exclusion() {
    for rules in [
        "SecRule ARGS \"@rx x\" \"id:1,phase:5,deny\"",
        "SecRule ARGS \"@rx x\" \"id:1,phase:5,allow\"",
        "SecMarker 123",
        "SecRule ARGS|!REQUEST_METHOD:x \"@rx x\" \"id:1,phase:1,deny\"",
        "SecRule ARGS \"@rx x\" \"id:1,phase:1,redirect:/x,status:200\"",
        "SecRule XML:/* \"@rx x\" \"id:1,phase:2,pass,xmlns:foo\"",
    ] {
        assert!(load_err(rules), "must be a load error: {rules}");
    }
    for rules in [
        "SecRule ARGS \"@rx x\" \"id:1,phase:5,pass,log\"",
        "SecMarker END-1",
        "SecRule ARGS|!ARGS:x \"@rx x\" \"id:1,phase:1,deny\"",
        "SecRule ARGS \"@rx x\" \"id:1,phase:1,redirect:/x,status:302\"",
        "SecRule XML:/* \"@rx x\" \"id:1,phase:2,pass,xmlns:foo=urn:example\"",
    ] {
        assert!(!load_err(rules), "must load: {rules}");
    }
}

// ------------------------------------------------------------------ 09

fn xml_run(rules: &str, body: &[u8]) -> (Option<Interruption>, Transaction) {
    let (_, p2, tx) = run(
        &waf(rules),
        "POST",
        b"/",
        &[(b"Content-Type", b"application/xml")],
        body,
    );
    (p2, tx)
}

#[test]
fn c09_xml_comment_and_pi_are_visible_and_inspectable() {
    let comment_rule = r#"SecRule XML://comment() "@contains evil" "id:1,phase:2,deny,status:403""#;
    let (it, tx) = xml_run(comment_rule, b"<r><!-- evil --><q>ok</q></r>");
    assert_eq!(it.unwrap().rule_id, 1);
    assert!(anomalies(&tx).contains(&"xml_comment".into()));
    let (it, tx) = xml_run(comment_rule, b"<r><!-- hello --><q>ok</q></r>");
    assert!(it.is_none(), "benign comment {it:?}");
    assert!(anomalies(&tx).contains(&"xml_comment".into()));

    let pi_rule = r#"SecRule XML://processing-instruction() "@contains evil" "id:2,phase:2,deny,status:403""#;
    let (it, tx) = xml_run(pi_rule, b"<r><?php evil ?><q>ok</q></r>");
    assert_eq!(it.unwrap().rule_id, 2);
    assert!(anomalies(&tx).contains(&"xml_processing_instruction".into()));
    let (it, tx) = xml_run(
        pi_rule,
        b"<?xml-stylesheet type=\"text/xsl\" href=\"style.xsl\"?><r><q>ok</q></r>",
    );
    assert!(it.is_none(), "benign PI {it:?}");
    assert!(anomalies(&tx).contains(&"xml_processing_instruction".into()));

    // XPath semantics pinned: comment/PI content is not part of XML:/*.
    let text_rule = r#"SecRule XML:/* "@contains evil" "id:3,phase:2,deny,status:403""#;
    let (it, _) = xml_run(text_rule, b"<r><!-- evil --><?php evil ?><q>ok</q></r>");
    assert!(it.is_none(), "comment/PI must not leak into XML:/* {it:?}");
    let (it, _) = xml_run(text_rule, b"<r><q>evil</q></r>");
    assert_eq!(it.unwrap().rule_id, 3);
}

#[test]
fn c09_xml_malformed_comment_and_pi_are_errors() {
    let rule = r#"SecRule XML:/* "@rx ." "id:1,phase:2,pass,nolog""#;
    for body in [
        &b"<r><!-- a -- b --><q>ok</q></r>"[..], // '--' inside a comment
        b"<r><!-- a ---><q>ok</q></r>",          // comment ending in '-'
        b"<?XML version=\"1.0\"?><r>ok</r>",     // reserved PI target
        b"<r><?xml version=\"1.0\"?>ok</r>",     // declaration not at start
        b"<?xml?><r>ok</r>",                     // declaration without version
        b"<?xmlfoo bar?><r>ok</r>",              // reserved xml* target
        b"\xff\xfe<\x00r\x00>\x00",              // UTF-16 BOM
    ] {
        let (it, _) = xml_run(rule, body);
        assert_eq!(
            it.unwrap_or_else(|| panic!("malformed XML passed: {:?}", String::from_utf8_lossy(body)))
                .status,
            400,
            "{:?}",
            String::from_utf8_lossy(body)
        );
    }
    // Well-formed declarations, with and without a UTF-8 BOM, pass.
    for body in [
        &b"<?xml version=\"1.0\" encoding=\"utf-8\"?><r>ok</r>"[..],
        b"\xef\xbb\xbf<?xml version=\"1.0\"?><r>ok</r>",
        b"\xef\xbb\xbf<r>ok</r>",
        b"<r>ok</r>",
    ] {
        let (it, _) = xml_run(rule, body);
        assert!(it.is_none(), "benign XML {:?}: {it:?}", String::from_utf8_lossy(body));
    }
}
