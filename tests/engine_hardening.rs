//! Engine hardening: each test pins one protection, in both blocking
//! (On) and DetectionOnly modes where the behaviour differs.
use corus::{Interruption, Transaction, Waf};
use std::time::{Duration, Instant};

fn waf(mode: &str, extra: &str) -> Waf {
    Waf::new(&format!("SecRuleEngine {mode}\nSecRequestBodyAccess On\n{extra}")).unwrap_or_else(|e| panic!("{e}"))
}

fn request(
    w: &Waf,
    method: &str,
    uri: &[u8],
    headers: &[(&[u8], &[u8])],
    body: &[u8],
) -> (Option<Interruption>, Transaction) {
    let mut tx = w.new_transaction();
    tx.process_connection("192.0.2.10", 40000, "192.0.2.1", 443);
    tx.process_uri(uri, method, "HTTP/1.1");
    for (k, v) in headers {
        tx.add_request_header(k, v);
    }
    let mut it = tx.process_request_headers();
    if it.is_none() {
        it = tx.write_request_body(body);
    }
    if it.is_none() {
        it = tx.process_request_body();
    }
    (it, tx)
}

fn anomalies(tx: &Transaction) -> Vec<String> {
    tx.collection("PARSER_ANOMALIES")
        .into_iter()
        .map(|(k, _)| String::from_utf8_lossy(k).into_owned())
        .collect()
}

fn strict(it: &Option<Interruption>, why: &str) {
    let it = it.as_ref().unwrap_or_else(|| panic!("expected a strict block ({why})"));
    assert_eq!(it.status, 400, "{it:?}");
    assert!(it.data.contains(why), "{it:?}");
}

/// `a**...` used to recurse once per operator: 20k operators overflowed the
/// stack and aborted the whole process (static rule or attacker-supplied
/// `@rx %{ARGS.p}`). Go/RE2 reject nested repetition; so does CORUS now.
#[test]
fn nested_repetition_is_an_error_not_a_crash() {
    let pat = format!("a{}", "*".repeat(20_000));
    let t0 = Instant::now();
    assert!(corus::regex::Regex::new(&pat).is_err());
    assert!(corus::regex::Regex::new("a**").is_err());
    assert!(corus::regex::Regex::new("a{2}{3}").is_err());
    assert!(corus::regex::Regex::new("(?:a{2}){3}").is_ok());
    assert!(corus::regex::Regex::new("a*?").is_ok());
    assert!(t0.elapsed() < Duration::from_secs(1));
    let e = Waf::new(&format!("SecRule ARGS \"@rx {pat}\" \"id:1,phase:1,deny\"")).err();
    assert!(e.is_some());
}

/// An attacker-controlled dynamic pattern that cannot be compiled must not
/// silently evaluate to "no match" (fail-open): strict block in On mode,
/// anomaly in DetectionOnly.
#[test]
fn dynamic_regex_failure_is_inconclusive_not_a_pass() {
    let rule = r#"SecRule ARGS:x "@rx %{ARGS.p}" "id:5,phase:2,deny,status:403""#;
    for p in ["a**", "(?:a{1000}){1000}", "(unclosed"] {
        let uri = format!(
            "/?x=aaa&p={}",
            p.replace('{', "%7B").replace('}', "%7D").replace('(', "%28")
        );
        let (it, tx) = request(&waf("On", rule), "GET", uri.as_bytes(), &[], b"");
        strict(&it, "inconclusive evaluation");
        assert!(anomalies(&tx).contains(&"evaluation_inconclusive".into()));
        let (it, tx) = request(&waf("DetectionOnly", rule), "GET", uri.as_bytes(), &[], b"");
        assert!(it.is_none());
        assert!(anomalies(&tx).contains(&"evaluation_inconclusive".into()), "{p}");
    }
    // a valid dynamic pattern still works
    let (it, _) = request(&waf("On", rule), "GET", b"/?x=hello&p=h.l", &[], b"");
    assert_eq!(it.unwrap().rule_id, 5);
}

fn slow_rules() -> String {
    // 300 literal-free rules scanning a 1 MiB argument: ~0.1-1 s of CPU
    (0..300)
        .map(|i| {
            format!(
                "SecRule ARGS:big \"@rx [a-c][d-f]{{2}}[0-9]\" \"id:{},phase:2,pass,nolog\"\n",
                1000 + i
            )
        })
        .collect()
}

/// CorusTimeBudget: a transaction can never burn more CPU than configured;
/// fail-closed (503) when blocking, evaluation stops in DetectionOnly.
#[test]
fn time_budget_bounds_cpu_per_transaction() {
    let body = [b"big=".as_slice(), &vec![b'z'; 1 << 20]].concat();
    let hdr: &[(&[u8], &[u8])] = &[(b"Content-Type", b"application/x-www-form-urlencoded")];
    let rules = format!(
        "SecRequestBodyLimit 4000000\nSecRequestBodyNoFilesLimit 4000000\nCorusTimeBudget 20\n{}",
        slow_rules()
    );

    let t0 = Instant::now();
    let (it, tx) = request(&waf("On", &rules), "POST", b"/", hdr, &body);
    let el = t0.elapsed();
    let it = it.expect("budget must block");
    assert_eq!(it.status, 503);
    assert!(it.data.contains("corus-budget"), "{it:?}");
    assert!(anomalies(&tx).contains(&"time_budget_exhausted".into()));
    assert!(el < Duration::from_millis(1000), "{el:?}");

    let (it, tx) = request(&waf("DetectionOnly", &rules), "POST", b"/", hdr, &body);
    assert!(it.is_none());
    assert!(anomalies(&tx).contains(&"time_budget_exhausted".into()));

    // with the budget disabled the same request completes. No relative
    // timing assertion: bounded-vs-unbounded wall clock inverts under
    // parallel CI load; the absolute bound above is the budget proof.
    let unbounded = rules.replace("CorusTimeBudget 20", "CorusTimeBudget 0");
    let t0 = Instant::now();
    let (it, tx) = request(&waf("On", &unbounded), "POST", b"/", hdr, &body);
    assert!(it.is_none(), "{it:?}");
    assert!(!anomalies(&tx).contains(&"time_budget_exhausted".into()));
    assert!(t0.elapsed() < Duration::from_secs(10), "{:?}", t0.elapsed());
}

#[test]
fn header_and_cookie_limits() {
    let w = waf("On", "CorusMaxHeaders 5\nCorusMaxCookies 3");
    let many: Vec<(Vec<u8>, Vec<u8>)> = (0..6)
        .map(|i| (format!("X-H{i}").into_bytes(), b"v".to_vec()))
        .collect();
    let h: Vec<(&[u8], &[u8])> = many.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
    let (it, tx) = request(&w, "GET", b"/", &h, b"");
    strict(&it, "too many request headers");
    assert!(anomalies(&tx).contains(&"too_many_headers".into()));
    let (it, _) = request(&w, "GET", b"/", &h[..5], b"");
    assert!(it.is_none());
    let (it, _) = request(&w, "GET", b"/", &[(b"Cookie", b"a=1; b=2; c=3; d=4")], b"");
    strict(&it, "too many cookies");
    let (it, _) = request(&w, "GET", b"/", &[(b"Cookie", b"a=1; b=2; c=3")], b"");
    assert!(it.is_none());
}

#[test]
fn malformed_header_fields_fail_closed() {
    let w = waf("On", "");
    let (it, tx) = request(&w, "GET", b"/", &[(b"Bad Name", b"x")], b"");
    strict(&it, "invalid request header name");
    assert!(anomalies(&tx).contains(&"invalid_header_name".into()));
    let (it, _) = request(&w, "GET", b"/", &[(b"X-A", b"a\x01b")], b"");
    strict(&it, "control characters");
    let (it, _) = request(&w, "GET", b"/", &[(b"X-A", b"a\tb")], b"");
    assert!(it.is_none(), "HTAB is legal in field values");
    // DetectionOnly: recorded, not blocked
    let (it, tx) = request(&waf("DetectionOnly", ""), "GET", b"/", &[(b"Bad Name", b"x")], b"");
    assert!(it.is_none());
    assert!(anomalies(&tx).contains(&"invalid_header_name".into()));
}

/// UTF-7/16/32 and EBCDIC bodies are decoded by some backends (IIS/.NET,
/// Java) while the WAF inspects raw bytes: `+ADw-script+AD4-` style bypass.
#[test]
fn dangerous_charsets_are_not_inspected_and_passed() {
    let rule = r#"SecRule ARGS "@contains <script>" "id:7,phase:2,deny,status:403""#;
    let w = waf("On", rule);
    for cs in [
        "utf-7",
        "UTF-16LE",
        "utf-32",
        "ibm037",
        "cp1026",
        "x-ebcdic-cp-us",
        "unicodeFFFE",
    ] {
        let ct = format!("application/x-www-form-urlencoded; charset={cs}");
        let (it, tx) = request(
            &w,
            "POST",
            b"/",
            &[(b"Content-Type", ct.as_bytes())],
            b"q=+ADw-script+AD4-",
        );
        strict(&it, "charset");
        assert!(anomalies(&tx).contains(&"dangerous_charset".into()), "{cs}");
    }
    for cs in ["utf-8", "iso-8859-1", "windows-1252"] {
        let ct = format!("application/x-www-form-urlencoded; charset={cs}");
        let (it, _) = request(&w, "POST", b"/", &[(b"Content-Type", ct.as_bytes())], b"q=hello");
        assert!(it.is_none(), "{cs}");
    }
    // the same trick inside a multipart part
    let body = b"--B\r\nContent-Disposition: form-data; name=\"q\"\r\nContent-Type: text/plain; charset=ibm037\r\n\r\nLo\xa2\x83\x99\x89\x97\xa3n\r\n--B--\r\n";
    let (it, tx) = request(
        &w,
        "POST",
        b"/",
        &[(b"Content-Type", b"multipart/form-data; boundary=B")],
        body,
    );
    assert_eq!(it.map(|i| i.status), Some(400));
    assert!(anomalies(&tx).contains(&"multipart_dangerous_charset".into()));
}

/// `/..;/` is folded to `/../` by servlet containers after path-parameter
/// stripping (Tomcat/Spring): a `REQUEST_FILENAME` rule never sees it.
#[test]
fn path_parameter_traversal() {
    let w = waf(
        "On",
        r#"SecRule REQUEST_FILENAME "@beginsWith /admin" "id:8,phase:1,deny,status:403""#,
    );
    for uri in [
        &b"/app/..;/admin"[..],
        b"/app/.;/..;/admin",
        b"/app/..;jsessionid=x/admin",
        b"/app/%2e%2e;/admin",
        b"/x/;/..;/admin",
    ] {
        let (it, tx) = request(&w, "GET", uri, &[], b"");
        strict(&it, "path parameter traversal");
        assert!(anomalies(&tx).contains(&"path_parameter_traversal".into()));
    }
    for uri in [&b"/a;jsessionid=1/b"[..], b"/shop/item;v=2", b"/a/b..;c/d"] {
        let (it, _) = request(&w, "GET", uri, &[], b"");
        assert!(it.is_none(), "{}", String::from_utf8_lossy(uri));
    }
}

#[test]
fn json_with_bom_is_parsed_not_skipped() {
    let w = waf(
        "On",
        r#"SecRule ARGS "@contains attack" "id:9,phase:2,deny,status:403""#,
    );
    let (it, tx) = request(
        &w,
        "POST",
        b"/",
        &[(b"Content-Type", b"application/json")],
        b"\xEF\xBB\xBF{\"a\":\"attack\"}",
    );
    assert_eq!(it.map(|i| i.rule_id), Some(9));
    assert!(anomalies(&tx).contains(&"json_bom".into()));
}

/// TX is attacker-fillable through setvar macros: bounded in keys and bytes,
/// exceeding it is inconclusive (fail-closed) instead of unbounded memory.
#[test]
fn tx_collection_is_bounded() {
    let rules = "SecRequestBodyLimit 13000000\nSecRequestBodyNoFilesLimit 13000000\n\
        SecAction \"id:10,phase:2,pass,nolog,setvar:tx.a=%{REQUEST_BODY},setvar:tx.b=%{REQUEST_BODY},setvar:tx.c=%{REQUEST_BODY}\"";
    let body = [b"x=".as_slice(), &vec![b'y'; 6 << 20]].concat();
    let hdr: &[(&[u8], &[u8])] = &[(b"Content-Type", b"application/x-www-form-urlencoded")];
    let (it, tx) = request(&waf("On", rules), "POST", b"/", hdr, &body);
    strict(&it, "TX collection limit");
    assert!(anomalies(&tx).contains(&"tx_budget_exceeded".into()));
    let total: usize = tx.collection("TX").iter().map(|(k, v)| k.len() + v.len()).sum();
    assert!(total <= 16 << 20, "{total}");
}

#[test]
fn captures_are_capped() {
    let rules = "SecRequestBodyLimit 4000000\nSecRequestBodyNoFilesLimit 4000000\n\
        SecRule ARGS:x \"@rx (a+)\" \"id:11,phase:2,pass,nolog,capture,setvar:tx.c=%{TX.1}\"";
    let body = [b"x=".as_slice(), &vec![b'a'; 3 << 20]].concat();
    let hdr: &[(&[u8], &[u8])] = &[(b"Content-Type", b"application/x-www-form-urlencoded")];
    let (_, tx) = request(&waf("On", rules), "POST", b"/", hdr, &body);
    let c = tx.tx_var("c").expect("capture stored");
    assert_eq!(c.len(), 1 << 20);
}

#[test]
fn redirect_location_is_percent_encoded() {
    let w = waf(
        "On",
        r#"SecRule ARGS:go "@streq 1" "id:12,phase:1,redirect:'https://example.com/%{ARGS.u}'""#,
    );
    let (it, _) = request(&w, "GET", b"/?go=1&u=%0d%0aSet-Cookie:%20a=1%22%3E", &[], b"");
    let it = it.unwrap();
    assert_eq!(it.action, "redirect");
    assert_eq!(it.data, "https://example.com/%0D%0ASet-Cookie:%20a=1%22%3E");
}

#[test]
fn sqli_closing_paren_union() {
    let w = waf("On", r#"SecRule ARGS "@detectSQLi" "id:13,phase:2,deny,status:403""#);
    for q in [
        &b"/?id=1)%20union%20select%20password%20from%20users--"[..],
        b"/?id=1))%20UNION%20SELECT%20name%20FROM%20sysobjects",
    ] {
        let (it, _) = request(&w, "GET", q, &[], b"");
        assert_eq!(it.map(|i| i.rule_id), Some(13), "{}", String::from_utf8_lossy(q));
    }
}

/// Every recursive structure an input can control has a depth bound: deep
/// nesting is an error or a body error, never a stack overflow (which would
/// abort the process: catch_unwind cannot contain it).
#[test]
fn deep_nesting_is_bounded_everywhere() {
    use corus::regex::Regex;
    let n = 100_000;
    for p in [
        format!("{}a{}", "(".repeat(n), ")".repeat(n)),
        format!("{}a{}", "(?:".repeat(n), ")".repeat(n)),
        format!("{}a{}", "(?i:".repeat(n), ")".repeat(n)),
        vec!["a"; 1_000_000].join("|"),
        "a*".repeat(1_000_000),
    ] {
        assert!(Regex::new(&p).is_err());
    }
    let w = waf(
        "On",
        r#"SecRule XML:/* "@contains evil" "id:1,phase:2,deny,status:403""#,
    );
    let body = format!("{}evil{}", "<a>".repeat(n), "</a>".repeat(n));
    let (it, _) = request(&w, "POST", b"/", &[(b"Content-Type", b"text/xml")], body.as_bytes());
    assert_eq!(it.map(|i| i.status), Some(400));
    let json = format!("{}1{}", "[".repeat(n), "]".repeat(n));
    let (it, _) = request(
        &w,
        "POST",
        b"/",
        &[(b"Content-Type", b"application/json")],
        json.as_bytes(),
    );
    assert_eq!(it.map(|i| i.status), Some(400));
}

/// Every charset parameter counts, not just the first, and the RFC 5987
/// `charset*` form counts too: a safe first value must not hide a UTF-16 one.
#[test]
fn every_charset_parameter_is_checked() {
    let w = waf("On", "");
    for ct in [
        &b"application/x-www-form-urlencoded; charset=utf-8; charset=utf-16"[..],
        b"application/x-www-form-urlencoded; charset*=utf-8''utf-16",
        b"application/x-www-form-urlencoded; charset=x-utf-16le",
        b"application/x-www-form-urlencoded; charset=utf_7",
    ] {
        let (it, tx) = request(&w, "POST", b"/", &[(b"Content-Type", ct)], b"q=x");
        strict(&it, "charset");
        assert!(
            anomalies(&tx).contains(&"dangerous_charset".into()),
            "{:?}",
            String::from_utf8_lossy(ct)
        );
    }
    let (it, _) = request(
        &w,
        "POST",
        b"/",
        &[(
            b"Content-Type",
            b"application/x-www-form-urlencoded; charset=utf-8; charset*=utf-8''utf-8",
        )],
        b"q=x",
    );
    assert!(it.is_none());
}

/// A DOCTYPE internal subset is a strict error (the backend expands what the
/// WAF does not), and an empty-filename part's payload is inspected as a field.
#[test]
fn xml_internal_subset_and_empty_filename() {
    let w = waf("On", "");
    let (it, tx) = request(
        &w,
        "POST",
        b"/",
        &[(b"Content-Type", b"application/xml")],
        b"<!DOCTYPE r [<!ENTITY x \"boom\">]><r>&x;</r>",
    );
    assert_eq!(it.map(|i| i.status), Some(400));
    assert!(anomalies(&tx).contains(&"xml_doctype".into()));
    // plain DOCTYPE without a subset stays an anomaly only
    let (it, _) = request(
        &w,
        "POST",
        b"/",
        &[(b"Content-Type", b"application/xml")],
        b"<!DOCTYPE r><r>ok</r>",
    );
    assert!(it.is_none());
    let rule = r#"SecRule ARGS_POST "@contains <script>" "id:9,phase:2,deny,status:403""#;
    let body = b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"\"\r\n\r\n<script>\r\n--B--\r\n";
    let (it, _) = request(
        &waf("On", rule),
        "POST",
        b"/",
        &[(b"Content-Type", b"multipart/form-data; boundary=B")],
        body,
    );
    assert_eq!(it.map(|i| i.status), Some(403));
}
