//! Reproducible security regression tests.
//! Each test sends an attack shape to CORUS and asserts that the
//! payload is still inspected (or the request is rejected), never bypassed.
use corus::{Interruption, Transaction, Waf};

fn waf(extra: &str) -> Waf {
    Waf::new(&format!("SecRuleEngine On\nSecRequestBodyAccess On\n{extra}")).unwrap_or_else(|e| panic!("{e}"))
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

const SQLI_RULE: &str = r#"SecRule ARGS|ARGS_NAMES|REQUEST_COOKIES|FILES|XML:/* "@detectSQLi" "id:942100,phase:2,deny,status:403,t:none,t:urlDecodeUni""#;

/// "//uploads/shell.php" must keep its full path in REQUEST_FILENAME.
#[test]
fn double_slash_request_filename() {
    let w = waf(r#"SecRule REQUEST_FILENAME "@rx ^/+uploads/.*\.php$" "id:1,phase:1,deny,status:403""#);
    let (it, tx) = request(&w, "GET", b"//uploads/shell.php?x=1", &[], b"");
    assert_eq!(tx.variable("REQUEST_FILENAME"), Some(&b"//uploads/shell.php"[..]));
    assert_eq!(it.unwrap().rule_id, 1);
}

/// control bytes in the URI must not empty QUERY_STRING/ARGS_GET.
#[test]
fn uri_parse_failure_keeps_args() {
    let lenient = waf(&format!("CorusStrictMode Off\n{SQLI_RULE}"));
    for uri in [
        &b"/search?q=1' or '1'='1\rhdr: x"[..],
        b"/search?q=1' or '1'='1\tx=1",
        b"/search?q=1' or '1'='1\x00",
    ] {
        let (it, tx) = request(&lenient, "GET", uri, &[], b"");
        assert!(!tx.collection("ARGS_GET").is_empty(), "ARGS_GET must be populated");
        assert_eq!(tx.variable("URI_PARSE_ERROR"), Some(&b"1"[..]));
        assert_eq!(it.expect("payload must still be inspected").rule_id, 942100);
    }
    // Default (strict) mode rejects malformed request-targets outright.
    let (it, _) = request(&waf(""), "GET", b"/a?b=c\rd", &[], b"");
    assert_eq!(it.unwrap().status, 400);
}

/// a dotted decoy key must not overwrite the nested payload.
#[test]
fn json_key_collision() {
    let w = waf(SQLI_RULE);
    let body = br#"{"account":{"role":"1' OR '1'='1"},"account.role":"safe"}"#;
    let (it, tx) = request(&w, "POST", b"/api", &[(b"Content-Type", b"application/json")], body);
    assert_eq!(it.expect("collision must not hide the payload").rule_id, 942100);
    assert_eq!(tx.collection("PARSER_ANOMALIES")[0].0, b"json_name_collision");
    // also case-variant keys
    let body = br#"{"Role":"1' OR '1'='1","role":"safe"}"#;
    let (it, _) = request(&w, "POST", b"/api", &[(b"Content-Type", b"application/json")], body);
    assert!(it.is_some());
}

/// deeply nested JSON must not crash the process.
#[test]
fn deep_json_no_crash() {
    let w = waf("SecRequestBodyLimit 20000000\nSecRequestBodyNoFilesLimit 20000000");
    let body = "[".repeat(5_000_000);
    let t = std::time::Instant::now();
    let (it, tx) = request(
        &w,
        "POST",
        b"/api",
        &[(b"Content-Type", b"application/json")],
        body.as_bytes(),
    );
    assert_eq!(it.unwrap().status, 400);
    assert_eq!(tx.variable("REQBODY_ERROR"), Some(&b"1"[..]));
    assert!(t.elapsed().as_secs() < 2);
}

/// Content-Type variants must still select the urlencoded processor.
#[test]
fn content_type_parameters() {
    let w = waf(SQLI_RULE);
    for ct in [
        &b"application/x-www-form-urlencoded;charset=UTF-8"[..],
        b" application/x-www-form-urlencoded",
        b"APPLICATION/X-WWW-FORM-URLENCODED ; foo=bar",
        b"application/x-www-form-urlencoded-evil",
    ] {
        let (it, _) = request(&w, "POST", b"/login", &[(b"Content-Type", ct)], b"user=admin'--&pass=x");
        assert!(
            it.is_some(),
            "bypass with Content-Type {:?}",
            String::from_utf8_lossy(ct)
        );
    }
    // Two Content-Type headers are a parser-differential vector: rejected.
    let (it, _) = request(
        &w,
        "POST",
        b"/login",
        &[
            (b"Content-Type", b"text/plain"),
            (b"Content-Type", b"application/x-www-form-urlencoded"),
        ],
        b"user=x",
    );
    assert_eq!(it.unwrap().status, 400);
}

/// control characters next to '=' must not rename a cookie.
#[test]
fn cookie_control_chars() {
    let w = waf(r#"SecRule REQUEST_COOKIES:session "@detectSQLi" "id:7,phase:1,deny""#);
    let (it, tx) = request(
        &w,
        "GET",
        b"/",
        &[(b"Cookie", b"session\x01=x' OR '1'='1; other=1")],
        b"",
    );
    assert_eq!(it.expect("cookie must be found by its real name").rule_id, 7);
    assert!(tx
        .collection("PARSER_ANOMALIES")
        .iter()
        .any(|(k, _)| *k == b"cookie_control_chars"));
}

fn mp_body(disposition_extra: &str, content: &str, close: bool) -> Vec<u8> {
    let mut b = format!(
        "--BOUND\r\nContent-Disposition: form-data; name=\"f\"{disposition_extra}\r\nContent-Type: application/octet-stream\r\n\r\n{content}\r\n"
    );
    if close {
        b.push_str("--BOUND--\r\n");
    }
    b.into_bytes()
}

const MP_CT: &[u8] = b"multipart/form-data; boundary=BOUND";

/// filename* decoy. Both names are inspected; strict mode rejects.
#[test]
fn filename_star_decoy() {
    let rule = r#"SecRule FILES "@rx (?i)\.php$" "id:933110,phase:2,deny,status:403""#;
    let body = mp_body(
        "; filename=\"safe.txt\"; filename*=ISO-8859-1''evil.php",
        "<?php system($_GET[c]); ?>",
        true,
    );
    let (it, _) = request(
        &waf(&format!("CorusStrictMode Off\n{rule}")),
        "POST",
        b"/up",
        &[(b"Content-Type", MP_CT)],
        &body,
    );
    assert_eq!(it.expect("decoy must not hide evil.php").rule_id, 933110);
    // Strict mode on: phase-2 rules run before the strict block (CRS
    // compatibility), so the rule's 403 wins and the strict anomaly is
    // still recorded. Blocked either way; never forwarded.
    let (it, tx) = request(&waf(rule), "POST", b"/up", &[(b"Content-Type", MP_CT)], &body);
    let it = it.unwrap();
    assert_eq!(it.status, 403);
    assert_eq!(it.rule_id, 933110);
    assert!(tx.matched_rules().iter().any(|m| m.id == 0));
}

/// a truncated multipart body must raise MULTIPART_STRICT_ERROR.
#[test]
fn truncated_multipart() {
    let rule = r#"SecRule MULTIPART_STRICT_ERROR "!@eq 0" "id:200003,phase:2,deny,status:400""#;
    let body = mp_body("", "' or 1=1--", false);
    let (it, tx) = request(
        &waf(&format!("CorusStrictMode Off\n{rule}")),
        "POST",
        b"/up",
        &[(b"Content-Type", MP_CT)],
        &body,
    );
    assert_eq!(tx.variable("MULTIPART_STRICT_ERROR"), Some(&b"1"[..]));
    assert_eq!(it.unwrap().rule_id, 200003);
    let (it, _) = request(&waf(""), "POST", b"/up", &[(b"Content-Type", MP_CT)], &body);
    assert_eq!(it.unwrap().status, 400, "strict mode works even without rule 200003");
}

/// request data can never forge or split audit-log records.
#[test]
fn audit_log_injection() {
    let dir = std::env::temp_dir().join(format!("corus-audit-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("audit.log");
    let w = waf(&format!(
        "SecAuditEngine On\nSecAuditLogParts ABCFHZ\nSecAuditLog {}\nSecRule ARGS \"@rx x\" \"id:1,phase:1,pass,log,msg:'m'\"",
        log.display()
    ));
    let evil: &[u8] = b"v\r\n{\"transaction\":{\"id\":\"FORGED\"}}\n\x1b[2J";
    let (_, mut tx) = request(&w, "POST", b"/?a=x%0d%0aFORGED", &[(b"User-Agent", evil)], evil);
    tx.process_logging();
    let content = std::fs::read_to_string(&log).unwrap();
    assert_eq!(content.lines().count(), 1, "exactly one record");
    assert!(!content.contains('\x1b'));
    assert!(content.contains("\\r\\n"));
    std::fs::remove_dir_all(&dir).ok();
}

/// parameter flooding past the arguments limit is never a silent drop.
#[test]
fn argument_limit_flooding() {
    let mut q = String::from("/?");
    for i in 0..1000 {
        q.push_str(&format!("p{i}=1&"));
    }
    q.push_str("attack=1'%20or%20'1'%3D'1");
    let (it, _) = request(&waf(SQLI_RULE), "GET", q.as_bytes(), &[], b"");
    assert_eq!(it.unwrap().status, 400);
    let (_, tx) = request(
        &waf(&format!("CorusStrictMode Off\n{SQLI_RULE}")),
        "GET",
        q.as_bytes(),
        &[],
        b"",
    );
    assert_eq!(tx.variable("ARGUMENTS_LIMIT_REACHED"), Some(&b"1"[..]));
    // Multipart fields also count against the limit.
    let mut body = String::new();
    for i in 0..1001 {
        body.push_str(&format!(
            "--BOUND\r\nContent-Disposition: form-data; name=\"f{i}\"\r\n\r\nv\r\n"
        ));
    }
    body.push_str("--BOUND--\r\n");
    let (it, _) = request(&waf(""), "POST", b"/", &[(b"Content-Type", MP_CT)], body.as_bytes());
    assert_eq!(it.unwrap().status, 400);
}

/// t:jsDecode must decode octal escapes, not turn them into NUL.
#[test]
fn jsdecode_octal() {
    let w = waf(r#"SecRule ARGS "@rx (?i)<script" "id:941110,phase:1,deny,t:none,t:jsDecode""#);
    let (it, _) = request(&w, "GET", b"/?q=%5C74script%5C76alert(1)", &[], b"");
    assert_eq!(it.unwrap().rule_id, 941110);
}

/// many file parts are bounded, no descriptors used.
#[test]
fn many_file_parts_bounded() {
    let mut body = String::new();
    for i in 0..500 {
        body.push_str(&format!(
            "--BOUND\r\nContent-Disposition: form-data; name=\"f{i}\"; filename=\"{i}.txt\"\r\n\r\nx\r\n"
        ));
    }
    body.push_str("--BOUND--\r\n");
    let w = waf("SecUploadFileLimit 100");
    let (it, tx) = request(&w, "POST", b"/", &[(b"Content-Type", MP_CT)], body.as_bytes());
    assert_eq!(tx.variable("MULTIPART_FILE_LIMIT_EXCEEDED"), Some(&b"1"[..]));
    assert_eq!(it.unwrap().status, 400);
}

/// malformed multipart Content-Type must never crash the host.
#[test]
fn malformed_multipart_no_crash() {
    let w = waf("");
    for ct in [
        &b"multipart/form-data; boundary="[..],
        b"multipart/form-data",
        b"multipart/form-data; boundary=a; boundary=b",
        b"multipart/form-data; boundary=\"unterminated",
        b"multipart/form-data; boundary=\xff\xfe",
    ] {
        let (it, _) = request(&w, "POST", b"/", &[(b"Content-Type", ct)], b"--a\r\n\r\n");
        assert_eq!(it.unwrap().status, 400);
    }
}

/// ReDoS: catastrophic patterns run in linear time (RE2 semantics, no backtracking).
#[test]
fn redos_is_impossible() {
    let w = waf(r#"SecRule ARGS "@rx ^(a+)+$" "id:1,phase:1,deny"
SecRule ARGS "@rx (x+x+)+y" "id:2,phase:1,deny""#);
    let mut uri = b"/?q=".to_vec();
    uri.extend(std::iter::repeat(b'a').take(100_000));
    uri.push(b'!');
    let t = std::time::Instant::now();
    let _ = request(&w, "GET", &uri, &[], b"");
    let mut uri = b"/?q=".to_vec();
    uri.extend(std::iter::repeat(b'x').take(100_000));
    let _ = request(&w, "GET", &uri, &[], b"");
    assert!(t.elapsed().as_secs() < 2, "took {:?}", t.elapsed());
}

/// XXE / billion laughs: entities are never expanded.
#[test]
fn xml_entities_never_expanded() {
    let w = waf(SQLI_RULE);
    let lol = b"<?xml version=\"1.0\"?><!DOCTYPE l [<!ENTITY a \"aaaaaaaaaa\"><!ENTITY b \"&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;\"><!ENTITY c \"&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;\">]><r>&c; 1' or '1'='1</r>";
    let (it, tx) = request(&w, "POST", b"/", &[(b"Content-Type", b"application/xml")], lol);
    assert_eq!(it.unwrap().rule_id, 942100);
    assert!(tx
        .collection("PARSER_ANOMALIES")
        .iter()
        .any(|(k, _)| *k == b"xml_doctype"));
}

/// Unsupported operators/actions fail loudly at load time instead of being ignored.
#[test]
fn unsupported_constructs_fail_loudly() {
    assert!(Waf::new(r#"SecRule ARGS "@rbl bl.example" "id:1,phase:1,deny""#).is_err());
    assert!(Waf::new(r#"SecRule ARGS "@rx a" "id:1,phase:1,exec:/tmp/x.sh""#).is_err());
    assert!(Waf::new(r#"SecRule ARGS "@rx (?<=a)b" "id:1,phase:1,deny""#).is_err());
    assert!(Waf::new("SecRemoteRules key https://example.com/rules.conf").is_err());
}

/// A leading Unicode space (U+00A0, ...) before the media type must not
/// hide JSON/XML bodies from body processors while Go backends
/// (`mime.ParseMediaType`) still parse them. CORUS trims Unicode space like the backends do, inspects the
/// body in every mode and flags the header (strict 400 when blocking).
#[test]
fn unicode_space_before_media_type() {
    let detect = Waf::new(&format!(
        "SecRuleEngine DetectionOnly\nSecRequestBodyAccess On\n{SQLI_RULE}"
    ))
    .unwrap();
    let block = waf(SQLI_RULE);
    let mp = b"--B\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n1' or '1'='1\r\n--B--\r\n".to_vec();
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("\u{a0}application/json", br#"{"q":"1' or '1'='1"}"#.to_vec()),
        ("application/json\u{a0}", br#"{"q":"1' or '1'='1"}"#.to_vec()),
        ("\u{3000}multipart/form-data; boundary=B", mp.clone()),
        ("\u{2000}\u{a0}multipart/form-data; boundary=B", mp),
        ("\u{a0}text/xml", b"<q>1' or '1'='1</q>".to_vec()),
        ("\u{a0}application/x-www-form-urlencoded", b"q=1' or '1'='1".to_vec()),
    ];
    for (ct, body) in cases {
        let h: &[(&[u8], &[u8])] = &[(b"Content-Type", ct.as_bytes())];
        let (_, tx) = request(&detect, "POST", b"/", h, &body);
        assert!(
            tx.matched_rules().iter().any(|m| m.id == 942100),
            "{ct:?}: body not inspected"
        );
        assert!(tx
            .collection("PARSER_ANOMALIES")
            .iter()
            .any(|(k, _)| *k == b"invalid_content_type"));
        let (it, _) = request(&block, "POST", b"/", h, &body);
        assert!(it.is_some(), "{ct:?}");
    }
}
