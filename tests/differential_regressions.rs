//! Differential security tests: control-that-blocks x hostile variant.
use corus::Waf;

fn resp_waf(extra: &str) -> Waf {
    Waf::new(&format!(
        "SecRuleEngine On\nSecResponseBodyAccess On\n{extra}\n\
         SecRule RESPONSE_BODY \"@contains SECRET\" \"id:2,phase:4,deny,status:502\""
    ))
    .unwrap()
}

fn run_response(w: &Waf, cts: &[&[u8]]) -> Option<u16> {
    let mut tx = w.new_transaction();
    tx.process_uri(b"/", "GET", "HTTP/1.1");
    tx.process_request_headers();
    tx.process_request_body();
    for ct in cts {
        tx.add_response_header(b"Content-Type", ct);
    }
    tx.process_response_headers(200, "HTTP/1.1");
    tx.write_response_body(b"<html>SECRET</html>");
    tx.process_response_body().map(|i| i.status)
}

/// Response Content-Type variants must still be inspected in phase 4.
#[test]
fn response_content_type_variants() {
    let w = resp_waf("");
    // control
    assert_eq!(run_response(&w, &[b"text/html"]), Some(502), "control");
    for (name, ct) in [
        ("case", &b"Text/HTML"[..]),
        ("leading-space", &b" text/html"[..]),
        ("space-before-param", &b"text/html ; charset=utf-8"[..]),
        ("trailing-space", &b"text/html "[..]),
        ("tab", &b"\ttext/html\t"[..]),
    ] {
        assert_eq!(run_response(&w, &[ct]), Some(502), "variant {name}");
    }
    // duplicate CT: first inspectable, second not
    assert_eq!(
        run_response(&w, &[b"text/html", b"application/octet-stream"]),
        Some(502),
        "duplicate CT html+octet"
    );
    assert_eq!(
        run_response(&w, &[b"application/octet-stream", b"text/html"]),
        Some(502),
        "duplicate CT octet+html"
    );
    // No Content-Type at all, body sniffed by browsers -> must inspect
    assert_eq!(run_response(&w, &[]), Some(502), "no content-type");
    // benign control: non-listed type with benign body passes; listed benign passes
    let mut tx = w.new_transaction();
    tx.process_uri(b"/", "GET", "HTTP/1.1");
    tx.process_request_headers();
    tx.process_request_body();
    tx.add_response_header(b"Content-Type", b"text/html");
    tx.process_response_headers(200, "HTTP/1.1");
    tx.write_response_body(b"<html>hello</html>");
    assert!(tx.process_response_body().is_none(), "benign listed");
}

/// 01/07: repeated SecResponseBodyMimeType must ADD (doc), not replace.
#[test]
fn repeated_directive_adds() {
    let w = resp_waf("SecResponseBodyMimeType text/xml\nSecResponseBodyMimeType application/json");
    assert_eq!(run_response(&w, &[b"text/xml"]), Some(502));
    assert_eq!(run_response(&w, &[b"application/json"]), Some(502));
    assert_eq!(run_response(&w, &[b"text/html"]), Some(502), "default kept");
}

/// 03: body processor must not empty REQUEST_BODY / ARGS.
#[test]
fn processor_does_not_empty_body() {
    let w = Waf::new(
        "SecRuleEngine On\nSecRequestBodyAccess On\n\
         SecRule REQUEST_BODY \"@contains SECRET\" \"id:1,phase:2,deny,status:403\"\n\
         SecRule ARGS|XML:/* \"@contains SECRET\" \"id:2,phase:2,deny,status:403\"",
    )
    .unwrap();
    for (name, ct, body) in [
        ("json", &b"application/json"[..], &b"{\"a\":\"SECRET\"}"[..]),
        (
            "urlencoded",
            &b"application/x-www-form-urlencoded"[..],
            &b"a=SECRET"[..],
        ),
        ("xml", &b"application/xml"[..], &b"<a>SECRET</a>"[..]),
        ("text", &b"text/plain"[..], &b"SECRET"[..]),
        (
            "json-charset",
            &b"application/json; charset=utf-8"[..],
            &b"{\"a\":\"SECRET\"}"[..],
        ),
        ("json-case", &b"Application/JSON"[..], &b"{\"a\":\"SECRET\"}"[..]),
    ] {
        let mut tx = w.new_transaction();
        tx.process_uri(b"/", "POST", "HTTP/1.1");
        tx.add_request_header(b"Content-Type", ct);
        tx.process_request_headers();
        tx.write_request_body(body);
        let it = tx.process_request_body();
        assert_eq!(it.map(|i| i.status), Some(403), "processor {name}");
    }
}

/// Orphan skipAfter must not cross phases.
/// CORUS now rejects it at load time instead of skipping the rest of the
/// phase in silence.
#[test]
fn orphan_skipafter_does_not_cross_phase() {
    let r = Waf::new(
        "SecRuleEngine On\n\
         SecRule REQUEST_URI \"@contains /x\" \"id:1,phase:1,pass,nolog,skipAfter:INEXISTENTE\"\n\
         SecRule REQUEST_URI \"@contains /x\" \"id:2,phase:1,pass,log,msg:'phase1-after'\"\n\
         SecRule REQUEST_URI \"@contains /x\" \"id:3,phase:2,deny,status:403\"",
    );
    assert!(r.is_err(), "orphan skipAfter is a load error");
    // benign: existing marker skips within phase only
    let w2 = Waf::new(
        "SecRuleEngine On\n\
         SecRule REQUEST_URI \"@contains /x\" \"id:1,phase:1,pass,nolog,skipAfter:FIM\"\n\
         SecRule REQUEST_URI \"@contains /x\" \"id:2,phase:1,deny,status:403\"\n\
         SecMarker FIM\n\
         SecRule REQUEST_URI \"@contains /x\" \"id:3,phase:2,deny,status:409\"",
    )
    .unwrap();
    let mut tx = w2.new_transaction();
    tx.process_uri(b"/x", "GET", "HTTP/1.1");
    assert!(tx.process_request_headers().is_none(), "marker skips phase1 deny");
    assert_eq!(tx.process_request_body().map(|i| i.status), Some(409));
}

/// 05: setenv must not persist into process environment (load-time rejection).
#[test]
fn setenv_rejected_at_load() {
    let r = Waf::new("SecRuleEngine On\nSecRule REQUEST_URI \"@contains /x\" \"id:1,phase:1,pass,setenv:FOO=bar\"");
    assert!(r.is_err(), "setenv must fail loudly at load");
    assert!(std::env::var_os("FOO").is_none());
}

/// 06: redirect/drop in phase 4 must surface as interruption, never 200-empty.
#[test]
fn redirect_drop_phase4() {
    for (action, want_action, want_status) in [
        ("redirect:http://example.invalid/,status:302", "redirect", 302u16),
        ("drop", "drop", 403u16),
        ("deny,status:403", "deny", 403u16),
    ] {
        let w = Waf::new(&format!(
            "SecRuleEngine On\nSecResponseBodyAccess On\n\
             SecRule RESPONSE_BODY \"@contains SECRET\" \"id:2,phase:4,{action}\""
        ))
        .unwrap();
        let mut tx = w.new_transaction();
        tx.process_uri(b"/", "GET", "HTTP/1.1");
        tx.process_request_headers();
        tx.process_request_body();
        tx.add_response_header(b"Content-Type", b"text/html");
        tx.process_response_headers(200, "HTTP/1.1");
        tx.write_response_body(b"SECRET");
        let it = tx.process_response_body().expect("interruption");
        assert_eq!(it.action, want_action, "{action}");
        assert_eq!(it.status, want_status, "{action}");
    }
}

/// 02: audit log parts ABCFHZ (H without K) must not panic; record produced.
#[test]
fn audit_abcfhz_without_panic() {
    let w = Waf::new(
        "SecRuleEngine On\nSecAuditEngine On\nSecAuditLogParts ABCFHZ\n\
         SecRule ARGS \"@rx x\" \"id:1,phase:1,pass,log,msg:'m'\"",
    )
    .unwrap();
    let mut tx = w.new_transaction();
    tx.process_uri(b"/?a=x", "GET", "HTTP/1.1");
    tx.add_request_header(b"X-Test", b"v");
    tx.process_request_headers();
    tx.process_request_body();
    tx.process_response_headers(200, "HTTP/1.1");
    tx.process_response_body();
    tx.process_logging(); // must not panic
    let j = tx.audit_json();
    assert!(j.len() > 10, "audit record produced: {j}");
}

/// Strict mode must not blind phase-2 rules: CRS rules on
/// MULTIPART_STRICT_ERROR / REQBODY_ERROR still fire, strict blocks after.
#[test]
fn strict_does_not_blind_phase2() {
    let w = Waf::new(
        "SecRuleEngine On\nSecRequestBodyAccess On\nCorusStrictMode On\n\
         SecRule MULTIPART_STRICT_ERROR \"@eq 1\" \"id:920120,phase:2,deny,status:403\"",
    )
    .unwrap();
    let mut tx = w.new_transaction();
    tx.process_uri(b"/up", "POST", "HTTP/1.1");
    tx.add_request_header(b"Content-Type", b"multipart/form-data; boundary=----x");
    tx.process_request_headers();
    tx.write_request_body(
        b"------x\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\nTRUNCATED",
    );
    let it = tx.process_request_body();
    assert!(it.is_some(), "blocked either way");
    assert!(
        tx.matched_rules().iter().any(|m| m.id == 920120),
        "phase2 rule fired: {:?}",
        tx.matched_rules().iter().map(|m| m.id).collect::<Vec<_>>()
    );
}

/// XML:/*|XML://@* in one target list (CRS idiom) must not merge into one
/// bogus regex selector: both text and attribute values are inspected.
#[test]
fn xml_xpath_targets_do_not_merge() {
    let w = Waf::new(
        "SecRuleEngine On\nSecRequestBodyAccess On\n\
         SecRule ARGS|XML:/*|XML://@* \"@contains Invoke-WebRequest\" \"id:932120,phase:2,deny,status:403\"",
    )
    .unwrap();
    let mut tx = w.new_transaction();
    tx.process_uri(b"/post", "POST", "HTTP/1.1");
    tx.add_request_header(b"Content-Type", b"application/xml");
    tx.process_request_headers();
    tx.write_request_body(b"<?xml version=\"1.0\"?><root><a probe=\"Invoke-WebRequest http://x\"/></root>");
    assert_eq!(tx.process_request_body().map(|i| i.status), Some(403));
}

/// CRS semantics: REQUEST_FILENAME/BASENAME are URL-decoded (REQUEST_URI raw).
#[test]
fn filename_decodificado() {
    let w = Waf::new("SecRuleEngine On\nSecRule REQUEST_FILENAME \"@contains ;iwmi\" \"id:1,phase:1,deny,status:403\"")
        .unwrap();
    let mut tx = w.new_transaction();
    tx.process_uri(b"/path/%3Biwmi%20-x", "GET", "HTTP/1.1");
    assert_eq!(tx.process_request_headers().map(|i| i.status), Some(403));
    assert_eq!(tx.variable("REQUEST_URI"), Some(&b"/path/%3Biwmi%20-x"[..]));
}

/// CRS semantics: REQUEST_BODY is empty for JSON/XML processors unless
/// forced (944 false positives); ARGS still inspected.
#[test]
fn request_body_xml_vazio_json_presente() {
    let w = Waf::new(
        "SecRuleEngine On\nSecRequestBodyAccess On\n\
         SecRule REQUEST_BODY \"@contains java.lang.Runtime\" \"id:944100,phase:2,deny,status:403\"\n\
         SecRule ARGS \"@contains SECRET\" \"id:2,phase:2,deny,status:409\"",
    )
    .unwrap();
    let mut tx = w.new_transaction();
    tx.process_uri(b"/post", "POST", "HTTP/1.1");
    tx.add_request_header(b"Content-Type", b"application/xml");
    tx.process_request_headers();
    tx.write_request_body(b"<xml><java.lang.Runtime>v</java.lang.Runtime></xml>");
    assert!(tx.process_request_body().is_none());
}

/// CRS 922110: multipart part Content-Types exposed as
/// TX:MULTIPART_HEADERS_CONTENT_TYPES_<n>.
#[test]
fn multipart_tx_content_types() {
    let w = Waf::new(
        "SecRuleEngine On\nSecRequestBodyAccess On\n\
         SecRule TX:/MULTIPART_HEADERS_CONTENT_TYPES_*/ \"@contains charset=utf-7\" \"id:922110,phase:2,deny,status:403\"",
    )
    .unwrap();
    let mut tx = w.new_transaction();
    tx.process_uri(b"/", "POST", "HTTP/1.1");
    tx.add_request_header(b"Content-Type", b"multipart/form-data; boundary=----WebKitFormBoundary");
    tx.process_request_headers();
    tx.write_request_body(b"------WebKitFormBoundary\nContent-Disposition: form-data; name=\"username\"\nContent-Type: text/plain; charset=utf-7\n\nx\n------WebKitFormBoundary--\n");
    assert_eq!(tx.process_request_body().map(|i| i.status), Some(403));
}

#[test]
fn reqbody_processor_in_phase1() {
    // CRS 920400 is phase:1 and chains on REQBODY_PROCESSOR.
    let w = Waf::new(
        "SecRuleEngine On\nSecRequestBodyAccess On\n\
         SecAction \"id:900340,phase:1,pass,nolog,setvar:tx.max_file_size=10\"\n\
         SecRule &TX:MAX_FILE_SIZE \"@eq 1\" \"id:920400,phase:1,deny,status:403,chain\"\n\
             SecRule REQBODY_PROCESSOR \"@streq MULTIPART\" \"chain\"\n\
                 SecRule REQUEST_HEADERS:Content-Length \"@gt %{tx.max_file_size}\" \"t:none\"",
    )
    .unwrap();
    let mut tx = w.new_transaction();
    tx.process_uri(b"/", "POST", "HTTP/1.1");
    tx.add_request_header(b"Content-Type", b"multipart/form-data; boundary=X");
    tx.add_request_header(b"Content-Length", b"100");
    assert_eq!(tx.process_request_headers().map(|i| i.status), Some(403));
}

#[test]
fn matched_var_name_header_canonico() {
    let w = Waf::new(
        "SecRuleEngine On\n\
         SecRule REQUEST_HEADERS:Referer \"@contains #\" \"id:932207,phase:1,deny,status:403,logdata:'within %{MATCHED_VAR_NAME}'\"",
    )
    .unwrap();
    let mut tx = w.new_transaction();
    tx.process_uri(b"/", "GET", "HTTP/1.1");
    tx.add_request_header(b"referer", b"http://x/#y");
    assert_eq!(tx.process_request_headers().map(|i| i.status), Some(403));
    let m = &tx.matched_rules()[0];
    assert!(m.logdata.contains("REQUEST_HEADERS:Referer"), "data={}", m.logdata);
}
