//! Standards-compatibility regressions: RFC 9110/9112 proxy behaviour and
//! ModSecurity SecLang surface (transforms, operators, directives, audit
//! parts) that used to be missing or silently divergent.
use corus::proxy::{spawn, ProxyConfig};
use corus::Waf;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

// ---------------------------------------------------------------- helpers

fn waf(rules: &str) -> Waf {
    Waf::new(&format!("SecRuleEngine On\nSecRequestBodyAccess On\n{rules}")).unwrap_or_else(|e| panic!("{e}"))
}

fn get(w: &Waf, uri: &str) -> Option<corus::Interruption> {
    let mut tx = w.new_transaction();
    tx.process_connection("10.0.0.1", 5555, "10.0.0.2", 80);
    tx.process_uri(uri.as_bytes(), "GET", "HTTP/1.1");
    tx.add_request_header(b"Host", b"example.com");
    tx.process_request_headers().or_else(|| tx.process_request_body())
}

type Seen = Arc<Mutex<Vec<Vec<u8>>>>;

fn upstream(resp: Vec<u8>) -> (String, Seen) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let s2 = seen.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let seen = s2.clone();
            let resp = resp.clone();
            std::thread::spawn(move || {
                s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let mut buf = Vec::new();
                let mut chunk = [0u8; 65536];
                let need = loop {
                    if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..p]).to_ascii_lowercase();
                        let cl = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .map(|v| v.trim().parse::<usize>().unwrap())
                            .unwrap_or(0);
                        break p + 4 + cl;
                    }
                    match s.read(&mut chunk) {
                        Ok(0) | Err(_) => break 0,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                };
                while buf.len() < need {
                    match s.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                seen.lock().unwrap().push(buf);
                let _ = s.write_all(&resp);
            });
        }
    });
    (addr, seen)
}

fn ok() -> Vec<u8> {
    b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 5\r\n\r\nhello".to_vec()
}

fn proxy(up: &str) -> SocketAddr {
    let cfg = ProxyConfig {
        listen: "127.0.0.1:0".into(),
        upstream: up.into(),
        workers: 8,
        queue: 64,
        ..Default::default()
    };
    spawn(waf(""), cfg).unwrap()
}

fn send(addr: SocketAddr, req: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let _ = s.write_all(req);
    let _ = s.shutdown(std::net::Shutdown::Write);
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    out
}

fn status(resp: &[u8]) -> u16 {
    std::str::from_utf8(&resp[9.min(resp.len())..12.min(resp.len())])
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

// ---------------------------------------------------------------- SecLang

#[test]
fn parity_transforms() {
    // 'A' = 0x41 (two set bits): even parity keeps 8th bit 0, odd sets it,
    // zero clears it. 0xC1 has low 7 bits 0x41.
    for (t, want) in [
        ("parityEven7bit", "41"),
        ("parityOdd7bit", "c1"),
        ("parityZero7bit", "41"),
    ] {
        let w = waf(&format!(
            "SecRule ARGS:x \"@streq {want}\" \"id:1,phase:1,deny,t:none,t:{t},t:hexEncode\""
        ));
        assert!(get(&w, "/?x=A").is_some(), "t:{t} on 'A' must give {want}");
        assert!(get(&w, "/?x=B").is_none(), "t:{t} on 'B'");
    }
    // 'B' = 0x42 (two set bits) under odd parity becomes 0xC2.
    let w = waf("SecRule ARGS:x \"@streq c2\" \"id:1,phase:1,deny,t:none,t:parityOdd7bit,t:hexEncode\"");
    assert!(get(&w, "/?x=B").is_some());
}

#[test]
fn verify_cpf_and_ssn() {
    // 529.982.247-25 is a checksum-valid CPF; changing the last digit breaks it.
    let w = waf(r#"SecRule ARGS "@verifyCPF ([0-9]{3}\.){2}[0-9]{3}-[0-9]{2}" "id:1,phase:1,deny""#);
    assert!(get(&w, "/?x=529.982.247-25").is_some());
    assert!(get(&w, "/?x=529.982.247-24").is_none());
    assert!(get(&w, "/?x=111.111.111-11").is_none(), "repeated digits");
    // SSN: area 078, group 05, serial 1120 is structurally valid.
    let w = waf(r#"SecRule ARGS "@verifySSN \d{3}-\d{2}-\d{4}" "id:1,phase:1,deny""#);
    assert!(get(&w, "/?x=078-05-1120").is_some());
    for bad in [
        "000-05-1120",
        "666-05-1120",
        "900-05-1120",
        "078-00-1120",
        "078-05-0000",
        "123-45-6789",
    ] {
        assert!(get(&w, &format!("/?x={bad}")).is_none(), "{bad} must not verify");
    }
}

#[test]
fn divergent_noop_directives_are_load_errors() {
    // Values CORUS cannot honour must fail loudly, not silently diverge.
    for d in [
        "SecAuditLogFormat Native",
        "SecAuditLogType Concurrent",
        "SecXmlExternalEntity On",
        "SecUploadKeepFiles On",
        "SecStreamInBodyInspection On",
        "SecStreamOutBodyInspection On",
        "SecHashEngine On",
        "SecGeoLookupDb /tmp/geo.dat",
        "SecUnicodeMapFile /tmp/unicode.mapping 20127",
        "SecCookieFormat 1",
        "SecConnEngine On",
        "SecContentInjection On",
        "SecDebugLogLevel 3",
        "SecDisableBackendCompression On",
        "SecInterceptOnError On",
    ] {
        assert!(Waf::new(d).is_err(), "{d} must be a load error");
    }
    // Values that match actual behaviour load fine.
    for d in [
        "SecAuditLogFormat JSON",
        "SecAuditLogType Serial",
        "SecXmlExternalEntity Off",
        "SecUploadKeepFiles Off",
        "SecStreamInBodyInspection Off",
        "SecHashEngine Off",
        "SecCookieFormat 0",
        "SecConnEngine Off",
        "SecContentInjection Off",
        "SecDebugLogLevel 0",
        "SecCacheTransformations On",
        "SecDisableBackendCompression Off",
        "SecInterceptOnError Off",
    ] {
        assert!(Waf::new(d).is_ok(), "{d} must load");
    }
}

#[test]
fn audit_parts_validated_and_honoured() {
    // A/Z are mandatory in ModSecurity; CORUS appends them when missing
    // (the JSON frame is always emitted) instead of breaking configs
    // like the go-ftw harness's `SecAuditLogParts AB`.
    let w = Waf::new("SecAuditLogParts AB").unwrap();
    assert_eq!(w.config().audit_parts, "ABZ");
    assert!(Waf::new("SecAuditLogParts ABCFHZZ").is_ok(), "duplicates tolerated");
    assert!(Waf::new("SecAuditLogParts ABCFHQZ").is_err(), "unknown letter");
    assert!(Waf::new("SecAuditLogParts abcfhz").is_err(), "lowercase is not a part");

    let rule = "SecRule ARGS \"@rx x\" \"id:7,phase:1,pass,log,msg:'hit'\"";
    // Without H (and without K) the trailer -- messages included -- is absent.
    let w = waf(&format!("SecAuditLogParts ABCFZ\n{rule}"));
    let mut tx = w.new_transaction();
    tx.process_uri(b"/?a=x", "GET", "HTTP/1.1");
    tx.process_request_headers();
    let j = tx.audit_json();
    assert!(!j.contains("\"messages\""), "no H/K, no messages: {j}");
    assert!(!j.contains("\"producer\""), "no H, no producer: {j}");
    // K alone brings the matched-rules list back.
    let w = waf(&format!("SecAuditLogParts ABCFKZ\n{rule}"));
    let mut tx = w.new_transaction();
    tx.process_uri(b"/?a=x", "GET", "HTTP/1.1");
    tx.process_request_headers();
    assert!(tx.audit_json().contains("\"messages\""));
    // ctl:auditLogParts=+H adds to the configured parts (ModSecurity syntax);
    // it must not replace them (B headers must survive).
    let w = waf(&format!(
        "SecAuditLogParts ABCFZ\nSecRule REQUEST_URI \"@rx ^/\" \"id:1,phase:1,pass,nolog,ctl:auditLogParts=+H\"\n{rule}"
    ));
    let mut tx = w.new_transaction();
    tx.process_uri(b"/?a=x", "GET", "HTTP/1.1");
    tx.add_request_header(b"Host", b"example.com");
    tx.process_request_headers();
    let j = tx.audit_json();
    assert!(j.contains("\"messages\""), "+H adds trailer: {j}");
    assert!(j.contains("\"method\""), "+H keeps B: {j}");
    // ctl:auditLogParts=-B removes one part.
    let w = waf(&format!(
        "SecAuditLogParts ABCFHZ\nSecRule REQUEST_URI \"@rx ^/\" \"id:1,phase:1,pass,nolog,ctl:auditLogParts=-B\"\n{rule}"
    ));
    let mut tx = w.new_transaction();
    tx.process_uri(b"/?a=x", "GET", "HTTP/1.1");
    tx.add_request_header(b"Host", b"example.com");
    tx.process_request_headers();
    let j = tx.audit_json();
    assert!(!j.contains("\"method\""), "-B removes request line+headers: {j}");
    assert!(j.contains("\"messages\""), "-B keeps H: {j}");
    // Invalid ctl parts are load errors.
    assert!(Waf::new("SecRule ARGS \"@rx x\" \"id:1,phase:1,pass,ctl:auditLogParts=+Q\"").is_err());
}

// ---------------------------------------------------------------- HTTP proxy

#[test]
fn duplicate_content_length_strictness_is_documented() {
    // RFC 9112 6.3 allows deduplicating identical Content-Length values;
    // CORUS is deliberately stricter (platforms disagree on these shapes):
    // byte-identical repeated fields pass, the list form and any conflict
    // are 400 and never reach the upstream.
    let (up, seen) = upstream(ok());
    let p = proxy(&up);
    assert_eq!(
        status(&send(
            p,
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\nabc"
        )),
        200
    );
    for req in [
        &b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3, 3\r\n\r\nabc"[..],
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 03\r\nContent-Length: 3\r\n\r\nabc",
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabc",
    ] {
        assert_eq!(status(&send(p, req)), 400, "{:?}", String::from_utf8_lossy(req));
    }
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[test]
fn host_authority_is_validated() {
    let (up, seen) = upstream(ok());
    let p = proxy(&up);
    for host in ["a:99999", "a:0", "a:b:c", "[::1", "a:", ":80", "a..b:80x"] {
        let req = format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n");
        assert_eq!(status(&send(p, req.as_bytes())), 400, "Host: {host}");
    }
    assert!(seen.lock().unwrap().is_empty());
    for host in [
        "example.com",
        "example.com:8080",
        "[::1]:8080",
        "127.0.0.1",
        "a_b.example",
    ] {
        let req = format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n");
        assert_eq!(status(&send(p, req.as_bytes())), 200, "Host: {host}");
    }
}

#[test]
fn one_leading_empty_line_and_bare_lf() {
    let (up, seen) = upstream(ok());
    let p = proxy(&up);
    // RFC 9112 2.2: a server SHOULD ignore at least one empty line before
    // the request-line.
    assert_eq!(status(&send(p, b"\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n")), 200);
    // Two empty lines: the head ends at the first CRLFCRLF -> 400.
    assert_eq!(status(&send(p, b"\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n")), 400);
    // Bare LF is a MAY in RFC 9112; CORUS rejects it, promptly with 400
    // (not a head-deadline 408), and never forwards it.
    assert_eq!(status(&send(p, b"GET / HTTP/1.1\nHost: a\n\n")), 400);
    assert_eq!(status(&send(p, b"GET / HTTP/1.1\r\nHost: a\nX: y\r\n\r\n")), 400);
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[test]
fn absolute_form_default_port_matches_host() {
    let (up, seen) = upstream(ok());
    let p = proxy(&up);
    assert_eq!(status(&send(p, b"GET http://a:80/x HTTP/1.1\r\nHost: a\r\n\r\n")), 200);
    assert_eq!(
        status(&send(p, b"GET https://a:443/x HTTP/1.1\r\nHost: a\r\n\r\n")),
        200
    );
    assert_eq!(
        status(&send(p, b"GET http://a:8080/x HTTP/1.1\r\nHost: a\r\n\r\n")),
        400,
        "non-default port must match Host exactly"
    );
    assert_eq!(seen.lock().unwrap().len(), 2);
}

#[test]
fn generated_responses_carry_date() {
    let (up, _seen) = upstream(ok());
    let p = proxy(&up);
    let out = send(p, b"GET / HTTP/1.1\r\nHost: a:99999\r\n\r\n");
    let t = String::from_utf8_lossy(&out);
    assert_eq!(status(&out), 400);
    assert!(t.contains("\r\nDate: "), "RFC 9110 6.6.1 Date: {t}");
    assert!(t.contains(" GMT\r\n"), "IMF-fixdate: {t}");
}

#[test]
fn deprecatevar_actually_decays() {
    // ModSecurity rate-limit idiom: counter decays by amount/period.
    // A silent no-op here turns a rate limit into a permanent ban.
    let w = waf("SecAction \"id:1,phase:1,pass,nolog,initcol:ip=1.2.3.4,setvar:ip.hits=5,deprecatevar:ip.hits=2/1\"");
    let mut tx = w.new_transaction();
    tx.process_uri(b"/", "GET", "HTTP/1.1");
    tx.add_request_header(b"Host", b"a");
    assert!(tx.process_request_headers().is_none());
    std::thread::sleep(Duration::from_millis(1100));
    // Probe with a second rule set sharing the persist store: on load the
    // elapsed period must already have decayed hits 5 -> 3.
    let probe = Waf::builder()
        .directives(
            "SecRuleEngine On\n\
             SecAction \"id:1,phase:1,pass,nolog,initcol:ip=1.2.3.4,deprecatevar:ip.hits=2/1\"\n\
             SecRule IP:HITS \"@lt 5\" \"id:2,phase:1,deny,status:409\"",
        )
        .unwrap()
        .persist(w.persist_store())
        .build()
        .unwrap();
    let mut tx = probe.new_transaction();
    tx.process_uri(b"/", "GET", "HTTP/1.1");
    tx.add_request_header(b"Host", b"a");
    let it = tx.process_request_headers().expect("hits must have decayed below 5");
    assert_eq!(it.status, 409);
}

#[test]
fn default_action_capture_and_update_action_by_id() {
    // capture in SecDefaultAction is inherited like log/auditlog/transforms.
    let w = Waf::new(
        "SecRuleEngine On\nSecDefaultAction \"phase:1,log,auditlog,pass,capture\"\n\
         SecRule ARGS:x \"@rx (a+)\" \"id:1,phase:1\"\n\
         SecRule TX:1 \"@streq aaa\" \"id:2,phase:1,deny,status:409\"",
    )
    .unwrap();
    assert_eq!(get(&w, "/?x=aaa").unwrap().status, 409);
    // SecRuleUpdateActionById can add capture (and other actions), not only
    // disruptive/status/log/transforms.
    let w = Waf::new(
        "SecRuleEngine On\n\
         SecRule ARGS:x \"@rx (b+)\" \"id:1,phase:1,pass\"\n\
         SecRuleUpdateActionById 1 \"capture\"\n\
         SecRule TX:1 \"@streq bbb\" \"id:2,phase:1,deny,status:409\"",
    )
    .unwrap();
    assert_eq!(get(&w, "/?x=bbb").unwrap().status, 409);
}

#[test]
fn range_conditional_and_negotiation_pass_through() {
    // The proxy is not an origin: Range/If-*/Accept* are end-to-end and
    // must reach the upstream byte-identical; a 206 with Content-Range
    // must reach the client as-is (framing re-done, semantics untouched).
    let resp = b"HTTP/1.1 206 Partial Content\r\nContent-Type: text/plain\r\n\
                  Content-Range: bytes 0-4/100\r\nETag: \"v1\"\r\nContent-Length: 5\r\n\r\nhello"
        .to_vec();
    let (up, seen) = upstream(resp);
    let p = proxy(&up);
    let out = send(
        p,
        b"GET /f HTTP/1.1\r\nHost: a\r\nRange: bytes=0-4\r\nIf-Range: \"v1\"\r\n\
          If-None-Match: \"v0\"\r\nAccept: text/plain;q=0.9\r\nAccept-Encoding: identity\r\n\
          Accept-Language: pt-BR\r\n\r\n",
    );
    assert_eq!(status(&out), 206);
    let t = String::from_utf8_lossy(&out);
    assert!(t.contains("Content-Range: bytes 0-4/100"), "{t}");
    assert!(t.contains("ETag: \"v1\""), "{t}");
    let req = String::from_utf8_lossy(&seen.lock().unwrap()[0]).into_owned();
    for h in [
        "Range: bytes=0-4",
        "If-Range: \"v1\"",
        "If-None-Match: \"v0\"",
        "Accept: text/plain;q=0.9",
        "Accept-Encoding: identity",
        "Accept-Language: pt-BR",
    ] {
        assert!(req.contains(h), "missing {h} in forwarded request:\n{req}");
    }
}
