//! P3 engineering (2026-12-16): body memory, error log, slowloris.
//! Each test here was written before its patch and failed on the old code.
use corus::Waf;

fn post(rules: &str, ct: &str, body: &[u8]) -> (Option<corus::Interruption>, corus::Transaction) {
    let w = Waf::new(&format!(
        "SecRuleEngine On\nSecRequestBodyAccess On\nSecResponseBodyAccess On\n{rules}"
    ))
    .unwrap();
    let mut tx = w.new_transaction();
    tx.process_uri(b"/submit", "POST", "HTTP/1.1");
    tx.add_request_header(b"Content-Type", ct.as_bytes());
    let mut it = tx.process_request_headers();
    if it.is_none() {
        it = tx.write_request_body(body);
    }
    if it.is_none() {
        it = tx.process_request_body();
    }
    (it, tx)
}

#[test]
fn request_body_not_materialized_when_no_rule_uses_it() {
    // P3.1: REQUEST_BODY only materializes if some rule uses it. Without
    // use, the variable does not exist (and no copy of the body is made).
    let (it, tx) = post(
        "SecRule ARGS \"@contains SECRET\" \"id:1,phase:2,deny,status:403\"",
        "application/octet-stream",
        b"hello SECRET world",
    );
    assert!(it.is_none(), "ARGS does not see the raw octet-stream body");
    assert_eq!(tx.variable("REQUEST_BODY"), None);
}

#[test]
fn request_body_available_when_rule_uses_it() {
    // Control: with use, REQUEST_BODY stays visible and matches.
    let (it, tx) = post(
        "SecRule REQUEST_BODY \"@contains SECRET\" \"id:1,phase:2,deny,status:403\"",
        "application/octet-stream",
        b"hello SECRET world",
    );
    assert_eq!(it.map(|i| i.rule_id), Some(1));
    assert_eq!(tx.variable("REQUEST_BODY"), Some(&b"hello SECRET world"[..]));
}

#[test]
fn request_body_available_via_macro_use() {
    // Use via a setvar macro also counts as use.
    let (it, tx) = post(
        "SecAction \"id:10,phase:2,pass,nolog,setvar:tx.copy=%{REQUEST_BODY}\"",
        "application/octet-stream",
        b"macro-body",
    );
    assert!(it.is_none());
    assert_eq!(tx.tx_var("copy"), Some(&b"macro-body"[..]));
}

#[test]
fn response_body_not_materialized_when_no_rule_uses_it() {
    let w = Waf::new(
        "SecRuleEngine On\nSecResponseBodyAccess On\n\
         SecRule ARGS \"@contains SECRET\" \"id:1,phase:2,deny\"",
    )
    .unwrap();
    let mut tx = w.new_transaction();
    tx.process_uri(b"/", "GET", "HTTP/1.1");
    tx.process_request_headers();
    tx.process_request_body();
    tx.add_response_header(b"Content-Type", b"text/html");
    tx.process_response_headers(200, "HTTP/1.1");
    tx.write_response_body(b"<html>SECRET</html>");
    assert!(tx.process_response_body().is_none());
    assert_eq!(tx.variable("RESPONSE_BODY"), None);
}

#[test]
fn owned_body_roundtrip_and_late_rule() {
    // Owned API: returns the same buffer for forwarding.
    let w = Waf::new(
        "SecRuleEngine On\nSecRequestBodyAccess On\nSecRequestBodyNoFilesLimit 100000\n\
         SecRule REQUEST_BODY \"@contains SECRET\" \"id:1,phase:2,deny,status:403\"",
    )
    .unwrap();
    let mut tx = w.new_transaction();
    tx.process_uri(b"/submit", "POST", "HTTP/1.1");
    tx.add_request_header(b"Content-Type", b"application/octet-stream");
    assert!(tx.process_request_headers().is_none());
    let body = b"hello SECRET world".to_vec();
    let (it, back) = tx.process_request_body_owned(body.clone());
    assert_eq!(it.map(|i| i.rule_id), Some(1));
    assert_eq!(back, body);

    // Phase-5 rule reading REQUEST_BODY: the buffer stays, the clone
    // comes back, and the variable stays visible in logging.
    let w = Waf::new(
        "SecRuleEngine On\nSecRequestBodyAccess On\nSecRequestBodyNoFilesLimit 100000\n\
         SecRule REQUEST_BODY \"@contains SECRET\" \"id:2,phase:5,pass,log,msg:'late %{REQUEST_BODY}'\"",
    )
    .unwrap();
    let mut tx = w.new_transaction();
    tx.process_uri(b"/submit", "POST", "HTTP/1.1");
    tx.add_request_header(b"Content-Type", b"application/octet-stream");
    assert!(tx.process_request_headers().is_none());
    let (it, back) = tx.process_request_body_owned(body.clone());
    assert!(it.is_none());
    assert_eq!(back, body);
    assert_eq!(tx.variable("REQUEST_BODY"), Some(&body[..]));
    tx.process_logging();
    assert!(tx.matched_rules().iter().any(|m| m.id == 2));
}

#[test]
fn owned_body_process_partial_forwards_exact_bytes() {
    // Above the limit with ProcessPartial: the WAF inspects the window,
    // the connector gets the whole body back, byte for byte.
    let w = Waf::new(
        "SecRuleEngine On\nSecRequestBodyAccess On\nSecRequestBodyLimit 4\n\
         SecRequestBodyLimitAction ProcessPartial\nSecRequestBodyNoFilesLimit 100000\n\
         SecRule REQUEST_BODY \"@contains SECRET\" \"id:1,phase:2,deny,status:403\"",
    )
    .unwrap();
    let mut tx = w.new_transaction();
    tx.process_uri(b"/submit", "POST", "HTTP/1.1");
    tx.add_request_header(b"Content-Type", b"application/octet-stream");
    assert!(tx.process_request_headers().is_none());
    let body = b"0123456789SECRET".to_vec();
    let (it, back) = tx.process_request_body_owned(body.clone());
    assert!(it.is_none(), "SECRET outside the 4-byte window");
    assert_eq!(back, body);
}

// ---------------------------------------------------------- P3.3 slowloris

use corus::proxy::{spawn, ProxyConfig};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn upstream_ok() -> (String, Arc<Mutex<Vec<Vec<u8>>>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let seen: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let s2 = seen.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let seen = s2.clone();
            std::thread::spawn(move || {
                s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let mut buf = Vec::new();
                let mut chunk = [0u8; 65536];
                loop {
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                    match s.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                seen.lock().unwrap().push(buf);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 5\r\n\r\nhello");
            });
        }
    });
    (addr, seen)
}

fn proxy_cfg(up: &str, f: impl FnOnce(&mut ProxyConfig)) -> SocketAddr {
    let mut cfg = ProxyConfig {
        listen: "127.0.0.1:0".into(),
        upstream: up.into(),
        workers: 1,
        queue: 4,
        max_conns_per_ip: 1000,
        ..Default::default()
    };
    f(&mut cfg);
    let w = Waf::new("SecRuleEngine On\nSecRequestBodyAccess On").unwrap();
    spawn(w, cfg).unwrap()
}

fn send_read(addr: SocketAddr, req: &[u8], timeout: Duration) -> Vec<u8> {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(timeout)).unwrap();
    let _ = s.write_all(req);
    let _ = s.shutdown(std::net::Shutdown::Write);
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    out
}

#[test]
fn slowloris_heads_do_not_occupy_workers() {
    // P3.3: slow heads are read outside the worker pool.
    // With 1 worker and queue 4, 40 partial heads must not block
    // a complete legitimate request.
    let (up, _seen) = upstream_ok();
    let p = proxy_cfg(&up, |c| c.head_deadline = Duration::from_secs(30));
    let mut slow = Vec::new();
    for _ in 0..40 {
        let mut s = TcpStream::connect(p).unwrap();
        s.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nX-Slow: ").unwrap();
        slow.push(s);
    }
    std::thread::sleep(Duration::from_millis(300));
    let t0 = Instant::now();
    let out = send_read(p, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", Duration::from_secs(5));
    let el = t0.elapsed();
    assert!(
        out.starts_with(b"HTTP/1.1 200"),
        "legitimate request blocked by slowloris: {:?} in {el:?}",
        String::from_utf8_lossy(&out)
    );
    assert!(el < Duration::from_secs(2), "legitimate request slow: {el:?}");
    drop(slow);
}

#[test]
fn no_keep_alive_no_desync() {
    // No keep-alive (P3.3 decision): one request per connection.
    // A pipeline of two requests: only the first reaches the upstream,
    // the connection closes after the response.
    let (up, seen) = upstream_ok();
    let p = proxy_cfg(&up, |_| {});
    let out = send_read(
        p,
        b"GET /one HTTP/1.1\r\nHost: a\r\n\r\nGET /two HTTP/1.1\r\nHost: a\r\n\r\n",
        Duration::from_secs(5),
    );
    assert!(out.starts_with(b"HTTP/1.1 200"), "{:?}", String::from_utf8_lossy(&out));
    std::thread::sleep(Duration::from_millis(200));
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1, "upstream saw {} requests", seen.len());
    assert!(
        seen[0].starts_with(b"GET /one"),
        "{:?}",
        String::from_utf8_lossy(&seen[0])
    );
}

// ---------------------------------------------------------- P3.4 error log

#[test]
fn error_log_modsecurity_format() {
    // P3.4: SecErrorLog emits ModSecurity-style lines ([id "..."]
    // [msg "..."] [data "..."]), with no audit->error-log translator,
    // and attacker data neither forges [id "..."] nor breaks the line.
    let path = std::env::temp_dir().join(format!("corus-p3-error-{}.log", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let w = Waf::new(&format!(
        "SecRuleEngine On\nSecRequestBodyAccess On\nSecErrorLog {}\n\
         SecRule REQUEST_HEADERS:Referer \"@rx cat\" \"id:932207,phase:1,pass,log,msg:'RCE via Referer',logdata:'Matched Data: cat found within %{{MATCHED_VAR_NAME}}: %{{MATCHED_VAR}}'\"\n\
         SecRule ARGS \"@rx evil\" \"id:100,phase:1,pass,nolog,msg:'no log'\"",
        path.display()
    ))
    .unwrap();
    let mut tx = w.new_transaction();
    tx.process_connection("10.0.0.1", 5555, "10.0.0.2", 80);
    tx.process_uri(b"/get?x=evil", "GET", "HTTP/1.1");
    tx.add_request_header(b"Host", b"localhost");
    tx.add_request_header(b"Referer", b"https://example.com/?q=cat\"] [id \"999999\"]\r\nforged");
    tx.process_request_headers();
    tx.process_request_body();
    tx.process_logging();
    let log = std::fs::read_to_string(&path).unwrap();
    let lines: Vec<&str> = log.lines().collect();
    // 932207 (log) + strict id 0 (CRLF in header); the nolog rule emits nothing
    assert_eq!(lines.len(), 2, "only rules with log emit: {log}");
    assert!(lines[1].contains("[id \"0\"]"), "{}", lines[1]);
    assert!(!log.contains("[id \"100\"]"), "{log}");
    let l = lines[0];
    assert!(l.contains("[id \"932207\"]"), "{l}");
    assert!(l.contains("[msg \"RCE via Referer\"]"), "{l}");
    assert!(
        l.contains("Matched Data: cat found within REQUEST_HEADERS:Referer:"),
        "{l}"
    );
    assert!(l.contains("[uri \"/get?x=evil\"]"), "{l}");
    // anti-forgery: the attacker's [id "999999"] comes out escaped, no new line
    assert!(!l.contains("[id \"999999\"]"), "{l}");
    assert!(!log.contains("\nforged"), "{log}");
    let _ = std::fs::remove_file(&path);
}

#[test]
fn error_log_escapes_unicode_line_breaks_and_bounds_fields() {
    // P3 review: NEL (U+0085) and U+2028/U+2029 break lines in several
    // log tools; a 20 KB URI does not become 20 KB of log per rule.
    let path = std::env::temp_dir().join(format!("corus-errlog-bound-{}.log", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let w = Waf::new(&format!(
        "SecRuleEngine DetectionOnly\nSecErrorLog {}\n\
         SecRule REQUEST_URI_RAW \"@rx evil\" \"id:7,phase:1,pass,log,msg:'m',logdata:'%{{MATCHED_VAR}}'\"",
        path.display()
    ))
    .unwrap();
    let mut uri = b"/evil?a=".to_vec();
    uri.extend_from_slice("x\u{85}[id \"1\"]\u{2028}y\u{2029}\u{9b}".as_bytes());
    uri.extend(std::iter::repeat(b'z').take(20_000));
    let mut tx = w.new_transaction();
    tx.process_connection("10.0.0.1", 5555, "10.0.0.2", 80);
    tx.process_uri(&uri, "GET", "HTTP/1.1");
    tx.add_request_header(b"Host", "h\u{85}ost".as_bytes());
    tx.process_request_headers();
    tx.process_logging();
    let log = std::fs::read_to_string(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    let lines: Vec<&str> = log.lines().collect();
    let l = lines
        .iter()
        .find(|l| l.contains("[id \"7\"]"))
        .expect("rule 7 in the log");
    for bad in ['\u{85}', '\u{2028}', '\u{2029}', '\u{9b}'] {
        assert!(!log.contains(bad), "{bad:?} raw in the log");
    }
    assert!(
        l.contains("\\x85") && l.contains("\\u2028") && l.contains("\\u2029") && l.contains("\\x9b"),
        "{l}"
    );
    assert!(l.contains("[hostname \"h\\x85ost\"]"), "{l}");
    assert!(l.len() < 8 * 1024, "line of {} bytes", l.len());
    assert!(!log.contains("[id \"1\"]"), "{log}");
}

#[test]
fn audit_body_copy_only_with_audit_log() {
    // P3 review: without SecAuditLog, no 64 KiB copy of the body
    // (request or response) is retained for audit; with SecAuditLog, it is.
    let body = vec![b'B'; 70_000];
    let mk = |extra: &str| {
        Waf::new(&format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\nSecResponseBodyAccess On\n\
             SecRequestBodyNoFilesLimit 1000000\nSecAuditLogParts ABCEFHIJZ\n{extra}\n\
             SecRule ARGS \"@contains x\" \"id:1,phase:2,pass,nolog\""
        ))
        .unwrap()
    };
    let run = |w: &Waf| -> String {
        let mut tx = w.new_transaction();
        tx.process_uri(b"/submit", "POST", "HTTP/1.1");
        tx.add_request_header(b"Content-Type", b"application/octet-stream");
        assert!(tx.process_request_headers().is_none());
        let (_, back) = tx.process_request_body_owned(body.clone());
        assert_eq!(back, body);
        tx.add_response_header(b"Content-Type", b"text/html");
        tx.process_response_headers(200, "HTTP/1.1");
        let (_, back) = tx.process_response_body_owned(body.clone());
        assert_eq!(back, body);
        tx.audit_json()
    };
    let json = run(&mk(""));
    assert!(!json.contains("BBBB"), "without SecAuditLog the body is not retained");
    let path = std::env::temp_dir().join(format!("corus-audit-copy-{}.log", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let json = run(&mk(&format!("SecAuditEngine On\nSecAuditLog {}", path.display())));
    assert!(json.contains("BBBB"), "with SecAuditLog the body is kept for audit");
    let _ = std::fs::remove_file(&path);
}
