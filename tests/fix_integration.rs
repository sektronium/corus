//! Integration residuals from the 2026-12-17 candidate hunt: CONNECT must
//! not be forwarded by default (open-proxy tunnel), and t:cmdLine must fold
//! fullwidth/look-alike characters a normalizing backend would turn into
//! shell syntax.
use corus::proxy::{spawn, ProxyConfig};
use corus::Waf;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

fn upstream(hits: Arc<AtomicUsize>) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            hits.fetch_add(1, Ordering::SeqCst);
            std::thread::spawn(move || {
                let mut buf = [0u8; 8192];
                let _ = s.read(&mut buf);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello");
            });
        }
    });
    addr
}

fn raw(port: u16, req: &[u8]) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let _ = s.write_all(req);
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

#[test]
fn connect_refused_by_default_benign_get_flows() {
    let hits = Arc::new(AtomicUsize::new(0));
    let up = upstream(hits.clone());
    let waf = Waf::new("SecRuleEngine On\nSecRequestBodyAccess On").unwrap();
    let addr = spawn(
        waf,
        ProxyConfig {
            listen: "127.0.0.1:0".into(),
            upstream: up,
            workers: 4,
            queue: 16,
            ..Default::default()
        },
    )
    .unwrap();
    let port = addr.port();
    let tunnel = raw(
        port,
        b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
    );
    assert!(tunnel.contains("405"), "CONNECT must be refused: {tunnel}");
    assert_eq!(hits.load(Ordering::SeqCst), 0, "upstream must not be hit");
    let benign = raw(
        port,
        b"GET /hello HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    );
    assert!(benign.contains("200") && benign.contains("hello"), "{benign}");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[test]
fn connect_forwarded_only_with_opt_in() {
    let hits = Arc::new(AtomicUsize::new(0));
    let up = upstream(hits.clone());
    let waf = Waf::new("SecRuleEngine On\nSecRequestBodyAccess On").unwrap();
    let addr = spawn(
        waf,
        ProxyConfig {
            listen: "127.0.0.1:0".into(),
            upstream: up,
            workers: 4,
            queue: 16,
            allow_connect: true,
            ..Default::default()
        },
    )
    .unwrap();
    let resp = raw(
        addr.port(),
        b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nConnection: close\r\n\r\n",
    );
    assert!(resp.contains("200"), "{resp}");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[test]
fn cmdline_folds_fullwidth_shell_syntax() {
    // Differential pairs: ASCII control blocks; fullwidth variant must too;
    // benign fullwidth text must pass.
    let waf = Waf::new(
        "SecRuleEngine On\nSecRequestBodyAccess On\n\
         SecRule ARGS \"@contains cat/etc/passwd\" \"id:1,phase:2,deny,status:403,t:none,t:urlDecodeUni,t:cmdLine\"\n\
         SecRule ARGS \"@contains ping -n\" \"id:2,phase:2,deny,status:403,t:none,t:urlDecodeUni,t:cmdLine\"",
    )
    .unwrap();
    let verdict = |q: &str| -> Option<u16> {
        let mut tx = waf.new_transaction();
        tx.process_connection("192.0.2.1", 1234, "127.0.0.1", 80);
        tx.process_uri(format!("/?x={q}").as_bytes(), "GET", "HTTP/1.1");
        tx.add_request_header(b"Host", b"example.com");
        if let Some(it) = tx.process_request_headers() {
            return Some(it.status);
        }
        tx.process_request_body().map(|it| it.status)
    };
    // ASCII control
    assert_eq!(verdict("cat%5c/etc/passwd"), Some(403));
    // fullwidth backslash U+FF3C, fullwidth slash U+FF0F
    assert_eq!(verdict("cat%EF%BC%BC%EF%BC%8Fetc%EF%BC%8Fpasswd"), Some(403));
    // fullwidth letters + fullwidth hyphen: ＰＩＮＧ －ｎ
    assert_eq!(
        verdict("%EF%BC%B0%EF%BC%A9%EF%BC%AE%EF%BC%A7%20%EF%BC%8D%EF%BD%8E"),
        Some(403)
    );
    // benign fullwidth text passes
    assert_eq!(verdict("%EF%BD%88%EF%BD%85%EF%BD%8C%EF%BD%8C%EF%BD%8F"), None);
    assert_eq!(verdict("hello"), None);
}
