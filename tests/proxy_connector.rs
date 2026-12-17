//! Proxy connector: benign forwarded, attack blocked before upstream,
//! response secret blocked in phase 4, malformed head fail-closed.
use corus::proxy::{serve, ProxyConfig};
use corus::Waf;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

fn upstream() -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            std::thread::spawn(move || {
                let mut buf = [0u8; 8192];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let body = if req.contains("/secret") { "SECRET" } else { "hello" };
                let _ = write!(
                    s,
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
            });
        }
    });
    addr
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn get(port: u16, path: &str) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    write!(
        s,
        "GET {path} HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

#[test]
fn proxy_inspects_both_directions() {
    let up = upstream();
    let port = free_port();
    let waf = Waf::new(
        "SecRuleEngine On\nSecRequestBodyAccess On\nSecResponseBodyAccess On\n\
         SecRule ARGS \"@contains UNION\" \"id:1,phase:2,deny,status:403\"\n\
         SecRule RESPONSE_BODY \"@contains SECRET\" \"id:2,phase:4,deny,status:502\"",
    )
    .unwrap();
    std::thread::spawn(move || {
        let _ = serve(
            waf,
            ProxyConfig {
                listen: format!("127.0.0.1:{port}"),
                upstream: up,
                workers: 4,
                queue: 16,
                ..Default::default()
            },
        );
    });
    std::thread::sleep(Duration::from_millis(200));
    let benign = get(port, "/hello");
    assert!(benign.contains("200") && benign.contains("hello"), "{benign}");
    let attack = get(port, "/?id=1%20UNION%20SELECT");
    assert!(attack.contains("403"), "{attack}");
    let secret = get(port, "/secret");
    assert!(secret.contains("502") && !secret.contains("SECRET"), "{secret}");
    // malformed head: fail-closed 400, never forwarded
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(b"GARBAGE\r\n\r\n").unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    assert!(out.contains("400"), "{out}");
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
fn proxy_rfc9112_strict_transport() {
    let up = upstream();
    let port = free_port();
    let waf = Waf::new("SecRuleEngine DetectionOnly\nSecRequestBodyAccess On").unwrap();
    std::thread::spawn(move || {
        let _ = serve(
            waf,
            ProxyConfig {
                listen: format!("127.0.0.1:{port}"),
                upstream: up,
                workers: 4,
                queue: 16,
                ..Default::default()
            },
        );
    });
    std::thread::sleep(Duration::from_millis(200));
    let bad: &[&[u8]] = &[
        b"GET / HTTP/0.9\r\nHost: example.com\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: \r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: example%00.com\r\n\r\n",
        b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 12x\r\n\r\n",
        b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 3;\r\n\r\nabc",
        b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        b"CONNECT example.com HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"GET /#fragment HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: example.com\r\nBad Name: x\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Test: a\rb\r\n\r\n",
    ];
    for req in bad {
        let out = raw(port, req);
        assert!(out.contains("400"), "{:?} -> {out}", String::from_utf8_lossy(req));
    }
    let ok = raw(port, b"GET /hello HTTP/1.1\r\nHost: example.com\r\n\r\n");
    assert!(ok.contains("200"), "{ok}");
}
