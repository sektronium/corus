//! Head reader of the proxy: memory bound while heads grow, deadline for
//! trickling heads, backoff that keeps legitimate split heads fast.
use corus::proxy::{spawn, ProxyConfig};
use corus::Waf;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::{Duration, Instant};

fn upstream_ok() -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            std::thread::spawn(move || {
                s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let mut buf = Vec::new();
                let mut chunk = [0u8; 65536];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
            });
        }
    });
    addr
}

fn proxy(up: &str, f: impl FnOnce(&mut ProxyConfig)) -> SocketAddr {
    let mut cfg = ProxyConfig {
        listen: "127.0.0.1:0".into(),
        upstream: up.into(),
        workers: 2,
        queue: 8,
        max_conns_per_ip: 1000,
        ..Default::default()
    };
    f(&mut cfg);
    spawn(Waf::new("SecRuleEngine On").unwrap(), cfg).unwrap()
}

fn status_of(s: &mut TcpStream, timeout: Duration) -> Option<Vec<u8>> {
    s.set_read_timeout(Some(timeout)).unwrap();
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match s.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    (!out.is_empty()).then_some(out)
}

#[test]
fn growing_heads_are_bounded() {
    // Every connection is admitted while empty, then all grow at once:
    // the byte ceiling must hold while heads grow, not only at admission.
    let up = upstream_ok();
    let p = proxy(&up, |c| {
        c.max_pending_head_bytes = 128 << 10;
        c.head_deadline = Duration::from_secs(30);
    });
    let mut conns: Vec<TcpStream> = (0..8).map(|_| TcpStream::connect(p).unwrap()).collect();
    std::thread::sleep(Duration::from_millis(150));
    let mut big = b"GET / HTTP/1.1\r\nHost: a\r\nX-Big: ".to_vec();
    big.extend(std::iter::repeat(b'a').take(40_000));
    for c in conns.iter_mut() {
        c.write_all(&big).unwrap();
    }
    std::thread::sleep(Duration::from_millis(500));
    let refused = conns
        .iter_mut()
        .filter_map(|c| status_of(c, Duration::from_millis(100)))
        .filter(|o| o.starts_with(b"HTTP/1.1 503"))
        .count();
    assert!(refused >= 4, "only {refused}/8 refused: unbounded head buffers");
    drop(conns);
    // Memory was given back: a legitimate request still passes.
    let mut s = TcpStream::connect(p).unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
    let out = status_of(&mut s, Duration::from_secs(5)).unwrap_or_default();
    assert!(out.starts_with(b"HTTP/1.1 200"), "{:?}", String::from_utf8_lossy(&out));
}

#[test]
fn trickling_head_cannot_outlive_its_deadline() {
    let up = upstream_ok();
    let p = proxy(&up, |c| c.head_deadline = Duration::from_secs(1));
    let mut s = TcpStream::connect(p).unwrap();
    let mut w = s.try_clone().unwrap();
    let t0 = Instant::now();
    std::thread::spawn(move || {
        let _ = w.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nX-Trickle: ");
        while t0.elapsed() < Duration::from_secs(4) {
            if w.write_all(b"aaaaaaaaaaaaaaaa").is_err() {
                return;
            }
            std::thread::sleep(Duration::from_micros(500));
        }
    });
    let out = status_of(&mut s, Duration::from_secs(6)).unwrap_or_default();
    let el = t0.elapsed();
    assert!(out.starts_with(b"HTTP/1.1 408"), "{:?}", String::from_utf8_lossy(&out));
    assert!(el < Duration::from_millis(2500), "408 only after {el:?}");
}

#[test]
fn split_legitimate_head_is_not_slowed_by_backoff() {
    let up = upstream_ok();
    let p = proxy(&up, |_| {});
    let mut s = TcpStream::connect(p).unwrap();
    s.write_all(b"GET / HTTP/1.1\r\n").unwrap();
    std::thread::sleep(Duration::from_millis(300));
    let t0 = Instant::now();
    s.write_all(b"Host: a\r\n\r\n").unwrap();
    let out = status_of(&mut s, Duration::from_secs(5)).unwrap_or_default();
    let el = t0.elapsed();
    assert!(out.starts_with(b"HTTP/1.1 200"), "{:?}", String::from_utf8_lossy(&out));
    // idle backoff is capped at 64 ms
    assert!(el < Duration::from_millis(250), "rest of the head served in {el:?}");
}

#[test]
fn empty_eof_does_not_block_legitimate() {
    // A scanner that connects and closes without sending anything is
    // discarded without occupying a worker; the next legitimate
    // request goes through.
    let up = upstream_ok();
    let p = proxy(&up, |c| c.workers = 1);
    for _ in 0..20 {
        drop(TcpStream::connect(p).unwrap());
    }
    let mut s = TcpStream::connect(p).unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
    let out = status_of(&mut s, Duration::from_secs(5)).unwrap_or_default();
    assert!(out.starts_with(b"HTTP/1.1 200"), "{:?}", String::from_utf8_lossy(&out));
}
