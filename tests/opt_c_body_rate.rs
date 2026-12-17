//! Arm C: a slow body occupies a worker. Opt-in `body_min_rate` cuts
//! trickle by progress (deadline: head_complete plus grace(timeout)
//! plus received/rate, capped by body_deadline), freeing the worker
//! without changing the default behavior (0 = off).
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
                loop {
                    if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..p]).to_lowercase();
                        let cl: usize = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse().ok())
                            .unwrap_or(0);
                        if buf.len() >= p + 4 + cl {
                            break;
                        }
                    }
                    match s.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 5\r\n\r\nhello");
            });
        }
    });
    addr
}

fn proxy(up: &str, f: impl FnOnce(&mut ProxyConfig)) -> SocketAddr {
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

fn get(addr: SocketAddr, timeout: Duration) -> (Vec<u8>, Duration) {
    let t0 = Instant::now();
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(timeout)).unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    (out, t0.elapsed())
}

#[test]
fn body_min_rate_default_off() {
    assert_eq!(ProxyConfig::default().body_min_rate, 0);
}

#[test]
fn trickle_body_frees_worker_by_progress_deadline() {
    let up = upstream_ok();
    // Long body_deadline and generous idle: without min-rate the trickle
    // would hold the only worker for ~30 s (1 byte/100 ms resets idle).
    let p = proxy(&up, |c| {
        c.body_deadline = Duration::from_secs(30);
        c.timeout = Duration::from_millis(300);
        c.body_min_rate = 1024;
    });
    let mut slow = TcpStream::connect(p).unwrap();
    slow.write_all(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 100000\r\n\r\nx")
        .unwrap();
    // Trickle on a thread: 1 byte every 100 ms until the proxy cuts it.
    let mut trickle = slow.try_clone().unwrap();
    let th = std::thread::spawn(move || {
        for _ in 0..50 {
            std::thread::sleep(Duration::from_millis(100));
            if trickle.write_all(b"x").is_err() {
                break;
            }
        }
    });
    std::thread::sleep(Duration::from_millis(100));
    let (out, el) = get(p, Duration::from_secs(10));
    assert!(
        out.starts_with(b"HTTP/1.1 200"),
        "legitimate request blocked by trickle: {:?} in {el:?}",
        String::from_utf8_lossy(&out)
    );
    assert!(el < Duration::from_secs(3), "worker freed late: {el:?}");
    // The trickle gets 408 (insufficient progress), not 200.
    slow.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut resp = Vec::new();
    let _ = slow.read_to_end(&mut resp);
    assert!(
        resp.starts_with(b"HTTP/1.1 408"),
        "trickle should get 408: {:?}",
        String::from_utf8_lossy(&resp)
    );
    let _ = th.join();
}

#[test]
fn fast_and_above_rate_bodies_pass() {
    let up = upstream_ok();
    let p = proxy(&up, |c| {
        c.body_deadline = Duration::from_secs(30);
        c.timeout = Duration::from_millis(300);
        c.body_min_rate = 1024;
    });
    // Fast: 5,000 bytes at once.
    let mut s = TcpStream::connect(p).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let body = vec![b'a'; 5000];
    s.write_all(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5000\r\n\r\n")
        .unwrap();
    s.write_all(&body).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    assert!(
        out.starts_with(b"HTTP/1.1 200"),
        "fast: {:?}",
        String::from_utf8_lossy(&out)
    );

    // Slow but above the rate: 2,048 bytes, 1 s pause (allowance
    // grace 0.3 + 2048/1024 = 2.3 s), then the rest. A 300 ms idle would
    // cut the pause... timeout is both idle and grace; use a larger
    // timeout here.
    let p2 = proxy(&up, |c| {
        c.body_deadline = Duration::from_secs(30);
        c.timeout = Duration::from_secs(5);
        c.body_min_rate = 1024;
    });
    let mut s = TcpStream::connect(p2).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4096\r\n\r\n")
        .unwrap();
    s.write_all(&vec![b'a'; 2048]).unwrap();
    std::thread::sleep(Duration::from_secs(1));
    s.write_all(&vec![b'a'; 2048]).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    assert!(
        out.starts_with(b"HTTP/1.1 200"),
        "above the rate: {:?}",
        String::from_utf8_lossy(&out)
    );
}
