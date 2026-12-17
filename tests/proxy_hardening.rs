//! Adversarial tests for the reverse-proxy connector: request smuggling,
//! framing confusion, slowloris, saturation, response splitting, streaming,
//! truncation, interim responses. Each test asserts what the upstream
//! actually received, not only what the client saw.
use corus::proxy::{spawn, ProxyConfig};
use corus::Waf;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

type Seen = Arc<Mutex<Vec<Vec<u8>>>>;

/// Upstream that records every request it receives and answers `resp`.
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
                // read head + Content-Length body (the proxy always re-frames with CL)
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

fn ok_text(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    )
    .into_bytes()
}

const RULES: &str = "SecRuleEngine On\nSecRequestBodyAccess On\nSecResponseBodyAccess On\n\
    SecRule ARGS|REQUEST_BODY \"@contains UNION SELECT\" \"id:1,phase:2,deny,status:403\"\n\
    SecRule RESPONSE_BODY \"@contains SECRET\" \"id:2,phase:4,deny,status:502\"\n\
    SecRule ARGS:go \"@streq 1\" \"id:3,phase:1,redirect:'http://example.com/%{ARGS.u}'\"";

fn proxy(up: &str, f: impl FnOnce(&mut ProxyConfig)) -> SocketAddr {
    let mut cfg = ProxyConfig {
        listen: "127.0.0.1:0".into(),
        upstream: up.into(),
        // Tests spawn many proxies in one process and proxies have no
        // shutdown handle; the production default (512 workers) would
        // exhaust the thread budget before the assertions run.
        workers: 8,
        queue: 64,
        ..Default::default()
    };
    f(&mut cfg);
    spawn(Waf::new(RULES).unwrap(), cfg).unwrap()
}

fn send(addr: SocketAddr, req: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let _ = s.write_all(req);
    // half-close: truncated framings see EOF (400) instead of an idle timeout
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

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

#[test]
fn smuggling_and_framing_confusion_never_reach_upstream() {
    let (up, seen) = upstream(ok_text("hello"));
    let p = proxy(&up, |_| {});
    let cases: &[(&[u8], u16)] = &[
        // CL.TE / TE.CL
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            400,
        ),
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\n",
            400,
        ),
        // TE.TE obfuscations
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: xchunked\r\n\r\n0\r\n\r\n",
            400,
        ),
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\n\r\n0\r\n\r\n",
            400,
        ),
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding : chunked\r\n\r\n0\r\n\r\n",
            400,
        ),
        (
            b"POST / HTTP/1.1\r\nHost: a\r\n Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            400,
        ),
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
            501,
        ),
        (
            b"POST / HTTP/1.0\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            400,
        ),
        // chunk syntax
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabcXX0\r\n\r\n",
            400,
        ),
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n+3\r\nabc\r\n0\r\n\r\n",
            400,
        ),
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0x3\r\nabc\r\n0\r\n\r\n",
            400,
        ),
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n3\nabc\r\n0\r\n\r\n",
            400,
        ),
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n10000000000000000\r\n",
            400,
        ),
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n",
            400,
        ), // EOF
        // Content-Length
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 18446744073709551616\r\n\r\nx",
            400,
        ),
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nxy",
            400,
        ),
        (b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: +1\r\n\r\nx", 400),
        (b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1, 1\r\n\r\nx", 400),
        (b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nab", 400), // EOF before body
        (b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 99999999\r\n\r\n", 413),
        // Host confusion
        (b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", 400),
        (b"GET http://evil.example/ HTTP/1.1\r\nHost: a\r\n\r\n", 400),
        (b"GET http://a@evil.example/ HTTP/1.1\r\nHost: a\r\n\r\n", 400),
        // header injection in the head itself
        (b"GET / HTTP/1.1\r\nHost: a\r\nX: a\rb\r\n\r\n", 400),
        (b"GET / HTTP/1.1\r\nHost: a\r\nX: a\x00b\r\n\r\n", 400),
    ];
    for (req, want) in cases {
        let out = send(p, req);
        assert_eq!(status(&out), *want, "{:?} -> {}", text(req), text(&out));
    }
    assert!(seen.lock().unwrap().is_empty(), "something reached the upstream");
}

#[test]
fn forwarded_request_is_exactly_what_was_inspected() {
    let (up, seen) = upstream(ok_text("hello"));
    let p = proxy(&up, |_| {});
    let req = b"POST /submit HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\
        Connection: keep-alive, X-Secret-Hop\r\nX-Secret-Hop: 1\r\nKeep-Alive: 300\r\n\
        Proxy-Authorization: Basic Zm9vOmJhcg==\r\nX-Forwarded-For: 6.6.6.6\r\nTE: trailers\r\n\
        Content-Type: application/x-www-form-urlencoded\r\n\r\n\
        4;ext=1\r\nq=he\r\n3\r\nllo\r\n0\r\nX-Trailer: t\r\n\r\n";
    let out = send(p, req);
    assert_eq!(status(&out), 200, "{}", text(&out));
    let got = seen.lock().unwrap();
    assert_eq!(got.len(), 1);
    let fwd = text(&got[0]);
    let lower = fwd.to_ascii_lowercase();
    assert!(fwd.starts_with("POST /submit HTTP/1.1\r\n"), "{fwd}");
    assert!(fwd.ends_with("\r\n\r\nq=hello"), "{fwd}");
    assert!(lower.contains("content-length: 7\r\n"), "{fwd}");
    assert!(lower.contains("x-forwarded-for: 127.0.0.1\r\n"), "{fwd}");
    for gone in [
        "transfer-encoding",
        "x-secret-hop",
        "keep-alive",
        "proxy-authorization",
        "6.6.6.6",
        "te:",
        "x-trailer",
    ] {
        assert!(!lower.contains(gone), "{gone} forwarded: {fwd}");
    }
    assert_eq!(lower.matches("connection:").count(), 1);
    // the client sees a clean, re-framed response
    let o = text(&out).to_ascii_lowercase();
    assert!(o.contains("content-length: 5\r\n") && o.ends_with("hello"), "{o}");
}

#[test]
fn attacks_split_across_chunks_are_inspected_decoded() {
    let (up, seen) = upstream(ok_text("hello"));
    let p = proxy(&up, |_| {});
    let out = send(
        p,
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\n\r\n\
          5\r\nx UNI\r\n9\r\nON SELECT\r\n0\r\n\r\n",
    );
    assert_eq!(status(&out), 403, "{}", text(&out));
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn uninspectable_encoded_bodies_are_refused() {
    let (up, seen) = upstream(ok_text("hello"));
    let p = proxy(&up, |_| {});
    let gz = send(
        p,
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\n\r\n\x1f\x8b\x08\x00",
    );
    assert_eq!(status(&gz), 415, "{}", text(&gz));
    assert!(seen.lock().unwrap().is_empty());
    // identity and body-less requests are fine
    let id = send(
        p,
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Encoding: identity\r\nContent-Length: 1\r\n\r\nx",
    );
    assert_eq!(status(&id), 200, "{}", text(&id));
    let get = send(p, b"GET / HTTP/1.1\r\nHost: a\r\nContent-Encoding: deflate\r\n\r\n");
    assert_eq!(status(&get), 200, "{}", text(&get));
    // opt-out
    let p2 = proxy(&up, |c| c.reject_encoded_bodies = false);
    let ok = send(
        p2,
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\n\r\n\x1f\x8b\x08\x00",
    );
    assert_eq!(status(&ok), 200, "{}", text(&ok));
}

#[test]
fn absolute_form_is_reduced_to_origin_form() {
    let (up, seen) = upstream(ok_text("hello"));
    let p = proxy(&up, |_| {});
    let out = send(p, b"GET http://a/x?y=1 HTTP/1.1\r\nHost: a\r\n\r\n");
    assert_eq!(status(&out), 200, "{}", text(&out));
    assert!(text(&seen.lock().unwrap()[0]).starts_with("GET /x?y=1 HTTP/1.1\r\n"));
}

#[test]
fn slowloris_is_cut_by_the_total_head_deadline() {
    let (up, _seen) = upstream(ok_text("hello"));
    let p = proxy(&up, |c| {
        c.head_deadline = Duration::from_millis(800);
        c.timeout = Duration::from_secs(5);
    });
    let mut s = TcpStream::connect(p).unwrap();
    s.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
    let t0 = Instant::now();
    let mut out = Vec::new();
    // one byte every 50 ms never trips the idle timeout, only the total deadline
    for b in
        b"GET / HTTP/1.1\r\nHost: a\r\nX-Slow: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".iter()
    {
        if s.write_all(&[*b]).is_err() {
            break;
        }
        let mut buf = [0u8; 256];
        if let Ok(n) = s.read(&mut buf) {
            out.extend_from_slice(&buf[..n]);
            if n == 0 || !out.is_empty() {
                break;
            }
        }
        if t0.elapsed() > Duration::from_secs(4) {
            break;
        }
    }
    let el = t0.elapsed();
    assert_eq!(status(&out), 408, "{}", text(&out));
    assert!(el < Duration::from_secs(2), "{el:?}");
}

#[test]
fn saturation_answers_503_instead_of_spawning_threads() {
    let (up, _seen) = upstream(ok_text("hello"));
    let p = proxy(&up, |c| {
        c.workers = 1;
        c.queue = 1;
        c.head_deadline = Duration::from_secs(3);
        c.body_deadline = Duration::from_secs(3);
    });
    // Complete heads with incomplete bodies occupy the worker and the
    // queue. (Empty/slow heads no longer do: they stay in the head
    // reader, covered by p3_engineering::slowloris_heads_do_not_occupy_workers.)
    let mut a = TcpStream::connect(p).unwrap();
    a.write_all(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\nx")
        .unwrap();
    std::thread::sleep(Duration::from_millis(100));
    let mut b = TcpStream::connect(p).unwrap();
    b.write_all(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\nx")
        .unwrap();
    std::thread::sleep(Duration::from_millis(100));
    let t0 = Instant::now();
    let out = send(p, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    assert_eq!(status(&out), 503, "{}", text(&out));
    assert!(t0.elapsed() < Duration::from_secs(1));
}

#[test]
fn expect_100_continue_is_answered_by_the_proxy() {
    let (up, seen) = upstream(ok_text("hello"));
    let p = proxy(&up, |_| {});
    let mut s = TcpStream::connect(p).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(b"POST / HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 3\r\n\r\n")
        .unwrap();
    let mut buf = [0u8; 64];
    let n = s.read(&mut buf).unwrap();
    assert!(
        buf[..n].starts_with(b"HTTP/1.1 100 Continue\r\n\r\n"),
        "{}",
        text(&buf[..n])
    );
    s.write_all(b"abc").unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    assert_eq!(status(&out), 200, "{}", text(&out));
    let fwd = text(&seen.lock().unwrap()[0]).to_ascii_lowercase();
    assert!(!fwd.contains("expect"), "{fwd}");
}

#[test]
fn response_side_robustness() {
    // interim 1xx then the real response
    let (up, _) = upstream(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2\r\n\r\nok".to_vec());
    let out = send(proxy(&up, |_| {}), b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    assert!(
        text(&out).starts_with("HTTP/1.1 200 OK\r\n") && text(&out).ends_with("ok"),
        "{}",
        text(&out)
    );

    // close-delimited response (no Content-Length): delivered complete, re-framed
    let (up, _) = upstream(b"HTTP/1.0 200 OK\r\nContent-Type: text/html\r\n\r\nclose-delimited body".to_vec());
    let out = send(proxy(&up, |_| {}), b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    let t = text(&out);
    assert!(
        t.starts_with("HTTP/1.1 200 OK\r\n")
            && t.contains("Content-Length: 20\r\n")
            && t.ends_with("close-delimited body"),
        "{t}"
    );

    // HEAD: no body is awaited, informational Content-Length kept
    let (up, _) = upstream(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 5000\r\n\r\n".to_vec());
    let t0 = Instant::now();
    let out = send(proxy(&up, |_| {}), b"HEAD / HTTP/1.1\r\nHost: a\r\n\r\n");
    assert!(text(&out).contains("Content-Length: 5000\r\n"), "{}", text(&out));
    assert!(t0.elapsed() < Duration::from_secs(2));

    // response splitting / malformed upstream heads -> 502
    for bad in [
        &b"HTTP/1.1 200 OK\x0bInjected\r\nContent-Length: 0\r\n\r\n"[..],
        b"HTTP/1.1 200 OK\r\nX-Bad: a\x01b\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nBad Name: x\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nxy",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n",
        b"HTTP/9.9 200 OK\r\n\r\n",
        b"garbage",
    ] {
        let (up, _) = upstream(bad.to_vec());
        let out = send(proxy(&up, |_| {}), b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
        assert_eq!(status(&out), 502, "{:?} -> {}", text(bad), text(&out));
    }

    // secret in a chunked response is found after decoding
    let (up, _) = upstream(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nSEC\r\n3\r\nRET\r\n0\r\n\r\n".to_vec());
    let out = send(proxy(&up, |_| {}), b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    assert_eq!(status(&out), 502, "{}", text(&out));
    assert!(!text(&out).contains("SEC"));
}

#[test]
fn large_and_truncated_responses() {
    // 20 MiB binary download: streamed (old connector: 502 beyond 13 MB, all buffered)
    let big = vec![b'z'; 20 << 20];
    let mut resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
        big.len()
    )
    .into_bytes();
    resp.extend_from_slice(&big);
    let (up, _) = upstream(resp);
    let out = send(proxy(&up, |_| {}), b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    assert_eq!(status(&out), 200);
    let body_at = out.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    assert_eq!(out.len() - body_at, 20 << 20);

    // chunked upstream, larger than the inspection window: re-chunked to the client
    let mut resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    for _ in 0..20 {
        resp.extend_from_slice(format!("{:x}\r\n", 100_000).as_bytes());
        resp.extend_from_slice(&[b'a'; 100_000]);
        resp.extend_from_slice(b"\r\n");
    }
    resp.extend_from_slice(b"0\r\n\r\n");
    let (up, _) = upstream(resp);
    let out = send(proxy(&up, |_| {}), b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    let t = text(&out[..200.min(out.len())]);
    assert!(t.contains("Transfer-Encoding: chunked"), "{t}");
    assert!(out.ends_with(b"0\r\n\r\n"));

    // upstream dies mid-body: inspected -> 502, never a "complete" 200
    let (up, _) =
        upstream(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 100\r\n\r\nonly-part".to_vec());
    let out = send(proxy(&up, |_| {}), b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    assert_eq!(status(&out), 502, "{}", text(&out));
    // not inspected (binary): streamed, then the connection is cut short of Content-Length
    let (up, _) = upstream(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 100\r\n\r\nonly-part".to_vec(),
    );
    let out = send(proxy(&up, |_| {}), b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    let body_at = out
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(out.len(), |p| p + 4);
    assert!(out.len() - body_at < 100, "{}", text(&out));
}

#[test]
fn redirect_location_cannot_split_the_response() {
    let (up, seen) = upstream(ok_text("hello"));
    let p = proxy(&up, |_| {});
    let out = send(p, b"GET /?go=1&u=%0d%0aSet-Cookie:%20pwn=1 HTTP/1.1\r\nHost: a\r\n\r\n");
    let t = text(&out);
    assert_eq!(status(&out), 302, "{t}");
    assert!(!t.to_ascii_lowercase().contains("\r\nset-cookie"), "{t}");
    assert!(
        t.contains("Location: http://example.com/%0D%0ASet-Cookie:%20pwn=1\r\n"),
        "{t}"
    );
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn per_ip_cap_and_memory_budget() {
    let (up, seen) = upstream(ok_text("hello"));
    let p = proxy(&up, |c| {
        c.max_conns_per_ip = 2;
        c.head_deadline = Duration::from_secs(3);
    });
    let _a = TcpStream::connect(p).unwrap();
    let _b = TcpStream::connect(p).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    let out = send(p, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    assert_eq!(status(&out), 429, "{}", text(&out));
    drop((_a, _b));

    // a body that would push buffered memory past the global budget: 503, not OOM
    // (P3.1: the budget now counts ~1x the body, not ~3x, so the body
    // must exceed the 1 MiB budget itself to trip it)
    let p = proxy(&up, |c| c.max_buffered = 1 << 20);
    let mut req = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1200000\r\n\r\n".to_vec();
    req.extend_from_slice(&vec![b'x'; 1_200_000]);
    let out = send(p, &req);
    assert_eq!(status(&out), 503, "{}", text(&out));
    let n = seen.lock().unwrap().len();
    let small = send(p, b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nok");
    assert_eq!(status(&small), 200, "{}", text(&small));
    assert_eq!(seen.lock().unwrap().len(), n + 1);
}

// ---------------------------------------------------------- fix-proxy round
// Regression tests for: Connection naming end-to-end headers, spoofable
// identity headers, HEAD/304 Content-Length, max_head on a fully buffered
// head, pending-head byte cap on growth, HTTP version / authority-form /
// Content-Encoding / Expect validation, total deadlines, head latency.

#[test]
fn fix_connection_cannot_name_end_to_end_headers() {
    let (up, seen) = upstream(ok_text("hello"));
    let p = proxy(&up, |_| {});
    for req in [
        &b"GET / HTTP/1.1\r\nHost: a\r\nConnection: Host\r\n\r\n"[..],
        b"POST / HTTP/1.1\r\nHost: a\r\nConnection: Content-Type\r\nContent-Type: text/plain\r\nContent-Length: 1\r\n\r\nx",
        b"GET / HTTP/1.1\r\nHost: a\r\nConnection: Authorization\r\nAuthorization: Bearer s\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\nConnection: cookie\r\nCookie: s=1\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\nConnection: X-Forwarded-For\r\nX-Forwarded-For: 6.6.6.6\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\nConnection: Sec-Fetch-Site\r\nSec-Fetch-Site: same-origin\r\n\r\n",
        // naming a protected field is refused even when it is absent
        b"GET / HTTP/1.1\r\nHost: a\r\nConnection: Authorization\r\n\r\n",
    ] {
        let out = send(p, req);
        assert_eq!(status(&out), 400, "{:?} -> {}", text(req), text(&out));
    }
    assert!(seen.lock().unwrap().is_empty(), "something reached the upstream");
    // a genuinely hop-by-hop custom field is still stripped and forwarded
    let out = send(
        p,
        b"GET / HTTP/1.1\r\nHost: a\r\nConnection: X-Custom-Hop\r\nX-Custom-Hop: 1\r\n\r\n",
    );
    assert_eq!(status(&out), 200, "{}", text(&out));
    assert!(!text(&seen.lock().unwrap()[0])
        .to_ascii_lowercase()
        .contains("x-custom-hop"));

    // response side: upstream naming end-to-end fields -> 502, not stripped
    for resp in [
        &b"HTTP/1.1 200 OK\r\nConnection: Set-Cookie\r\nSet-Cookie: s=1\r\nContent-Length: 2\r\n\r\nok"[..],
        b"HTTP/1.1 200 OK\r\nConnection: Content-Type\r\nContent-Type: text/html\r\nContent-Length: 2\r\n\r\nok",
    ] {
        let (up, _) = upstream(resp.to_vec());
        let out = send(proxy(&up, |_| {}), b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
        assert_eq!(status(&out), 502, "{:?} -> {}", text(resp), text(&out));
    }
}

#[test]
fn fix_forwarded_for_strips_spoofable_identity_headers() {
    let (up, seen) = upstream(ok_text("hello"));
    let p = proxy(&up, |_| {}); // forwarded_for defaults to true (edge)
    let out = send(
        p,
        b"GET / HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: 6.6.6.6\r\nX-Real-IP: 6.6.6.6\r\n\
          Forwarded: for=6.6.6.6;proto=https\r\nX-Forwarded-Host: evil.example\r\n\
          X-Forwarded-Proto: https\r\n\r\n",
    );
    assert_eq!(status(&out), 200, "{}", text(&out));
    let fwd = text(&seen.lock().unwrap()[0]).to_ascii_lowercase();
    for gone in [
        "6.6.6.6",
        "evil.example",
        "forwarded:",
        "x-forwarded-host",
        "x-forwarded-proto",
    ] {
        assert!(!fwd.contains(gone), "{gone} forwarded: {fwd}");
    }
    assert!(fwd.contains("x-forwarded-for: 127.0.0.1\r\n"), "{fwd}");
    assert!(fwd.contains("x-real-ip: 127.0.0.1\r\n"), "{fwd}");

    // forwarded_for off = trusted chain: identity headers pass through
    let p2 = proxy(&up, |c| c.forwarded_for = false);
    let out = send(
        p2,
        b"GET / HTTP/1.1\r\nHost: a\r\nX-Real-IP: 6.6.6.6\r\nForwarded: for=6.6.6.6\r\n\r\n",
    );
    assert_eq!(status(&out), 200, "{}", text(&out));
    let fwd = text(&seen.lock().unwrap()[1]).to_ascii_lowercase();
    assert!(fwd.contains("x-real-ip: 6.6.6.6"), "{fwd}");
    assert!(fwd.contains("forwarded: for=6.6.6.6"), "{fwd}");
}

#[test]
fn fix_head_and_304_content_length_validated() {
    for (req, resp, want) in [
        // duplicate identical CL on HEAD: not repassed twice, refused
        (
            &b"HEAD / HTTP/1.1\r\nHost: a\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n"[..],
            502,
        ),
        (
            b"HEAD / HTTP/1.1\r\nHost: a\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\n",
            502,
        ),
        (
            b"HEAD / HTTP/1.1\r\nHost: a\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 5, 5\r\n\r\n",
            502,
        ),
        (
            b"GET / HTTP/1.1\r\nHost: a\r\n\r\n",
            b"HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n",
            502,
        ),
        (
            b"GET / HTTP/1.1\r\nHost: a\r\n\r\n",
            b"HTTP/1.1 304 Not Modified\r\nContent-Length: -1\r\n\r\n",
            502,
        ),
        (
            b"GET / HTTP/1.1\r\nHost: a\r\n\r\n",
            b"HTTP/1.1 204 No Content\r\nContent-Length: abc\r\n\r\n",
            502,
        ),
    ] {
        let (up, _) = upstream(resp.to_vec());
        let out = send(proxy(&up, |_| {}), req);
        assert_eq!(status(&out), want, "{:?} -> {}", text(resp), text(&out));
    }
    // a single valid CL on 304 is kept, exactly once
    let (up, _) = upstream(b"HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\n".to_vec());
    let out = send(proxy(&up, |_| {}), b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    let t = text(&out).to_ascii_lowercase();
    assert_eq!(status(&out), 304, "{t}");
    assert_eq!(t.matches("content-length:").count(), 1, "{t}");
    assert!(t.contains("content-length: 5\r\n"), "{t}");
    // 204: valid CL is not repassed (no body framing on 204)
    let (up, _) = upstream(b"HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\n".to_vec());
    let out = send(proxy(&up, |_| {}), b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    assert_eq!(status(&out), 204, "{}", text(&out));
    assert!(
        !text(&out).to_ascii_lowercase().contains("content-length"),
        "{}",
        text(&out)
    );
}

#[test]
fn fix_max_head_applies_to_fully_buffered_head() {
    let (up, seen) = upstream(ok_text("hello"));
    let p = proxy(&up, |c| c.max_head = 200);
    // 3 KiB head arriving in one write: complete before any length check ran
    let mut req = b"GET / HTTP/1.1\r\nHost: a\r\nX-Pad: ".to_vec();
    req.extend_from_slice(&vec![b'a'; 3000]);
    req.extend_from_slice(b"\r\n\r\n");
    let out = send(p, &req);
    assert_eq!(status(&out), 431, "{}", text(&out));
    assert!(seen.lock().unwrap().is_empty());
    // boundary: head of exactly max_head passes, max_head + 1 is refused
    for (total, want) in [(200usize, 200u16), (201, 431)] {
        let base = b"GET / HTTP/1.1\r\nHost: a\r\nX-Pad: \r\n\r\n".len();
        let mut req = b"GET / HTTP/1.1\r\nHost: a\r\nX-Pad: ".to_vec();
        req.extend_from_slice(&vec![b'a'; total - base]);
        req.extend_from_slice(b"\r\n\r\n");
        assert_eq!(req.len(), total);
        let out = send(p, &req);
        assert_eq!(status(&out), want, "total={total} -> {}", text(&out));
    }
}

#[test]
fn fix_pending_head_bytes_cap_counts_growth() {
    let (up, _seen) = upstream(ok_text("hello"));
    let p = proxy(&up, |c| {
        c.max_pending_head_bytes = 4096;
        c.head_deadline = Duration::from_secs(10);
    });
    // one partial head growing past the cap: 503 now, not at the deadline
    let mut s = TcpStream::connect(p).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut req = b"GET / HTTP/1.1\r\nHost: a\r\nX-Pad: ".to_vec();
    req.extend_from_slice(&vec![b'a'; 8000]); // no CRLFCRLF: head incomplete
    let t0 = Instant::now();
    s.write_all(&req).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    assert_eq!(status(&out), 503, "{}", text(&out));
    assert!(t0.elapsed() < Duration::from_secs(2), "{:?}", t0.elapsed());
    drop(s);

    // growth across connections counts too: 3000 + 3000 > 4096
    let mut a = TcpStream::connect(p).unwrap();
    let mut partial = b"GET / HTTP/1.1\r\nHost: a\r\nX-Pad: ".to_vec();
    partial.extend_from_slice(&vec![b'a'; 3000]);
    a.write_all(&partial).unwrap();
    std::thread::sleep(Duration::from_millis(150));
    let mut b = TcpStream::connect(p).unwrap();
    b.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    b.write_all(&partial).unwrap();
    let mut out = Vec::new();
    let _ = b.read_to_end(&mut out);
    assert_eq!(status(&out), 503, "{}", text(&out));
    drop((a, b));
    // cap is released once pending heads go away: normal traffic works
    std::thread::sleep(Duration::from_millis(150));
    let out = send(p, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    assert_eq!(status(&out), 200, "{}", text(&out));
}

#[test]
fn fix_version_authority_encoding_expect_validation() {
    let (up, seen) = upstream(ok_text("hello"));
    let p = proxy(&up, |_| {});
    let cases: &[(&[u8], u16)] = &[
        (b"GET / HTTP/0.9\r\nHost: a\r\n\r\n", 400),
        // authority-form outside CONNECT, other schemes, bare targets
        (b"GET example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\n", 400),
        (b"GET ftp://a/x HTTP/1.1\r\nHost: a\r\n\r\n", 400),
        (b"GET foo HTTP/1.1\r\nHost: a\r\n\r\n", 400),
        // CONNECT must be authority-form with a real port
        (b"CONNECT /x:443 HTTP/1.1\r\nHost: a\r\n\r\n", 400),
        (b"CONNECT a:99999 HTTP/1.1\r\nHost: a\r\n\r\n", 400),
        (b"CONNECT http://a:443/ HTTP/1.1\r\nHost: a\r\n\r\n", 400),
        // Content-Encoding present without a valid token: 415
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Encoding:\r\nContent-Length: 1\r\n\r\nx",
            415,
        ),
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Encoding: g zip\r\nContent-Length: 1\r\n\r\nx",
            415,
        ),
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Encoding: ,\r\nContent-Length: 1\r\n\r\nx",
            415,
        ),
        (b"GET / HTTP/1.1\r\nHost: a\r\nContent-Encoding: ;\r\n\r\n", 415),
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Encoding: gzip;q=1\r\nContent-Length: 1\r\n\r\nx",
            415,
        ),
        // unknown Expect is answered, not silently dropped
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nExpect: banana\r\nContent-Length: 1\r\n\r\nx",
            417,
        ),
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nExpect: 100-continue, banana\r\nContent-Length: 1\r\n\r\nx",
            417,
        ),
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nExpect:\r\nContent-Length: 1\r\n\r\nx",
            417,
        ),
    ];
    for (req, want) in cases {
        let out = send(p, req);
        assert_eq!(status(&out), *want, "{:?} -> {}", text(req), text(&out));
    }
    assert!(seen.lock().unwrap().is_empty(), "something reached the upstream");
    // controls that must keep working (go-ftw surface)
    for req in [
        &b"GET / HTTP/1.0\r\nHost: a\r\n\r\n"[..],
        b"OPTIONS * HTTP/1.1\r\nHost: a\r\n\r\n",
        // Well-formed CONNECT is refused 405 by default (allow_connect
        // opt-in; see tests/fix_integration.rs) — spec change, the
        // malformed CONNECT cases above still 400 before that check.
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Encoding: identity\r\nContent-Length: 1\r\n\r\nx",
        b"POST / HTTP/1.1\r\nHost: a\r\nExpect: 100-Continue\r\nContent-Length: 1\r\n\r\nx",
    ] {
        let out = send(p, req);
        assert_eq!(status(&out), 200, "{:?} -> {}", text(req), text(&out));
    }
    // Exotic well-formed versions reach the rules as received (CRS
    // 920430 judges them) and are forwarded normalized to HTTP/1.1.
    for req in [
        &b"GET / HTTP/9.9\r\nHost: a\r\n\r\n"[..],
        b"POST / HTTP/2.0\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        b"GET / HTTP/1.2\r\nHost: a\r\n\r\n",
    ] {
        let before = seen.lock().unwrap().len();
        let out = send(p, req);
        assert_eq!(status(&out), 200, "{:?} -> {}", text(req), text(&out));
        for _ in 0..100 {
            if seen.lock().unwrap().len() > before {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let got = seen.lock().unwrap()[before].clone();
        assert!(
            text(&got).contains(" HTTP/1.1\r\n"),
            "forwarded verbatim: {}",
            text(&got)
        );
    }
    // upstream speaking HTTP/1.2 is not relayed as 1.1
    let (up, _) = upstream(b"HTTP/1.2 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec());
    let out = send(proxy(&up, |_| {}), b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    assert_eq!(status(&out), 502, "{}", text(&out));
}

#[test]
fn fix_body_deadline_anchored_at_head_completion() {
    let (up, _seen) = upstream(ok_text("hello"));
    let p = proxy(&up, |c| {
        c.head_deadline = Duration::from_secs(5);
        c.body_deadline = Duration::from_millis(700);
        c.timeout = Duration::from_secs(5);
    });
    // head completes immediately; the body then stalls. The budget is
    // head_complete + body_deadline (~0.7 s), not accept + head + body.
    let mut s = TcpStream::connect(p).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let t0 = Instant::now();
    s.write_all(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 100\r\n\r\nx")
        .unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    assert_eq!(status(&out), 408, "{}", text(&out));
    assert!(t0.elapsed() < Duration::from_secs(2), "{:?}", t0.elapsed());
}

#[test]
fn fix_response_trickle_cut_by_total_deadline() {
    // upstream sends a valid head, then trickles 1 byte / 100 ms forever:
    // idle timeout never trips, the total response deadline must.
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let up = l.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 100\r\n\r\n");
                for _ in 0..50 {
                    if s.write_all(b"x").is_err() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            });
        }
    });
    let p = proxy(&up, |c| c.upstream_timeout = Duration::from_millis(800));
    let t0 = Instant::now();
    let out = send(p, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    assert_eq!(status(&out), 504, "{}", text(&out));
    assert!(t0.elapsed() < Duration::from_secs(3), "{:?}", t0.elapsed());
}

#[test]
fn fix_large_head_latency() {
    let (up, _seen) = upstream(ok_text("hello"));
    let p = proxy(&up, |_| {});
    let mut req = b"GET / HTTP/1.1\r\nHost: a\r\nX-Pad: ".to_vec();
    req.extend_from_slice(&vec![b'a'; 32 * 1024]);
    req.extend_from_slice(b"\r\n\r\n");
    for _ in 0..3 {
        assert_eq!(status(&send(p, &req)), 200); // warmup
    }
    let mut times = Vec::new();
    for _ in 0..25 {
        let t0 = Instant::now();
        let out = send(p, &req);
        times.push(t0.elapsed());
        assert_eq!(status(&out), 200);
    }
    times.sort();
    let median = times[times.len() / 2];
    eprintln!("32KiB head latency min {:?} median {median:?}", times[0]);
    // Before the fix this measured ~6.6 ms median in this harness
    // (1 ms reader sleep per 16 KiB chunk). Assert on the minimum of 25:
    // median spikes with shared-VM load, the floor does not.
    assert!(
        times[0] < Duration::from_micros(5500),
        "min {:?} median {median:?}",
        times[0]
    );
}
