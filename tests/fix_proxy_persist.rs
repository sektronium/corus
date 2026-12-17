//! Regression tests: proxy identity/override header stripping (03),
//! persistent-collection flood eviction (04), expansive transform
//! chains (06), and proxy/audit lock contention (P7, bench tests are
//! `#[ignore]`d and print timings).
use corus::audit::AuditWriter;
use corus::persist::PersistStore;
use corus::proxy::{spawn, ProxyConfig};
use corus::rule::SetOp;
use corus::transforms::{apply_chain, apply_chain_checked, Transform};
use corus::variables::VarKind;
use corus::Waf;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

type Seen = Arc<Mutex<Vec<Vec<u8>>>>;

fn upstream() -> (String, Seen) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let s2 = seen.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let seen = s2.clone();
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
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            });
        }
    });
    (addr, seen)
}

fn proxy(up: &str, f: impl FnOnce(&mut ProxyConfig)) -> SocketAddr {
    let mut cfg = ProxyConfig {
        listen: "127.0.0.1:0".into(),
        upstream: up.into(),
        workers: 8,
        queue: 64,
        ..Default::default()
    };
    f(&mut cfg);
    let rules = "SecRuleEngine On\nSecRule ARGS \"@contains UNION SELECT\" \"id:1,phase:1,deny,status:403\"";
    spawn(Waf::new(rules).unwrap(), cfg).unwrap()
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

/// Identity headers a backend (or an auth layer in front of it) may
/// trust for client IP / authenticated user. All spoofable at the edge.
const IDENTITY: &[&str] = &[
    "X-Real-IP",
    "Forwarded",
    "X-Forwarded-For",
    "True-Client-IP",
    "CF-Connecting-IP",
    "X-Client-IP",
    "X-Original-IP",
    "X-Cluster-Client-IP",
    "Fastly-Client-IP",
    "Client-IP",
    "X-Remote-IP",
    "X-Remote-Addr",
    "X-ProxyUser-IP",
    "Incap-Client-IP",
    "X-Sucuri-ClientIP",
    "X-Azure-ClientIP",
    "X-Remote-User",
    "Remote-User",
    "X-Auth-Request-User",
    "X-Auth-Request-Email",
    "X-Auth-Request-Groups",
    "X-SSL-Client-Verify",
    "X-SSL-Client-S-DN",
    "X-Original-Host",
    "X-Host",
    "Via",
];

/// Headers that make a backend route a different method/target/scheme
/// than the one inspected.
const OVERRIDE: &[&str] = &[
    "X-HTTP-Method-Override",
    "X-Method-Override",
    "X-Original-Method",
    "X-Original-URL",
    "X-Rewrite-URL",
    "X-HTTP-Method",
    "X-Original-URI",
    "X-Request-URI",
    "X-Rewrite-URI",
    "X-URL-Scheme",
    "X-Scheme",
    "X-Original-Proto",
    "Front-End-Https",
    "X-ARR-SSL",
    "X-WAWS-Unencoded-URL",
];

fn request_with(headers: &[&str]) -> Vec<u8> {
    let mut req = String::from("GET /public HTTP/1.1\r\nHost: a\r\nX-Custom-Legit: keepme\r\n");
    for h in headers {
        req.push_str(&format!("{h}: spoofed-value\r\n"));
    }
    req.push_str("\r\n");
    req.into_bytes()
}

#[test]
fn proxy_strips_identity_and_override_headers_at_edge() {
    let (up, seen) = upstream();
    let p = proxy(&up, |_| {}); // forwarded_for defaults to true (edge)
    let mut all: Vec<&str> = IDENTITY.to_vec();
    all.extend_from_slice(OVERRIDE);
    let out = send(p, &request_with(&all));
    assert_eq!(status(&out), 200, "{}", String::from_utf8_lossy(&out));
    let fwd = String::from_utf8_lossy(&seen.lock().unwrap()[0]).to_ascii_lowercase();
    for h in &all {
        let name = h.to_ascii_lowercase();
        // The proxy substitutes its own X-Forwarded-For / X-Real-IP.
        if name == "x-forwarded-for" || name == "x-real-ip" {
            assert!(
                fwd.contains(&format!("{name}: 127.0.0.1\r\n")),
                "{name} not substituted with peer: {fwd}"
            );
            continue;
        }
        assert!(!fwd.contains(&format!("{name}:")), "{h} forwarded to upstream: {fwd}");
    }
    assert!(!fwd.contains("spoofed-value"), "spoofed value forwarded: {fwd}");
    // Benign control: ordinary headers still flow.
    assert!(fwd.contains("x-custom-legit: keepme\r\n"), "{fwd}");
    assert!(fwd.contains("host: a\r\n"), "{fwd}");
}

#[test]
fn proxy_trusted_chain_opt_in_passes_identity_but_not_override() {
    let (up, seen) = upstream();
    let p = proxy(&up, |c| c.forwarded_for = false);
    let mut all: Vec<&str> = IDENTITY.to_vec();
    all.extend_from_slice(OVERRIDE);
    let out = send(p, &request_with(&all));
    assert_eq!(status(&out), 200, "{}", String::from_utf8_lossy(&out));
    let fwd = String::from_utf8_lossy(&seen.lock().unwrap()[0]).to_ascii_lowercase();
    // Opt-in trusted chain: identity headers pass through unchanged.
    for h in IDENTITY {
        let name = h.to_ascii_lowercase();
        assert!(
            fwd.contains(&format!("{name}: spoofed-value\r\n")),
            "{h} should pass in trusted-chain mode: {fwd}"
        );
    }
    // Override headers are stripped in both modes: the backend must
    // route the method/target that was inspected.
    for h in OVERRIDE {
        let name = h.to_ascii_lowercase();
        assert!(
            !fwd.contains(&format!("{name}:")),
            "{h} forwarded in trusted-chain mode: {fwd}"
        );
    }
    assert!(fwd.contains("x-custom-legit: keepme\r\n"), "{fwd}");
}

// ------------------------------------------------------------------ 04

#[test]
fn persist_flood_cannot_flush_established_victim_counter() {
    // Small store so the flood wraps it many times over.
    let s = PersistStore::new(1024, 3600);
    // Victim: an established rate-limit counter, touched repeatedly.
    s.load(VarKind::Ip, b"203.0.113.7");
    for _ in 0..10 {
        s.update(VarKind::Ip, b"203.0.113.7", b"hits", SetOp::Add, b"1");
    }
    // Attacker flood: 100x the store capacity in one-shot keys, each
    // also writing a counter (load + update, like initcol + setvar).
    for i in 0..100_000u32 {
        let k = format!("198.51.{}.{}", i / 251 % 251, i % 251);
        let k = format!("{k}-{i}");
        s.load(VarKind::Ip, k.as_bytes());
        s.update(VarKind::Ip, k.as_bytes(), b"hits", SetOp::Add, b"1");
    }
    assert!(s.len() <= 1024, "store over cap: {}", s.len());
    let snap = s.load(VarKind::Ip, b"203.0.113.7");
    assert_eq!(
        snap.get(&b"hits"[..]).map(|v| v.as_slice()),
        Some(&b"10"[..]),
        "victim counter flushed by flood: {snap:?}"
    );
    assert_eq!(snap.get(&b"is_new"[..]).map(|v| v.as_slice()), Some(&b"0"[..]));
}

#[test]
fn persist_flood_of_promoted_keys_cannot_flush_victim_either() {
    let s = PersistStore::new(1024, 3600);
    s.load(VarKind::Ip, b"203.0.113.7");
    for _ in 0..10 {
        s.update(VarKind::Ip, b"203.0.113.7", b"hits", SetOp::Add, b"1");
    }
    // Attacker keys touched repeatedly, enough to look "hot" too.
    for i in 0..20_000u32 {
        let k = format!("attacker-{i}");
        for _ in 0..5 {
            s.update(VarKind::Ip, k.as_bytes(), b"hits", SetOp::Add, b"1");
        }
    }
    assert!(s.len() <= 1024, "store over cap: {}", s.len());
    let snap = s.load(VarKind::Ip, b"203.0.113.7");
    assert_eq!(
        snap.get(&b"hits"[..]).map(|v| v.as_slice()),
        Some(&b"10"[..]),
        "victim counter flushed by promoted-key flood: {snap:?}"
    );
}

#[test]
fn persist_benign_counters_survive_and_new_keys_still_work() {
    let s = PersistStore::new(1024, 3600);
    // 100 benign established counters.
    for i in 0..100 {
        let k = format!("192.0.2.{i}");
        for _ in 0..3 {
            s.update(VarKind::Ip, k.as_bytes(), b"hits", SetOp::Add, b"1");
        }
    }
    for i in 0..50_000u32 {
        s.load(VarKind::Ip, format!("flood-{i}").as_bytes());
    }
    for i in 0..100 {
        let k = format!("192.0.2.{i}");
        let snap = s.load(VarKind::Ip, k.as_bytes());
        assert_eq!(
            snap.get(&b"hits"[..]).map(|v| v.as_slice()),
            Some(&b"3"[..]),
            "benign counter {k} lost"
        );
    }
    // A brand-new key can still be created and counted after the flood.
    s.update(VarKind::Ip, b"192.0.2.250", b"hits", SetOp::Add, b"1");
    s.update(VarKind::Ip, b"192.0.2.250", b"hits", SetOp::Add, b"1");
    assert_eq!(
        s.load(VarKind::Ip, b"192.0.2.250")
            .get(&b"hits"[..])
            .map(|v| v.as_slice()),
        Some(&b"2"[..])
    );
}

// ------------------------------------------------------------------ 06

#[test]
fn expansive_transform_chain_is_capped_fail_closed() {
    // 1 KiB through hexEncode x20 would be 1 GiB without a cap.
    let input = vec![b'A'; 1024];
    let chain = [Transform::HexEncode; 20];
    let t0 = Instant::now();
    let r = apply_chain_checked(&chain, &input);
    let dt = t0.elapsed();
    assert!(r.is_err(), "x20 hexEncode chain not capped: {:?}", r.map(|v| v.len()));
    assert!(dt < Duration::from_millis(500), "cap took {dt:?}");
    // Other expansive mixes: base64Encode x30, hexEncode after
    // base64Encode. (Repeated urlEncode grows only linearly -- the
    // hex digits it emits are unreserved -- and stays under the cap.)
    assert!(apply_chain_checked(&[Transform::Base64Encode; 30], &input).is_err());
    assert!(apply_chain_checked(&[Transform::UrlEncode; 10], &vec![b'<'; 1024]).is_ok());
    // A single transform whose output alone exceeds the absolute cap
    // is refused before allocating it.
    let big = vec![b'B'; 40 << 20];
    assert!(Transform::HexEncode.apply_checked(&big).is_err());
}

#[test]
fn normal_transform_chains_unchanged() {
    // Differential: checked chain == unchecked chain == expected bytes
    // for ordinary (including moderately expansive) chains.
    let cases: &[(&[Transform], &[u8], &[u8])] = &[
        (
            &[Transform::Lowercase, Transform::UrlDecode],
            b"AbC%20D%3Cscript%3E",
            b"abc d<script>",
        ),
        (&[Transform::HexEncode], b"abc", b"616263"),
        (&[Transform::HexEncode, Transform::HexEncode], b"a", b"3631"),
        (
            &[Transform::Base64Encode, Transform::Base64Encode],
            b"hello",
            b"YUdWc2JHOD0=",
        ),
        (&[Transform::UrlEncode], b"a b<c>", b"a+b%3cc%3e"),
        (
            &[Transform::HtmlEntityDecode, Transform::Lowercase],
            b"&#x3C;SCRIPT&#x3E;",
            b"<script>",
        ),
        (&[Transform::Length], b"hello", b"5"),
        (&[Transform::Trim, Transform::CompressWhitespace], b"  a   b  ", b"a b"),
    ];
    for (chain, input, want) in cases {
        assert_eq!(&*apply_chain(chain, input), *want, "unchecked {chain:?}");
        assert_eq!(&*apply_chain_checked(chain, input).unwrap(), *want, "checked {chain:?}");
    }
    // Moderately expansive chain on a larger value still works:
    // 100 KiB -> hexEncode x3 = 800 KiB.
    let input = vec![b'x'; 100 * 1024];
    let out = apply_chain_checked(&[Transform::HexEncode; 3], &input).unwrap();
    assert_eq!(out.len(), 800 * 1024);
    // Shrinking chains on large values are unaffected.
    let enc = apply_chain(&[Transform::Base64Encode], &input);
    let back = apply_chain_checked(&[Transform::Base64Decode], &enc).unwrap();
    assert_eq!(&*back, &input[..]);
}

#[test]
fn expansive_chain_through_waf_fails_closed() {
    // End to end: a rule whose transform chain explodes must not pass
    // the request silently; the budget error blocks (fail-closed).
    let mut actions = String::from("id:1,phase:1,deny,status:403");
    for _ in 0..20 {
        actions.push_str(",t:hexEncode");
    }
    let rules = format!("SecRuleEngine On\nSecRule ARGS \"@rx ^[0-9a-f]+$\" \"{actions}\"");
    let w = Waf::new(&rules).unwrap();
    let mut tx = w.new_transaction();
    let uri = format!("/?a={}", "A".repeat(1024));
    tx.process_uri(uri.as_bytes(), "GET", "HTTP/1.1");
    tx.add_request_header(b"Host", b"example.com");
    let t0 = Instant::now();
    let it = tx.process_request_headers();
    assert!(t0.elapsed() < Duration::from_secs(2), "took {:?}", t0.elapsed());
    assert!(it.is_some(), "expansive chain passed silently");
}

// ------------------------------------------------------------------ P7

#[test]
fn audit_concurrent_writes_never_interleave() {
    let path = std::env::temp_dir().join(format!("corus-audit-test-{}.log", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let w = Arc::new(AuditWriter::open(&path).unwrap());
    let threads = 8;
    let per = 2000;
    let mut hs = Vec::new();
    for t in 0..threads {
        let w = w.clone();
        hs.push(std::thread::spawn(move || {
            for i in 0..per {
                let line = format!("{{\"t\":{t},\"i\":{i},\"pad\":\"{}\"}}", "x".repeat(200));
                assert!(w.write(&line));
            }
        }));
    }
    for h in hs {
        h.join().unwrap();
    }
    assert_eq!(w.error_count(), 0);
    let data = std::fs::read_to_string(&path).unwrap();
    let lines: Vec<&str> = data.lines().collect();
    assert_eq!(lines.len(), threads * per);
    for line in &lines {
        assert!(
            line.starts_with("{\"t\":") && line.ends_with("\"}") && line.len() > 200,
            "interleaved audit line: {line}"
        );
    }
    let _ = std::fs::remove_file(&path);
}

#[test]
fn proxy_many_workers_all_served() {
    // Burst through the worker queue: every request answered, none
    // lost or duplicated upstream.
    let (up, seen) = upstream();
    let p = proxy(&up, |c| {
        c.workers = 32;
        c.queue = 256;
        c.max_conns_per_ip = 1000;
    });
    let n = 200;
    let mut hs = Vec::new();
    for _ in 0..n {
        hs.push(std::thread::spawn(move || {
            let out = send(p, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
            status(&out)
        }));
    }
    for h in hs {
        assert_eq!(h.join().unwrap(), 200);
    }
    assert_eq!(seen.lock().unwrap().len(), n);
}

// ------------------------------------------------------------- benches

#[test]
#[ignore]
fn bench_transform_chain() {
    let input = vec![b'A'; 1024];
    let chain = [Transform::HexEncode; 20];
    let t0 = Instant::now();
    let r = apply_chain_checked(&chain, &input);
    println!("hexEncode x20 on 1KiB: {:?} -> {:?}", t0.elapsed(), r.map(|v| v.len()));
    // Normal chain throughput for comparison.
    let input = vec![b'x'; 8192];
    let chain = [Transform::Lowercase, Transform::UrlDecode, Transform::HexEncode];
    let t0 = Instant::now();
    let mut total = 0usize;
    for _ in 0..2000 {
        total += apply_chain_checked(&chain, &input).unwrap().len();
    }
    println!("normal chain 8KiB x2000: {:?} ({} bytes)", t0.elapsed(), total);
}

#[test]
#[ignore]
fn bench_audit_concurrent() {
    let path = std::env::temp_dir().join(format!("corus-audit-bench-{}.log", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let w = Arc::new(AuditWriter::open(&path).unwrap());
    let line = format!("{{\"pad\":\"{}\"}}", "x".repeat(500));
    for threads in [1usize, 8, 32] {
        let per = 20_000 / threads;
        let t0 = Instant::now();
        let mut hs = Vec::new();
        for _ in 0..threads {
            let w = w.clone();
            let line = line.clone();
            hs.push(std::thread::spawn(move || {
                for _ in 0..per {
                    w.write(&line);
                }
            }));
        }
        for h in hs {
            h.join().unwrap();
        }
        let dt = t0.elapsed();
        println!(
            "audit {threads} threads x {per} lines ({} total): {dt:?} = {:.0} lines/s",
            threads * per,
            (threads * per) as f64 / dt.as_secs_f64()
        );
    }
    let _ = std::fs::remove_file(&path);
}

#[test]
#[ignore]
fn bench_proxy_burst() {
    let (up, seen) = upstream();
    let p = proxy(&up, |c| {
        c.workers = 64;
        c.queue = 4096;
        c.max_conns_per_ip = 100_000;
    });
    // Warm up.
    for _ in 0..50 {
        send(p, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    }
    let n = 2000;
    let t0 = Instant::now();
    let mut hs = Vec::new();
    for _ in 0..32 {
        hs.push(std::thread::spawn(move || {
            for _ in 0..n / 32 {
                let out = send(p, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
                assert_eq!(status(&out), 200);
            }
        }));
    }
    for h in hs {
        h.join().unwrap();
    }
    let dt = t0.elapsed();
    println!(
        "proxy burst {} reqs / 32 client threads: {dt:?} = {:.0} req/s (upstream saw {})",
        32 * (n / 32),
        (32 * (n / 32)) as f64 / dt.as_secs_f64(),
        seen.lock().unwrap().len()
    );
}
