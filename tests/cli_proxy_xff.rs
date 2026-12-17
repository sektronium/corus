//! The CLI proxy must fail closed on client identity headers: by
//! default it is the edge (client-supplied X-Forwarded-For and friends
//! are dropped and replaced with the peer it actually saw); passing
//! them through is an explicit opt-in (`--trusted-chain`), matching
//! the library default.
use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn upstream() -> (u16, std::sync::mpsc::Receiver<String>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for c in l.incoming() {
            let Ok(mut c) = c else { break };
            let tx = tx.clone();
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                c.set_read_timeout(Some(Duration::from_secs(5))).ok();
                loop {
                    match c.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let _ = tx.send(String::from_utf8_lossy(&buf).into_owned());
                let _ = c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            });
        }
    });
    (port, rx)
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn run_proxy(extra: &[&str]) -> String {
    let (up_port, rx) = upstream();
    let listen = free_port();
    let conf = std::env::temp_dir().join(format!("corus-xff-{}.conf", std::process::id()));
    std::fs::write(&conf, "SecRuleEngine On\n").unwrap();
    let mut child: Child = Command::new(env!("CARGO_BIN_EXE_corus"))
        .args(["proxy", "-c"])
        .arg(&conf)
        .args([
            "--listen",
            &format!("127.0.0.1:{listen}"),
            "--upstream",
            &format!("127.0.0.1:{up_port}"),
        ])
        .args(extra)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut stream = loop {
        match std::net::TcpStream::connect(("127.0.0.1", listen)) {
            Ok(s) => break s,
            Err(_) => {
                assert!(Instant::now() < deadline, "proxy did not start");
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    };
    stream
        .write_all(
            b"GET / HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: 6.6.6.6\r\nX-Real-IP: 6.6.6.6\r\nForwarded: for=6.6.6.6\r\n\r\n",
        )
        .unwrap();
    let mut resp = String::new();
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
    let _ = stream.read_to_string(&mut resp);
    let fwd = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let _ = child.kill();
    let _ = child.wait();
    fwd.to_ascii_lowercase()
}

#[test]
fn cli_proxy_strips_client_identity_by_default() {
    let fwd = run_proxy(&[]);
    assert!(!fwd.contains("6.6.6.6"), "client identity leaked upstream: {fwd}");
    assert!(fwd.contains("x-forwarded-for: 127.0.0.1"), "{fwd}");
}

#[test]
fn cli_proxy_trusted_chain_is_explicit_opt_in() {
    let fwd = run_proxy(&["--trusted-chain"]);
    assert!(fwd.contains("x-forwarded-for: 6.6.6.6"), "{fwd}");
}
