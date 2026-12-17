//! Adversarial regression tests: each case failed before its fix
//! (proxy smuggling/normalization, budget fail-open, body-parser edges,
//! SecLang silence, persist bounds, transforms, audit/operator DoS).
use corus::body::{multipart, xml};
use corus::proxy::{spawn, ProxyConfig};
use corus::Waf;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn run(rules: &str, uri: &[u8], headers: &[(&str, &str)], body: &[u8]) -> corus::Transaction {
    let waf = Waf::new(rules).unwrap();
    let mut tx = waf.new_transaction();
    tx.process_connection("1.2.3.4", 1234, "5.6.7.8", 80);
    tx.process_uri(uri, "POST", "HTTP/1.1");
    for (k, v) in headers {
        tx.add_request_header(k.as_bytes(), v.as_bytes());
    }
    if tx.process_request_headers().is_none() {
        tx.write_request_body(body);
        tx.process_request_body();
    }
    tx
}

fn deny_rule(transform: &str, op: &str) -> String {
    format!(
        "SecRuleEngine On\nSecRequestBodyAccess On\nSecRule ARGS \"{op}\" \"id:1,phase:2,deny,status:403,t:none,t:{transform}\""
    )
}

#[test]
fn transforms_do_not_hide_executable_payload() {
    // removeComments: # and -- comment to end of LINE, code after newline runs
    let r = deny_rule("removeComments", "@contains union");
    assert!(
        run(&r, b"/?q=1%23x%0aunion", &[], b"").interruption().is_some(),
        "hash newline"
    );
    assert!(
        run(&r, b"/?q=1--%20x%0aunion", &[], b"").interruption().is_some(),
        "dashdash newline"
    );
    // MySQL conditional comment executes
    assert!(
        run(&r, b"/?q=/*!50000union*/", &[], b"").interruption().is_some(),
        "mysql cond"
    );
    // base64Decode: MIME whitespace inside must not truncate inspection
    let r = deny_rule("base64Decode", "@contains <script>");
    assert!(
        run(&r, b"/?q=PHNj%0acmlwdD4=", &[], b"").interruption().is_some(),
        "b64 newline"
    );
    assert!(
        run(&r, b"/?q=PHNjcmlwdD4=", &[], b"").interruption().is_some(),
        "b64 plain"
    );
    // sqlHexDecode: X'..' literal
    let r = deny_rule("sqlHexDecode", "@contains union");
    assert!(
        run(&r, b"/?q=x%27756e696f6e%27", &[], b"").interruption().is_some(),
        "x hex"
    );
    // normalizePath: servlet path-param segment
    let r = deny_rule("normalizePath", "@streq /admin");
    assert!(
        run(&r, b"/?q=/a/..;/admin", &[], b"").interruption().is_some(),
        "dotdot semi"
    );
    // lowercase: fullwidth + long s fold to ASCII meaning
    let r = deny_rule("lowercase", "@contains select");
    assert!(
        run(&r, "/?q=ＳＥＬＥＣＴ".as_bytes(), &[], b"")
            .interruption()
            .is_some(),
        "fullwidth"
    );
    assert!(
        run(&r, "/?q=ſelect".as_bytes(), &[], b"").interruption().is_some(),
        "long s"
    );
}

#[test]
fn xml_expansion_bounded_and_normalized() {
    // entity expansion amplification across chunks: bounded + error
    let ent = "A".repeat(10_000);
    let mut doc = format!("<!DOCTYPE r [<!ENTITY e \"{ent}\">]><r>");
    for _ in 0..200 {
        doc.push_str("&e;<!--x-->");
    }
    doc.push_str("</r>");
    let r = xml::parse(doc.as_bytes(), 32);
    assert!(
        r.text.len() <= doc.len() * 4 + (1 << 20),
        "text {} vs doc {}",
        r.text.len(),
        doc.len()
    );
    assert!(r.error.is_some());
    // external DTD: strict error, not anomaly-only
    let r = xml::parse(b"<!DOCTYPE r SYSTEM \"http://evil/x.dtd\"><r>ok</r>", 32);
    assert!(r.error.is_some(), "external dtd {:?}", r.error);
    // XML normalization: attr newline/tab -> space, text CRLF -> LF
    let r = xml::parse(b"<a b=\"x\ny\tz\">p\r\nq</a>", 32);
    assert_eq!(r.attrs, vec![b"x y z".to_vec()]);
    assert_eq!(r.text, b"p\nq");
    // many attrs: duplicate check must not be quadratic (timing, generous)
    let mut doc = String::from("<a");
    for i in 0..20_000 {
        doc.push_str(&format!(" a{i}=\"1\""));
    }
    doc.push_str(">x</a>");
    let t = Instant::now();
    let r = xml::parse(doc.as_bytes(), 32);
    assert!(r.error.is_none());
    assert!(t.elapsed() < Duration::from_secs(2), "attrs {:?}", t.elapsed());
}

#[test]
fn multipart_edges() {
    let lim = multipart::Limits {
        max_fields: 100,
        max_files: 10,
        max_file_bytes_kept: 1 << 20,
    };
    // attacker-chosen boundary of '-'*69+'B': delimiter search must be ~linear
    let boundary = format!("{}B", "-".repeat(69));
    let mut body = format!("--{boundary}\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n");
    body.push_str(&"-".repeat(2_000_000));
    body.push_str(&format!("\r\n--{boundary}--\r\n"));
    let t = Instant::now();
    let m = multipart::parse(body.as_bytes(), boundary.as_bytes(), &lim, multipart::Flags::default());
    assert_eq!(m.parts.len(), 1);
    assert!(
        t.elapsed() < Duration::from_millis(500),
        "multipart find {:?}",
        t.elapsed()
    );
    // header folding is strict (backends disagree on unfolding)
    let m = multipart::parse(
        b"--X\r\nContent-Disposition: form-data;\r\n name=\"a\"\r\n\r\nv\r\n--X--",
        b"X",
        &lim,
        multipart::Flags::default(),
    );
    assert!(m.flags.strict_error(), "folding {:?}", m.flags);
    // space before colon in part header name: strict
    let m = multipart::parse(
        b"--X\r\nContent-Disposition : form-data; name=\"a\"\r\n\r\nv\r\n--X--",
        b"X",
        &lim,
        multipart::Flags::default(),
    );
    assert!(m.flags.strict_error(), "space colon {:?}", m.flags);
    // NUL in filename: strict (C backends truncate)
    let m = multipart::parse(
        b"--X\r\nContent-Disposition: form-data; name=\"f\"; filename=\"evil.php\x00.txt\"\r\n\r\nv\r\n--X--",
        b"X",
        &lim,
        multipart::Flags::default(),
    );
    assert!(m.flags.strict_error(), "nul filename {:?}", m.flags);
}

#[test]
fn seclang_never_silent() {
    // variables that are never populated must not load silently
    for var in ["ENV", "GEO", "RESPONSE_ARGS"] {
        let r = format!("SecRuleEngine On\nSecRule {var} \"@contains x\" \"id:1,phase:1,deny\"");
        assert!(Waf::new(&r).is_err(), "{var} loads silently");
    }
    // unsupported XPath selector must not load silently
    assert!(Waf::new("SecRuleEngine On\nSecRule XML://a \"@contains x\" \"id:1,phase:2,deny\"").is_err());
    // ctl with invalid auditEngine value
    assert!(Waf::new("SecRuleEngine On\nSecAction \"id:1,phase:1,pass,ctl:auditEngine=bogus\"").is_err());
    // SecRuleUpdateActionById must not silently ignore an update:
    // capture/sanitize/skip/multimatch are now applied (standards-compat
    // tests prove capture takes effect); chain still cannot be updated
    // and must be loud.
    let r = "SecRuleEngine On\nSecRule ARGS \"@rx x\" \"id:1,phase:2,deny\"\n\
             SecRuleUpdateActionById 1 \"chain\"";
    assert!(Waf::new(r).is_err(), "update chain silent");
    // expirevar on a non-persistent collection
    assert!(Waf::new("SecRuleEngine On\nSecAction \"id:1,phase:1,pass,expirevar:args.x=10\"").is_err());
    // empty operator arguments that can never / always match
    for op in ["@pm", "@ipMatch", "@validateByteRange"] {
        let r = format!("SecRuleEngine On\nSecRule ARGS \"{op}\" \"id:1,phase:2,deny\"");
        assert!(Waf::new(&r).is_err(), "{op} empty loads");
    }
    // FULL_REQUEST / ARGS_PATH / REMOTE_USER are populated
    let rules = "SecRuleEngine On\nSecRequestBodyAccess On\n\
        SecRule FULL_REQUEST \"@contains SECRETBODY\" \"id:1,phase:2,deny\"\n\
        SecRule ARGS_PATH:jsessionid \"@streq abc\" \"id:2,phase:1,deny\"\n\
        SecRule REMOTE_USER \"@streq admin\" \"id:3,phase:1,deny\"";
    let tx = run(
        rules,
        b"/x;jsessionid=abc",
        &[("Authorization", "Basic YWRtaW46cHc=")],
        b"",
    );
    assert!(tx.interruption().is_some(), "args_path/remote_user");
    let tx = run(rules, b"/x", &[("Content-Type", "text/plain")], b"SECRETBODY");
    assert!(tx.interruption().is_some(), "full_request");
}

#[test]
fn exclusion_matches_source_collection() {
    // !ARGS_GET:password must exclude the GET password from an ARGS rule
    let rules = "SecRuleEngine On\nSecRule ARGS|!ARGS_GET:password \"@contains evil\" \"id:1,phase:1,deny\"";
    assert!(run(rules, b"/?password=evil", &[], b"").interruption().is_none());
    assert!(run(rules, b"/?other=evil", &[], b"").interruption().is_some());
    // ctl removal by ARGS_GET against an ARGS rule
    let rules = "SecRuleEngine On\n\
        SecAction \"id:9,phase:1,pass,ctl:ruleRemoveTargetById=1;ARGS_GET:password\"\n\
        SecRule ARGS \"@contains evil\" \"id:1,phase:1,deny\"";
    assert!(run(rules, b"/?password=evil", &[], b"").interruption().is_none());
}

#[test]
fn persist_bounds_fail_closed() {
    // oversize collection key: rate-limit counting must fail closed, not vanish
    let key = "k".repeat(2000);
    let rules = format!(
        "SecRuleEngine On\nSecAction \"id:1,phase:1,pass,initcol:ip={key},setvar:ip.hits=+1\"\n\
         SecRule IP:HITS \"@gt 0\" \"id:2,phase:1,deny\""
    );
    assert!(
        run(&rules, b"/", &[], b"").interruption().is_some(),
        "oversize key silent"
    );
    // oversize persistent value
    let rules = "SecRuleEngine On\nSecRequestBodyAccess On\n\
        SecAction \"id:1,phase:1,pass,initcol:ip=1.2.3.4\"\n\
        SecRule ARGS \"@rx .\" \"id:2,phase:2,pass,setvar:ip.blob=%{ARGS.q}\"";
    let big = "A".repeat(9000);
    let uri = format!("/?q={big}");
    assert!(
        run(rules, uri.as_bytes(), &[], b"").interruption().is_some(),
        "oversize value silent"
    );
    // deprecatevar decays instead of being ignored (CRS DOS rules rely on it):
    // a counter set long ago in persist time is exercised in persist unit tests;
    // here it must at least load and not error the transaction.
    let rules = "SecRuleEngine On\n\
        SecAction \"id:1,phase:1,pass,initcol:ip=1.2.3.4,setvar:ip.c=10\"\n\
        SecAction \"id:2,phase:5,pass,deprecatevar:ip.c=1/1\"";
    assert!(run(rules, b"/", &[], b"").interruption().is_none());
}

#[test]
fn budget_never_fail_open() {
    // allow:request in phase 1 must not cancel the budget for body parsing
    let rules = "SecRuleEngine On\nSecRequestBodyAccess On\nSecRequestBodyNoFilesLimit 100000000\nCorusTimeBudget 1\n\
        SecAction \"id:1,phase:1,allow:request\"\n\
        SecRule ARGS \"@contains evil\" \"id:2,phase:2,deny\"";
    let mut body = String::new();
    for i in 0..900 {
        body.push_str(&format!(
            "--B\r\nContent-Disposition: form-data; name=\"f{i}\"\r\n\r\n{}\r\n",
            "v".repeat(10_000)
        ));
    }
    body.push_str("--B--\r\n");
    let tx = run(
        rules,
        b"/",
        &[("Content-Type", "multipart/form-data; boundary=B")],
        body.as_bytes(),
    );
    assert!(tx.interruption().is_some(), "allow cancelled budget");
    // per-match actions expanding a huge macro: budget must stop it early
    let rules = "SecRuleEngine On\nSecRequestBodyAccess On\nCorusTimeBudget 50\nSecArgumentsLimit 100000\n\
        SecRule ARGS \"@rx .\" \"id:1,phase:2,pass,setvar:tx.x=%{REQUEST_BODY}\"";
    let mut uri = String::from("/?");
    for i in 0..2000 {
        uri.push_str(&format!("a{i}=v&"));
    }
    let body = vec![b'A'; 8 << 20];
    let t = Instant::now();
    let tx = run(rules, uri.as_bytes(), &[("Content-Type", "text/plain")], &body);
    assert!(tx.interruption().is_some(), "action amplification no budget");
    assert!(
        t.elapsed() < Duration::from_millis(800),
        "amplification {:?}",
        t.elapsed()
    );
    // dynamic regex pattern from request data: oversize pattern is inconclusive
    let rules = "SecRuleEngine On\nSecRule ARGS:v \"@rx %{ARGS.p}\" \"id:1,phase:1,deny\"";
    let pat = "a".repeat(200_000);
    let uri = format!("/?p={pat}&v=aaa");
    assert!(
        run(rules, uri.as_bytes(), &[], b"").interruption().is_some(),
        "dyn pattern huge"
    );
}

#[test]
fn audit_scrub_is_linear() {
    let rules = "SecRuleEngine On\nSecRule ARGS:password \"@rx .\" \"id:1,phase:1,pass,sanitizeArg:password\"";
    let secret = format!("{}B", "A".repeat(32_000));
    let uri = format!("/?password={secret}&x={}", "A".repeat(3_000_000));
    let tx = run(rules, uri.as_bytes(), &[], b"");
    let t = Instant::now();
    let j = tx.audit_json();
    assert!(!j.contains(&secret));
    assert!(t.elapsed() < Duration::from_secs(1), "scrub {:?}", t.elapsed());
}

#[test]
fn verifycc_is_bounded() {
    let rules = "SecRuleEngine On\nCorusTimeBudget 0\nSecRule ARGS \"@verifyCC \\\\d+\" \"id:1,phase:1,deny\"";
    let uri = format!("/?q={}", "1".repeat(100_001));
    let t = Instant::now();
    let _tx = run(rules, uri.as_bytes(), &[], b"");
    assert!(t.elapsed() < Duration::from_secs(3), "verifycc {:?}", t.elapsed());
}

// ---------- proxy probes ----------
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
fn proxy(up: &str) -> SocketAddr {
    let cfg = ProxyConfig {
        listen: "127.0.0.1:0".into(),
        upstream: up.into(),
        workers: 8,
        queue: 64,
        ..Default::default()
    };
    let rules = "SecRuleEngine On\nSecRequestBodyAccess On\nSecResponseBodyAccess On\n\
        SecRule RESPONSE_BODY \"@contains SECRET\" \"id:2,phase:4,deny,status:502\"";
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

#[test]
fn proxy_normalization_matches_inspection() {
    let ok = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2\r\n\r\nok".to_vec();
    let (up, seen) = upstream(ok);
    let p = proxy(&up);
    // duplicate Host on HTTP/1.0 must not reach upstream
    let r = send(p, b"GET / HTTP/1.0\r\nHost: a\r\nHost: evil\r\n\r\n");
    assert_eq!(status(&r), 400, "dup host 1.0: {}", String::from_utf8_lossy(&r));
    // method/URL override + spoofable identity headers stripped at the edge
    let r = send(
        p,
        b"GET /public HTTP/1.1\r\nHost: a\r\nX-HTTP-Method-Override: DELETE\r\nX-Original-URL: /admin\r\nTrue-Client-IP: 9.9.9.9\r\nCF-Connecting-IP: 9.9.9.9\r\n\r\n",
    );
    assert_eq!(status(&r), 200);
    let got = String::from_utf8_lossy(&seen.lock().unwrap().last().unwrap().clone()).into_owned();
    for h in [
        "X-HTTP-Method-Override",
        "X-Original-URL",
        "True-Client-IP",
        "CF-Connecting-IP",
    ] {
        assert!(!got.contains(h), "{h} forwarded: {got}");
    }
    // raw backslash in path: strict (Windows/servlet backends fold it to /)
    let r = send(p, b"GET /a\\..\\admin HTTP/1.1\r\nHost: a\r\n\r\n");
    assert_eq!(status(&r), 400, "backslash path");
    // LF-only head is answered promptly, not left to the head deadline;
    // bare LF is rejected (400), per the standards-compat policy: RFC
    // 9112 makes accepting it a MAY, and parser disagreement is the
    // surface a WAF exists to remove.
    let t = Instant::now();
    let r = send(p, b"GET / HTTP/1.1\nHost: a\n\n");
    assert_eq!(status(&r), 400, "lf head");
    assert!(t.elapsed() < Duration::from_secs(5));
}

#[test]
fn proxy_never_relays_uninspectable_response() {
    // upstream answers gzip-encoded HTML despite inspection: never relay
    // a body phase 4 could not read
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\nContent-Length: 12\r\n\r\nencodedbytes".to_vec();
    let (up, seen) = upstream(resp);
    let p = proxy(&up);
    let r = send(p, b"GET / HTTP/1.1\r\nHost: a\r\nAccept-Encoding: gzip\r\n\r\n");
    assert_eq!(
        status(&r),
        502,
        "encoded response relayed: {}",
        String::from_utf8_lossy(&r)
    );
    // and the proxy must not invite encoding it cannot inspect
    let got = String::from_utf8_lossy(&seen.lock().unwrap().last().unwrap().clone()).to_ascii_lowercase();
    assert!(!got.contains("accept-encoding: gzip"), "invited gzip: {got}");
}

#[test]
fn transforms_and_cookie_edges() {
    // cmdLine: PowerShell backtick escape
    let r = deny_rule("cmdLine", "@contains cat/etc/passwd");
    assert!(
        run(&r, b"/?q=c%60at%20/etc/passwd", &[], b"").interruption().is_some(),
        "backtick"
    );
    // hexDecode: whitespace between byte pairs
    let r = deny_rule("hexDecode", "@contains <script>");
    assert!(
        run(&r, b"/?q=3c%2073%2063%2072%2069%2070%2074%203e", &[], b"")
            .interruption()
            .is_some(),
        "hex ws"
    );
    // htmlEntityDecode: whitespace / underscore / bar entities
    let r = deny_rule("htmlEntityDecode", "@contains union select");
    assert!(
        run(&r, b"/?q=union%26ensp%3Bselect", &[], b"").interruption().is_some(),
        "ensp"
    );
    let r = deny_rule("htmlEntityDecode", "@contains a_b|c");
    assert!(
        run(&r, b"/?q=a%26UnderBar%3Bb%26VerticalBar%3Bc", &[], b"")
            .interruption()
            .is_some(),
        "underbar"
    );
    // quoted cookie value containing ';' is one cookie
    let rules = "SecRuleEngine On\nSecRule REQUEST_COOKIES:session \"@contains a;b\" \"id:1,phase:1,deny\"";
    let tx = run(rules, b"/", &[("Cookie", "session=\"a;b\"; theme=dark")], b"");
    assert!(tx.interruption().is_some(), "quoted cookie");
}
