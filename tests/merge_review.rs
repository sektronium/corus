//! Regressions for the review of the consolidated tree (de742cb): the
//! losses declared by the merge, each turned into a test.
use std::time::{Duration, Instant};

// ------------------------------------------------------------ @detectXSS

/// Every `<tag` inside an unclosed tag restarted an attribute scan that
/// ran to the end of the input: 64 KiB of `<a ` took ~3.6 s (256 KiB
/// about a minute). Now linear; verdicts unchanged.
#[test]
fn xss_unclosed_tags_scan_linearly() {
    let pats = [
        "<a ",
        "<a",
        "<a x='",
        "<a x=\"",
        "<a b=c d",
        "<a/",
        "<svg <a ",
        "<a on",
        "<a x='y' ",
        "<a\t",
        "<a '",
        "<link ",
        "<link rel=stylesheet ",
        "<form ",
        "<meta ",
        "<base ",
    ];
    for p in pats {
        let s = p.repeat((256 << 10) / p.len());
        let t0 = Instant::now();
        let r = corus::xss::detect(s.as_bytes());
        let dt = t0.elapsed();
        assert!(dt < Duration::from_secs(2), "{p:?}: {dt:?}");
        assert_eq!(r, None, "{p:?}");
    }
}

#[test]
fn xss_detection_survives_hostile_padding() {
    let pad_a = "<a ".repeat(20_000);
    let pad_q = "<a x='".repeat(10_000);
    let cases: [(String, &str); 8] = [
        (format!("{pad_a}<img src=x onerror=alert(1)>"), "event-handler"),
        (format!("{pad_a}<a href=javascript:alert(1)>x</a>"), "script-url"),
        (
            format!("{pad_a}<link rel=stylesheet href=//evil.example/x.css>"),
            "external-stylesheet",
        ),
        (
            format!("{pad_a}<form action=//evil.example/><button>x</button></form>"),
            "external-form-action",
        ),
        (format!("{pad_a}<base href=//evil.example/>"), "external-base"),
        (
            format!("{pad_a}<meta http-equiv=refresh content='0;url=//evil.example/'>"),
            "meta-refresh",
        ),
        (format!("{pad_q}'><svg onload=alert(1)>"), "event-handler"),
        (format!("{pad_q}<img src=x onerror=alert(1)>"), "event-handler"),
    ];
    for (s, want) in &cases {
        let t0 = Instant::now();
        assert_eq!(corus::xss::detect(s.as_bytes()), Some(*want), "{}", &s[s.len() - 60..]);
        assert!(t0.elapsed() < Duration::from_secs(1), "{:?}", t0.elapsed());
    }
}

/// The memo of attribute scans is keyed by tag class and `<link>` flags:
/// a `<link>`/`<form>`/`<base>`/`<meta>` scan must not stop where an
/// ordinary tag's scan already passed.
#[test]
fn xss_memo_keeps_tag_specific_checks() {
    let cases = [
        (
            "<a <link rel=stylesheet href=//evil.example/x.css>",
            "external-stylesheet",
        ),
        ("<a <form action=//evil.example/>", "external-form-action"),
        ("<a <base href=//evil.example/>", "external-base"),
        (
            "<a <meta http-equiv=refresh content=0;url=//e.example/>",
            "meta-refresh",
        ),
        (
            "<link rel=stylesheet <link href=//evil.example/x.css>",
            "external-stylesheet",
        ),
        (
            "<link href=//evil.example/x.css <link rel=stylesheet>",
            "external-stylesheet",
        ),
    ];
    for (s, want) in cases {
        assert_eq!(corus::xss::detect(s.as_bytes()), Some(want), "{s}");
        // same verdict deep inside hostile padding (memo active)
        let padded = format!("{}{s}", "<a ".repeat(30_000));
        assert_eq!(corus::xss::detect(padded.as_bytes()), Some(want), "padded {s}");
    }
    assert_eq!(
        corus::xss::detect(b"<a rel=stylesheet href=//evil.example/x.css>"),
        None
    );
}

// ---------------------------------------------------------- Aho-Corasick

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn naive_end(pats: &[Vec<u8>], hay: &[u8]) -> Option<usize> {
    let low = hay.to_ascii_lowercase();
    (1..=low.len()).find(|&end| {
        pats.iter().any(|p| {
            let p = p.to_ascii_lowercase();
            !p.is_empty() && p.len() <= end && low[end - p.len()..end] == p[..]
        })
    })
}

/// Root skipping (rare starters, dense text giving up after misses,
/// short values) never changes the reported match: earliest end, and
/// the reported pattern really ends there.
#[test]
fn aho_corasick_matches_naive_on_every_scan_path() {
    let mut rng = Rng(0x5eed_1234_abcd_0042);
    let alph: &[u8] = b"abAB<%'x\\0 \x00\xff";
    for round in 0..3000 {
        let np = 1 + (rng.next() % 5) as usize;
        let pats: Vec<Vec<u8>> = (0..np)
            .map(|_| {
                let l = (rng.next() % 4) as usize;
                (0..l)
                    .map(|_| alph[(rng.next() % alph.len() as u64) as usize])
                    .collect()
            })
            .collect();
        let ac = corus::ahocorasick::AhoCorasick::new(&pats);
        for _ in 0..4 {
            let len = match (round + rng.next()) % 5 {
                0 => (rng.next() % 70) as usize,
                1 => 8180 + (rng.next() % 30) as usize,
                2 => 16370 + (rng.next() % 30) as usize,
                _ => (rng.next() % 2000) as usize,
            };
            let dens = 1 + rng.next() % 300;
            let h: Vec<u8> = (0..len)
                .map(|_| {
                    if rng.next() % dens == 0 {
                        alph[(rng.next() % alph.len() as u64) as usize]
                    } else {
                        b"zzzy. -"[(rng.next() % 7) as usize]
                    }
                })
                .collect();
            let got = ac.find(&h);
            assert_eq!(got.map(|m| m.1), naive_end(&pats, &h), "pats={pats:?} len={len}");
            if let Some((idx, end)) = got {
                let p = ac.pattern(idx);
                assert!(
                    end >= p.len() && h[end - p.len()..end].eq_ignore_ascii_case(p),
                    "pats={pats:?}"
                );
            }
        }
    }
}

// ------------------------------------------- SESSION/USER without identity

fn waf(rules: &str) -> corus::Waf {
    corus::Waf::new(&format!("SecRuleEngine On\n{rules}")).unwrap_or_else(|e| panic!("{e}"))
}

fn req(w: &corus::Waf, cookie: Option<&str>) -> (Option<corus::Interruption>, Vec<String>) {
    let mut tx = w.new_transaction();
    tx.process_connection("192.0.2.10", 40000, "192.0.2.1", 443);
    tx.process_uri(b"/app", "GET", "HTTP/1.1");
    if let Some(c) = cookie {
        tx.add_request_header(b"Cookie", c.as_bytes());
    }
    let it = tx.process_request_headers();
    let an = tx
        .collection("PARSER_ANOMALIES")
        .into_iter()
        .map(|(k, _)| String::from_utf8_lossy(k).into_owned())
        .collect();
    (it, an)
}

const SESSION_COUNTER: &str = "SecAction \"id:1,phase:1,pass,nolog,setsid:%{REQUEST_COOKIES.sid}\"\n\
     SecAction \"id:2,phase:1,pass,nolog,setvar:session.hits=+1\"\n\
     SecRule SESSION:HITS \"@gt 3\" \"id:3,phase:1,deny,status:429\"";

/// A first visit (no session cookie) used to be blocked with 400 by any
/// rule touching SESSION. It now passes with the anomaly, and the
/// session counter still counts for clients that have a session.
#[test]
fn session_without_identity_is_transient_not_blocking() {
    let w = waf(SESSION_COUNTER);
    for _ in 0..10 {
        let (it, an) = req(&w, None);
        assert!(it.is_none(), "first visit blocked: {it:?}");
        assert!(an.contains(&"persist_not_initialized".to_string()), "{an:?}");
    }
    for i in 0..3 {
        assert!(req(&w, Some("sid=abc")).0.is_none(), "hit {i}");
    }
    assert_eq!(req(&w, Some("sid=abc")).0.map(|i| i.status), Some(429));
    // another session has its own counter
    assert!(req(&w, Some("sid=other")).0.is_none());
}

/// `setsid:` expanding to nothing used to open one record shared by
/// every cookieless client: ten anonymous requests pushed the shared
/// counter over the limit and every later first visit got 429.
#[test]
fn empty_session_key_never_shares_a_record() {
    let w = waf(SESSION_COUNTER);
    for _ in 0..10 {
        let _ = req(&w, Some("other=1"));
    }
    let (it, an) = req(&w, Some("other=1"));
    assert!(it.is_none(), "cookieless clients share a bucket: {it:?}");
    assert!(an.contains(&"persist_not_initialized".to_string()));
    // the same for an empty initcol key on any collection
    let w = waf(
        "SecAction \"id:1,phase:1,pass,nolog,initcol:ip=%{REQUEST_COOKIES.k},setvar:ip.n=+1\"\n\
         SecRule IP:N \"@gt 1\" \"id:2,phase:1,deny,status:429\"",
    );
    for _ in 0..5 {
        assert!(req(&w, None).0.is_none());
    }
}

/// Within one transaction a transient collection behaves like any other
/// (reads see the transaction's own writes, bounds still apply).
#[test]
fn transient_collection_semantics_within_a_transaction() {
    let w = waf(
        "SecAction \"id:1,phase:1,pass,nolog,setvar:user.a=+5,setvar:user.a=-2,setvar:user.b=x\"\n\
         SecRule USER:A \"@eq 3\" \"id:2,phase:1,pass,nolog,setvar:tx.seen_a=1\"\n\
         SecRule TX:SEEN_A \"@eq 1\" \"chain,id:3,phase:1,deny,status:418\"\n\
         SecRule USER:B \"@streq x\" \"t:none\"",
    );
    assert_eq!(req(&w, None).0.map(|i| i.status), Some(418));
    // reserved names are still refused (inconclusive -> 400 in strict mode)
    let w = waf("SecAction \"id:1,phase:1,pass,nolog,setvar:session.timeout=1\"");
    assert_eq!(req(&w, None).0.map(|i| i.status), Some(400));
    // Block mode keeps the old fail-closed behavior
    let w = waf(&format!("CorusPersistNoIdentity Block\n{SESSION_COUNTER}"));
    assert_eq!(req(&w, None).0.map(|i| i.status), Some(400));
    assert!(Waf_rejects("CorusPersistNoIdentity Sometimes"));
}

#[allow(non_snake_case)]
fn Waf_rejects(d: &str) -> bool {
    corus::Waf::new(d).is_err()
}

// ------------------------------------------------ transform growth limit

fn post_x(w: &corus::Waf, x: &[u8]) -> Option<u16> {
    let mut tx = w.new_transaction();
    tx.process_connection("192.0.2.10", 40000, "192.0.2.1", 443);
    tx.process_uri(b"/", "POST", "HTTP/1.1");
    tx.add_request_header(b"Content-Type", b"application/x-www-form-urlencoded");
    let mut body = b"x=".to_vec();
    body.extend_from_slice(x);
    tx.add_request_header(b"Content-Length", body.len().to_string().as_bytes());
    tx.process_request_headers()
        .or_else(|| tx.write_request_body(&body))
        .or_else(|| tx.process_request_body())
        .map(|i| i.status)
}

/// A chain growing a 64 KiB value 64x (hexEncode x6 = 4 MiB) fails closed
/// under the default cap of 32x (403, the deterministic-cap answer; the
/// rule itself denies with 418 so the two stay distinguishable);
/// `CorusTransformGrowthLimit 64` lets that legitimate chain run, with
/// the rule's verdict, while exponential chains stay capped (absolute
/// ceiling unchanged).
#[test]
fn transform_growth_limit_is_configurable() {
    // hexEncode^6 of "<" (64 bytes; a run of 47 '3's no 'a' produces)
    let rule = "SecRule ARGS:x \"@contains 3333333333333333333333333333333333333333333333363333333333333333\" \
                \"id:7,phase:2,deny,status:418,t:none,t:hexEncode,t:hexEncode,t:hexEncode,t:hexEncode,t:hexEncode,t:hexEncode\"";
    let mut x = b"a".repeat(64 << 10);
    x.extend_from_slice(b"<script");
    let base = "SecRuleEngine On\nSecRequestBodyAccess On\nSecRequestBodyNoFilesLimit 1048576\n";
    let w = corus::Waf::new(&format!("{base}{rule}")).unwrap();
    assert_eq!(post_x(&w, &x), Some(403), "default cap: fail closed");
    let w = corus::Waf::new(&format!("{base}CorusTransformGrowthLimit 64\n{rule}")).unwrap();
    assert_eq!(post_x(&w, &x), Some(418), "raised cap: evaluated");
    assert_eq!(post_x(&w, &b"a".repeat(64 << 10)), None, "raised cap: benign passes");
    // the API with an explicit factor
    use corus::transforms::{apply_chain_checked_with, Transform};
    let v = vec![b'a'; 64 << 10];
    assert!(apply_chain_checked_with(&[Transform::HexEncode; 6], &v, 32).is_err());
    assert_eq!(
        apply_chain_checked_with(&[Transform::HexEncode; 6], &v, 64)
            .unwrap()
            .len(),
        64 * v.len()
    );
    assert!(
        apply_chain_checked_with(&[Transform::HexEncode; 12], &v, 4096).is_err(),
        "64 MiB ceiling"
    );
    for bad in ["0", "4097", "x"] {
        assert!(
            corus::Waf::new(&format!("CorusTransformGrowthLimit {bad}")).is_err(),
            "{bad}"
        );
    }
}

// ------------------------------------------------ XML comment / PI as text

fn xml_post(rules: &str, body: &[u8]) -> (Option<u16>, Vec<String>) {
    let w = corus::Waf::new(&format!("SecRuleEngine On\nSecRequestBodyAccess On\n{rules}")).unwrap();
    let mut tx = w.new_transaction();
    tx.process_connection("192.0.2.10", 40000, "192.0.2.1", 443);
    tx.process_uri(b"/", "POST", "HTTP/1.1");
    tx.add_request_header(b"Content-Type", b"application/xml");
    let it = tx
        .process_request_headers()
        .or_else(|| tx.write_request_body(body))
        .or_else(|| tx.process_request_body())
        .map(|i| i.status);
    let an = tx
        .collection("PARSER_ANOMALIES")
        .into_iter()
        .map(|(k, _)| String::from_utf8_lossy(k).into_owned())
        .collect();
    (it, an)
}

/// A CRS-style rule on `XML:/*` did not see a payload in a comment or PI
/// (exact XPath semantics; only the anomaly). `CorusXmlCommentsAsText On`
/// makes the rule alone catch it; the default is unchanged.
#[test]
fn xml_comments_as_text_lets_text_rules_inspect_them() {
    let rule = r#"SecRule XML:/* "@detectXSS" "id:941100,phase:2,deny,status:403,t:none""#;
    let comment = b"<r><!-- <script>alert(1)</script> --><q>ok</q></r>";
    let pi = b"<r><?x <img src=x onerror=alert(1)> ?><q>ok</q></r>";
    for body in [&comment[..], &pi[..]] {
        let (it, an) = xml_post(rule, body);
        assert_eq!(it, None, "default: exact XPath semantics");
        assert!(
            an.iter()
                .any(|a| a == "xml_comment" || a == "xml_processing_instruction"),
            "{an:?}"
        );
        let (it, _) = xml_post(&format!("CorusXmlCommentsAsText On\n{rule}"), body);
        assert_eq!(it, Some(403), "{}", String::from_utf8_lossy(body));
    }
    // benign comments stay benign, text content is still inspected
    let on = format!("CorusXmlCommentsAsText On\n{rule}");
    assert_eq!(xml_post(&on, b"<r><!-- build 42 --><q>ok</q></r>").0, None);
    assert_eq!(
        xml_post(&on, b"<r><q>&lt;script&gt;alert(1)&lt;/script&gt;</q></r>").0,
        Some(403)
    );
}
