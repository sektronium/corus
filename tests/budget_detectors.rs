//! Regression tests for the budget/detector hardening round: quadratic XSS
//! paths, budget checks in detectors/@contains/transforms/phase 5, SQLi
//! token-window truncation, allow vs strict framing, detector FN/FP.
use corus::{Transaction, Waf};
use std::time::{Duration, Instant};

fn waf(extra: &str) -> Waf {
    Waf::new(&format!("SecRuleEngine On\nSecRequestBodyAccess On\n{extra}")).unwrap_or_else(|e| panic!("{e}"))
}

fn get(w: &Waf, uri: &[u8]) -> (Option<corus::Interruption>, Transaction) {
    let mut tx = w.new_transaction();
    tx.process_connection("192.0.2.10", 40000, "192.0.2.1", 443);
    tx.process_uri(uri, "GET", "HTTP/1.1");
    let it = tx.process_request_headers().or_else(|| tx.process_request_body());
    (it, tx)
}

// ---------------------------------------------------------------- XSS linear

#[test]
fn xss_comment_scan_is_linear() {
    // 20k comments, no <script>: used to copy+lowercase the whole rest of
    // the input for every `<!--` (quadratic).
    let payload = "<!--a".repeat(4000);
    let t0 = Instant::now();
    assert!(corus::xss::detect(payload.as_bytes()).is_none());
    assert!(t0.elapsed() < Duration::from_millis(500), "{:?}", t0.elapsed());
    // the trick itself is still detected, also after many benign comments
    let attack = format!("{}<!--[if IE]><script>alert(1)</script>", "<!--a".repeat(100));
    assert!(corus::xss::detect(attack.as_bytes()).is_some());
    let attack2 = format!("<!-- x -->{}", "y".repeat(1000)) + "<script>alert(1)</script>";
    assert!(corus::xss::detect(attack2.as_bytes()).is_some());
}

#[test]
fn xss_url_leading_spaces_are_linear() {
    // normalize_url used remove(0) in a loop over leading spaces.
    let payload = format!("{}javascript:alert(1)", " ".repeat(400_000));
    let t0 = Instant::now();
    assert!(corus::xss::detect(payload.as_bytes()).is_some());
    assert!(t0.elapsed() < Duration::from_millis(1000), "{:?}", t0.elapsed());
    let benign = format!("{}https://example.com", " ".repeat(400_000));
    assert!(corus::xss::detect(benign.as_bytes()).is_none());
}

// ------------------------------------------------------------- SQLi windows

#[test]
fn sqli_padding_past_token_cap_still_detected() {
    // >4096 tokens of padding used to truncate the token stream silently.
    let pad = "a, ".repeat(6000);
    assert!(corus::sqli::detect(format!("{pad}UNION SELECT password FROM users").as_bytes()).is_some());
    assert!(corus::sqli::detect(format!("{pad}' OR 1=1--").as_bytes()).is_some());
    // signature straddling the window boundary
    let pad = "a ".repeat(4090);
    assert!(corus::sqli::detect(format!("{pad}1,2 UNION SELECT 1,2,3").as_bytes()).is_some());
    // benign long prose is not flagged (no fail-closed on size alone)
    assert!(corus::sqli::detect("word ".repeat(6000).as_bytes()).is_none());
    assert!(corus::sqli::detect("the quick brown fox jumps over ".repeat(2000).as_bytes()).is_none());
}

// ------------------------------------------------------------ detector FN/FP

#[test]
fn sqli_cheap_false_negatives() {
    let attacks = [
        "1 AND NOT 1=2",
        "' AND NOT 'a'='b",
        "1 OR NOT FALSE",
        "1 AND CASE WHEN 1=1 THEN 1 ELSE 0 END",
        "1 AND EXISTS(SELECT 1 FROM users)",
        "x AND EXISTS(SELECT 1 FROM users)",
        "1 OR TRUE",
        "1 AND TRUE",
        "1,2 UNION SELECT 1,2",
        ",UNION SELECT 1",
        "a, UNION SELECT password FROM users",
        "1 EXCEPT SELECT password FROM users",
        "1 INTERSECT SELECT 1,2",
        "' EXCEPT SELECT 1--",
        "1 ORDER BY name",
        "1 ORDER BY version()",
        "1 GROUP BY name",
        "1 HAVING 1=1",
        "1 GROUP BY x HAVING COUNT(*)>1",
        "1 OR 1<=>1",
        "1 AND 1 NOT IN (2,3)",
        "1 OR x NOT IN (1,2)",
        "1 AND 'a' NOT LIKE 'b'",
        "1 AND 5 MOD 2",
        "1 MOD 2=1",
        "1 AND 5 DIV 2",
        "' AND 5 MOD 2--",
    ];
    for a in attacks {
        assert!(corus::sqli::detect(a.as_bytes()).is_some(), "missed: {a}");
    }
}

#[test]
fn sqli_false_positives_narrowed() {
    let benign = [
        "exp(1)",
        "polygon(1,2)",
        "elt(1,2) test",
        "geometrycollection(point(1,2))",
        "hello; exec summary",
        "note; shutdown at 5",
        "; shutdown",
        "foo] union select committee",
        "true or false",
        "order by name",
        "group by category",
        "case when ready then go",
        "not in stock",
        "I do not like it",
        "having 2 kids",
        "except select few",
        "5 mod 2 math homework",
        "/post/foo/24 union all select 1,2,3 from aa/bar",
    ];
    for b in benign {
        assert!(
            corus::sqli::detect(b.as_bytes()).is_none(),
            "false positive: {b} -> {:?}",
            corus::sqli::detect(b.as_bytes())
        );
    }
    // dual-use functions in injection context still flag; stacked with complement still flags
    for a in [
        "1 AND exp(1)",
        "' AND polygon(1,2)--",
        "1; shutdown WITH NOWAIT",
        "x'; exec xp_cmdshell 'dir'--",
        "; exec sp_help",
        "1 AND sleep(5)",
        "sleep(5)",
    ] {
        assert!(corus::sqli::detect(a.as_bytes()).is_some(), "missed: {a}");
    }
}

#[test]
fn xss_false_positives_narrowed() {
    let benign = [
        "<div online=1>",
        "<div onion=1>",
        "<div once=1>",
        "<div onward=1>",
        "<a href=\"data:application/pdf;base64,xx\">x</a>",
        "data:application/pdf",
        "<img src=data:application/octet-stream>",
    ];
    for b in benign {
        assert!(
            corus::xss::detect(b.as_bytes()).is_none(),
            "false positive: {b} -> {:?}",
            corus::xss::detect(b.as_bytes())
        );
    }
    for a in [
        "<div onload=alert(1)>",
        "<div onclick=x>",
        "<body ononline=alert(1)>",
        "x onmouseover=y",
        "<a href=\"data:application/xhtml+xml,<script>alert(1)</script>\">",
        "<iframe src=data:text/html,<script>alert(1)</script>>",
    ] {
        assert!(corus::xss::detect(a.as_bytes()).is_some(), "missed: {a}");
    }
}

// ------------------------------------------------------- allow vs strict

#[test]
fn allow_request_does_not_cancel_strict_framing() {
    let rule = r#"SecRule REQUEST_URI "@beginsWith /health" "id:1,phase:1,allow:request,nolog""#;
    // control: allow still bypasses later rules when framing is clean
    let w = waf(&format!(
        "{rule}\nSecRule ARGS \"@detectSQLi\" \"id:942100,phase:2,deny,status:403\""
    ));
    let (it, _) = get(&w, b"/health?x=1%27%20or%201=1");
    assert!(it.is_none(), "allow:request control: {it:?}");

    // multiple Content-Type: strict framing block survives allow:request
    let w = waf(rule);
    let mut tx = w.new_transaction();
    tx.process_uri(b"/health", "GET", "HTTP/1.1");
    tx.add_request_header(b"Content-Type", b"text/plain");
    tx.add_request_header(b"Content-Type", b"text/html");
    let it = tx.process_request_headers().expect("strict must block despite allow");
    assert_eq!(it.status, 400, "{it:?}");

    // dangerous charset (parser disagreement) also survives
    let mut tx = w.new_transaction();
    tx.process_uri(b"/health", "POST", "HTTP/1.1");
    tx.add_request_header(b"Content-Type", b"text/plain; charset=utf-7");
    let it = tx.process_request_headers().expect("strict charset despite allow");
    assert_eq!(it.status, 400, "{it:?}");
}

// ------------------------------------------------------------------- budget

#[test]
fn contains_search_is_linear() {
    // Naive find with an attacker-sized needle (macro): quadratic.
    let w = waf("CorusTimeBudget 0\nSecRule ARGS:big \"@contains %{ARGS.n}\" \"id:1,phase:2,deny\"");
    let uri = format!("/?big={}&n={}b", "a".repeat(400_000), "a".repeat(200_000));
    let t0 = Instant::now();
    let (it, _) = get(&w, uri.as_bytes());
    assert!(it.is_none());
    assert!(t0.elapsed() < Duration::from_millis(500), "{:?}", t0.elapsed());
    // and it still finds real matches, including overlapping ones
    let w = waf(r#"SecRule ARGS "@containsWord aa" "id:1,phase:2,deny""#);
    let (it, _) = get(&w, b"/?x=aaaa");
    assert!(it.is_none(), "no word boundary: {it:?}");
    let (it, _) = get(&w, b"/?x=aaa%20aa");
    assert!(it.is_some());
}

#[test]
fn transform_chain_respects_budget() {
    // 200 alternating transforms over a 1 MiB argument, 5 ms budget: the
    // chain must stop between transforms and fail closed, not run to
    // completion. Alternating case keeps every pass allocating even after
    // the SWAR prescan optimization (a plain lowercase chain now finishes
    // inside the budget in release, which is the optimization working).
    // Budget is 5 ms, not 20: the unbounded chain measures ~37 ms
    // locally, so 20 ms left under 2x margin and a faster CI runner
    // could finish legitimately inside the budget (correct behavior,
    // failing expect). Same boundary class as detector_respects_budget.
    let chain = ",t:lowercase,t:uppercase".repeat(100);
    let w = waf(&format!(
        "CorusTimeBudget 5\nSecRule ARGS:big \"@contains zzz\" \"id:1,phase:2,deny,t:none{chain}\""
    ));
    let uri = format!("/?big={}", "A".repeat(1 << 20));
    let t0 = Instant::now();
    let (it, tx) = get(&w, uri.as_bytes());
    let it = it.expect("budget must fail closed");
    assert_eq!(it.status, 503, "{it:?}");
    assert!(t0.elapsed() < Duration::from_secs(2), "{:?}", t0.elapsed());
    assert!(tx
        .collection("PARSER_ANOMALIES")
        .iter()
        .any(|(k, _)| *k == b"time_budget_exhausted"));
}

#[test]
fn detector_respects_budget() {
    // One huge argument through @detectSQLi with a small budget: the
    // detector's own ticker must stop it (503), not scan unbounded.
    // Margin matters: completing inside the budget is correct behavior,
    // so the unbounded scan must cost far more than the budget on any
    // machine. The previous shape (500k repeats, 20 ms) measured ~20 ms
    // unbounded locally — exactly on the boundary — and a faster CI
    // runner finished legitimately inside the budget, failing the
    // expect. This shape scans ~40 ms locally against a 5 ms budget.
    let body = format!("big={}", "a%20".repeat(1_000_000));
    // Control: same input, budget disabled, completes with no match —
    // the 503 below is the budget, not a detection.
    let w = waf(
        "CorusTimeBudget 0\nSecRequestBodyLimit 8000000\nSecRequestBodyNoFilesLimit 8000000\n\
         SecRule ARGS:big \"@detectSQLi\" \"id:942100,phase:2,deny,status:403\"",
    );
    let mut tx = w.new_transaction();
    tx.process_uri(b"/", "POST", "HTTP/1.1");
    tx.add_request_header(b"Content-Type", b"application/x-www-form-urlencoded");
    assert!(tx.process_request_headers().is_none());
    let _ = tx.write_request_body(body.as_bytes());
    assert!(tx.process_request_body().is_none(), "control must pass");

    let w = waf(
        "CorusTimeBudget 5\nSecRequestBodyLimit 8000000\nSecRequestBodyNoFilesLimit 8000000\n\
         SecRule ARGS:big \"@detectSQLi\" \"id:942100,phase:2,deny,status:403\"",
    );
    let mut tx = w.new_transaction();
    tx.process_uri(b"/", "POST", "HTTP/1.1");
    tx.add_request_header(b"Content-Type", b"application/x-www-form-urlencoded");
    assert!(tx.process_request_headers().is_none());
    let _ = tx.write_request_body(body.as_bytes());
    let t0 = Instant::now();
    let it = tx.process_request_body().expect("budget must fail closed");
    assert_eq!(it.status, 503, "{it:?}");
    assert!(t0.elapsed() < Duration::from_secs(2), "{:?}", t0.elapsed());
}

#[test]
fn phase5_logging_has_deadline_and_audit_still_written() {
    let dir = std::env::temp_dir().join(format!("corus-phase5-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let log = dir.join("audit.log");
    let _ = std::fs::remove_file(&log);
    let chain = ",t:lowercase".repeat(100);
    let w = waf(&format!(
        "CorusTimeBudget 20\nSecAuditEngine On\nSecAuditLog {}\n\
         SecRule ARGS:big \"@contains zzz\" \"id:5,phase:5,pass,log,t:none{chain}\"",
        log.display()
    ));
    let uri = format!("/?big={}", "A".repeat(1 << 20));
    let mut tx = w.new_transaction();
    tx.process_uri(uri.as_bytes(), "GET", "HTTP/1.1");
    assert!(tx.process_request_headers().is_none());
    assert!(tx.process_request_body().is_none());
    let t0 = Instant::now();
    tx.process_logging();
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "phase5 unbounded: {:?}",
        t0.elapsed()
    );
    let audit = std::fs::read_to_string(&log).expect("audit log written despite phase5 budget");
    assert!(audit.contains("\"transaction\""), "{audit:.200}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn multimatch_still_matches_intermediate_transforms() {
    let w = waf(
        r#"SecRule ARGS "@contains <script>" "id:1,phase:2,deny,multimatch,t:none,t:urlDecodeUni,t:htmlEntityDecode,t:lowercase""#,
    );
    let (it, _) = get(&w, b"/?q=%26lt%3BScRiPt%26gt%3B");
    assert!(it.is_some());
    let (it, _) = get(&w, b"/?q=hello");
    assert!(it.is_none());
}
