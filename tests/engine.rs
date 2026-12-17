//! End-to-end engine behaviour with SecLang rules.
use corus::Waf;

fn waf(rules: &str) -> Waf {
    Waf::new(&format!("SecRuleEngine On\nSecRequestBodyAccess On\n{rules}")).unwrap_or_else(|e| panic!("{e}"))
}

fn get(w: &Waf, uri: &str) -> Option<corus::Interruption> {
    let mut tx = w.new_transaction();
    tx.process_connection("10.0.0.1", 5555, "10.0.0.2", 80);
    tx.process_uri(uri.as_bytes(), "GET", "HTTP/1.1");
    tx.add_request_header(b"Host", b"example.com");
    tx.process_request_headers().or_else(|| tx.process_request_body())
}

fn post(w: &Waf, ct: &str, body: &[u8]) -> (Option<corus::Interruption>, corus::Transaction) {
    let mut tx = w.new_transaction();
    tx.process_uri(b"/submit", "POST", "HTTP/1.1");
    tx.add_request_header(b"Content-Type", ct.as_bytes());
    let mut it = tx.process_request_headers();
    if it.is_none() {
        it = tx.write_request_body(body);
    }
    if it.is_none() {
        it = tx.process_request_body();
    }
    (it, tx)
}

#[test]
fn basic_deny_and_pass() {
    let w = waf(r#"SecRule ARGS:id "@rx ^\d+$" "id:1,phase:1,pass,nolog"
SecRule ARGS:id "!@rx ^\d+$" "id:2,phase:1,deny,status:406,msg:'id not numeric'""#);
    assert!(get(&w, "/?id=42").is_none());
    let it = get(&w, "/?id=4x2").unwrap();
    assert_eq!((it.rule_id, it.status), (2, 406));
}

#[test]
fn chains_transforms_and_macros() {
    let w = waf(
        r#"SecRule REQUEST_METHOD "@streq GET" "id:10,phase:1,deny,status:403,chain,msg:'%{MATCHED_VAR} via %{MATCHED_VAR_NAME}'"
    SecRule ARGS "@contains <script>" "t:none,t:urlDecodeUni,t:htmlEntityDecode,t:lowercase""#,
    );
    assert!(get(&w, "/?q=hello").is_none());
    assert!(get(&w, "/?q=%26lt;ScRiPt%26gt;").is_some());
}

#[test]
fn anomaly_scoring_like_crs() {
    let w = waf(
        r#"SecAction "id:900,phase:1,pass,nolog,setvar:tx.anomaly=0,setvar:tx.threshold=5"
SecRule ARGS "@detectSQLi" "id:942100,phase:2,pass,capture,log,msg:'SQLi',logdata:'%{TX.0}',setvar:tx.anomaly=+5"
SecRule ARGS "@detectXSS" "id:941100,phase:2,pass,log,setvar:tx.anomaly=+5"
SecRule TX:ANOMALY "@ge %{tx.threshold}" "id:949110,phase:2,deny,status:403,msg:'score %{tx.anomaly}'""#,
    );
    let mut tx = w.new_transaction();
    tx.process_uri(
        b"/?a=1%27%20or%20%271%27%3D%271&b=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
        "GET",
        "HTTP/1.1",
    );
    assert!(tx.process_request_headers().is_none());
    let it = tx.process_request_body().unwrap();
    assert_eq!(it.rule_id, 949110);
    assert_eq!(tx.tx_var("anomaly"), Some(&b"10"[..]));
    let ids: Vec<i64> = tx.matched_rules().iter().map(|m| m.id).collect();
    assert_eq!(ids, vec![942100, 941100, 949110]);
    assert_eq!(tx.matched_rules()[2].msg, "score 10");
}

#[test]
fn skip_after_markers_and_ctl() {
    let w = waf(
        r#"SecRule REQUEST_FILENAME "@beginsWith /health" "id:1,phase:1,pass,nolog,skipAfter:END"
SecRule ARGS "@rx ." "id:2,phase:1,deny"
SecMarker END"#,
    );
    assert!(get(&w, "/health?x=1").is_none());
    assert_eq!(get(&w, "/other?x=1").unwrap().rule_id, 2);
    let w = waf(
        r#"SecRule REQUEST_FILENAME "@beginsWith /admin" "id:3,phase:1,pass,nolog,ctl:ruleRemoveById=4"
SecRule ARGS "@rx evil" "id:4,phase:1,deny"
SecRule REQUEST_FILENAME "@beginsWith /api" "id:5,phase:1,pass,nolog,ctl:ruleRemoveTargetById=6;ARGS:token"
SecRule ARGS "@rx '" "id:6,phase:1,deny""#,
    );
    assert!(get(&w, "/admin?q=evil").is_none());
    assert_eq!(get(&w, "/x?q=evil").unwrap().rule_id, 4);
    assert!(get(&w, "/api?token='").is_none());
    assert_eq!(get(&w, "/api?other='").unwrap().rule_id, 6);
}

#[test]
fn json_and_urlencoded_bodies() {
    let w = waf(r#"SecRule ARGS_POST "@detectSQLi" "id:1,phase:2,deny,status:403""#);
    let (it, _) = post(&w, "application/json", br#"{"user":{"name":"x' or 1=1--"}}"#);
    assert_eq!(it.unwrap().rule_id, 1);
    let (it, _) = post(
        &w,
        "application/x-www-form-urlencoded; charset=utf-8",
        b"a=1&b=%27%20OR%201%3D1--",
    );
    assert_eq!(it.unwrap().rule_id, 1);
    let (it, tx) = post(&w, "application/json", br#"{"user":"bob","tags":["a","b"]}"#);
    assert!(it.is_none());
    assert_eq!(tx.collection("ARGS_POST").len(), 3);
}

#[test]
fn detection_only_never_blocks() {
    let w = Waf::new("SecRuleEngine DetectionOnly\nSecRule ARGS \"@rx x\" \"id:1,phase:1,deny\"").unwrap();
    let mut tx = w.new_transaction();
    tx.process_uri(b"/?a=x", "GET", "HTTP/1.1");
    assert!(tx.process_request_headers().is_none());
    assert_eq!(tx.matched_rules().len(), 1);
    assert!(tx.matched_rules()[0].disruptive);
}

#[test]
fn counting_and_exclusions() {
    let w = waf(r#"SecRule &ARGS "@gt 3" "id:1,phase:1,deny,status:400"
SecRule ARGS|!ARGS:safe "@rx bad" "id:2,phase:1,deny""#);
    assert_eq!(get(&w, "/?a=1&b=2&c=3&d=4").unwrap().rule_id, 1);
    assert!(get(&w, "/?safe=bad").is_none());
    assert_eq!(get(&w, "/?x=bad").unwrap().rule_id, 2);
}

#[test]
fn persistent_collections_rate_limit() {
    let w = waf(
        r#"SecAction "id:1,phase:1,pass,nolog,initcol:ip=%{REMOTE_ADDR},setvar:ip.hits=+1"
SecRule IP:HITS "@gt 3" "id:2,phase:1,deny,status:429""#,
    );
    for _ in 0..3 {
        assert!(get(&w, "/").is_none());
    }
    assert_eq!(get(&w, "/").unwrap().status, 429);
}

#[test]
fn response_phases() {
    let w = Waf::new(
        r#"SecRuleEngine On
SecResponseBodyAccess On
SecRule RESPONSE_STATUS "@eq 500" "id:1,phase:3,pass,log,msg:'server error'"
SecRule RESPONSE_BODY "@contains SQL syntax" "id:2,phase:4,deny,status:502""#,
    )
    .unwrap();
    let mut tx = w.new_transaction();
    tx.process_uri(b"/", "GET", "HTTP/1.1");
    assert!(tx.process_request_headers().is_none());
    assert!(tx.process_request_body().is_none());
    tx.add_response_header(b"Content-Type", b"text/html; charset=utf-8");
    assert!(tx.process_response_headers(500, "HTTP/1.1").is_none());
    assert!(tx
        .write_response_body(b"You have an error in your SQL syntax near")
        .is_none());
    assert_eq!(tx.process_response_body().unwrap().status, 502);
    tx.process_logging();
    assert!(tx.audit_json().contains("\"server error\""));
}

#[test]
fn capture_sets_tx_groups() {
    let w = waf(
        r#"SecRule ARGS:v "@rx ^(\w+)-(\d+)$" "id:1,phase:1,pass,capture,setvar:tx.word=%{TX.1},setvar:tx.num=%{tx.2}""#,
    );
    let mut tx = w.new_transaction();
    tx.process_uri(b"/?v=abc-123", "GET", "HTTP/1.1");
    tx.process_request_headers();
    assert_eq!(tx.tx_var("word"), Some(&b"abc"[..]));
    assert_eq!(tx.tx_var("num"), Some(&b"123"[..]));
}

/// Directives and idioms used by recommended configurations and OWASP CRS v4 load and behave.
#[test]
fn crs_and_recommended_config_idioms() {
    let w = Waf::new(r#"
SecRuleEngine On
SecRequestBodyAccess On
SecRule REQUEST_HEADERS:Content-Type "^(?:application(?:/soap\+|/)|text/)xml" \
     "id:'200000',phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML"
SecRule REQUEST_HEADERS:Content-Type "^application/json" \
     "id:'200001',phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
SecRequestBodyLimit 13107200
SecRequestBodyInMemoryLimit 131072
SecRequestBodyLimitAction Reject
SecRule REQBODY_ERROR "!@eq 0" \
"id:'200002', phase:2,t:none,log,deny,status:400,msg:'Failed to parse request body.',logdata:'%{reqbody_error_msg}',severity:2"
SecRule MULTIPART_STRICT_ERROR "!@eq 0" \
"id:'200003',phase:2,t:none,log,deny,status:400, \
msg:'Multipart request body failed strict validation: \
PE %{REQBODY_PROCESSOR_ERROR}, \
BQ %{MULTIPART_BOUNDARY_QUOTED}, \
BW %{MULTIPART_BOUNDARY_WHITESPACE}, \
DB %{MULTIPART_DATA_BEFORE}, \
DA %{MULTIPART_DATA_AFTER}, \
HF %{MULTIPART_HEADER_FOLDING}, \
LF %{MULTIPART_LF_LINE}, \
SM %{MULTIPART_MISSING_SEMICOLON}, \
IQ %{MULTIPART_INVALID_QUOTING}, \
IP %{MULTIPART_INVALID_PART}, \
IH %{MULTIPART_INVALID_HEADER_FOLDING}, \
FL %{MULTIPART_FILE_LIMIT_EXCEEDED}'"
SecRule MULTIPART_UNMATCHED_BOUNDARY "@eq 1" \
    "id:'200004',phase:2,t:none,log,deny,msg:'Multipart parser detected a possible unmatched boundary.'"
SecResponseBodyAccess On
SecResponseBodyMimeType text/plain text/html text/xml
SecResponseBodyLimit 524288
SecResponseBodyLimitAction ProcessPartial
SecDataDir /tmp/
SecAuditLogRelevantStatus "^(?:(5|4)(0|1)[0-9])$"
SecAuditLogParts ABIJDEFHZ
SecAuditLogType Serial
SecArgumentSeparator &
SecCookieFormat 0

SecAction "id:900990,phase:1,pass,t:none,nolog,tag:'OWASP_CRS',ver:'OWASP_CRS/4.21.0',setvar:tx.crs_setup_version=4210"
SecRule &TX:blocking_paranoia_level "@eq 0" "id:901120,phase:1,pass,nolog,tag:'OWASP_CRS',ver:'OWASP_CRS/4.21.0',setvar:'tx.blocking_paranoia_level=1'"
SecRule &TX:allowed_methods "@eq 0" "id:901160,phase:1,pass,nolog,setvar:'tx.allowed_methods=GET HEAD POST OPTIONS'"
SecRule &TX:restricted_extensions "@eq 0" "id:901240,phase:1,pass,nolog,setvar:'tx.restricted_extensions=.asa/ .asax/ .backup/ .bak/ .conf/ .env/ .ini/ .sql/'"
SecAction "id:901200,phase:1,pass,t:none,nolog,setvar:'tx.inbound_anomaly_score_pl1=0',setvar:'tx.critical_anomaly_score=5'"
SecRule REQUEST_HEADERS:User-Agent "@rx ^.*$" "id:901318,phase:1,pass,t:none,t:sha1,t:hexEncode,nolog,setvar:'tx.ua_hash=%{MATCHED_VAR}'"
SecRule REQUEST_HEADERS:Content-Type "@rx ^[^;\s]+" "id:901340,phase:1,pass,capture,t:none,nolog,setvar:'tx.content_type=%{tx.0}'"
SecRule TX:DETECTION_PARANOIA_LEVEL "@lt 1" "id:911011,phase:1,pass,nolog,skipAfter:END-REQUEST-911-METHOD-ENFORCEMENT"
SecRule REQUEST_METHOD "!@within %{tx.allowed_methods}" \
    "id:911100,phase:1,block,msg:'Method is not allowed by policy',logdata:'%{MATCHED_VAR}',tag:'OWASP_CRS',severity:'CRITICAL',\
    setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}'"
SecMarker "END-REQUEST-911-METHOD-ENFORCEMENT"
SecRule REQUEST_BASENAME "@rx \.[^.~]+~?$" \
    "id:920440,phase:1,block,capture,t:none,t:urlDecodeUni,t:lowercase,msg:'URL file extension is restricted by policy',\
    logdata:'%{TX.0}',setvar:'tx.extension=%{tx.0}/',chain"
    SecRule TX:EXTENSION "@within %{tx.restricted_extensions}" "t:none,setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}'"
SecRule REQUEST_HEADERS_NAMES "@rx ^.*$" "id:920450,phase:1,block,capture,t:none,t:lowercase,setvar:'tx.header_name_%{tx.0}=/%{tx.0}/',chain"
    SecRule TX:/^header_name_/ "@within /proxy/ /lock-token/ /content-range/ /if/ /x-http-method-override/" "setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}'"
SecRule TX:INBOUND_ANOMALY_SCORE_PL1 "@ge 5" "id:949110,phase:2,deny,status:403,t:none,msg:'Inbound Anomaly Score Exceeded (Total Score: %{TX.INBOUND_ANOMALY_SCORE_PL1})'"
"#).unwrap_or_else(|e| panic!("{e}"));
    let run = |method: &str, uri: &str, hdrs: &[(&str, &str)]| {
        let mut tx = w.new_transaction();
        tx.process_uri(uri.as_bytes(), method, "HTTP/1.1");
        for (k, v) in hdrs {
            tx.add_request_header(k.as_bytes(), v.as_bytes());
        }
        let it = tx.process_request_headers().or_else(|| tx.process_request_body());
        (it, tx)
    };
    let (it, tx) = run(
        "GET",
        "/index.html",
        &[("User-Agent", "curl/8"), ("Content-Type", "text/plain; charset=utf-8")],
    );
    assert!(it.is_none());
    assert_eq!(tx.tx_var("content_type"), Some(&b"text/plain"[..]));
    assert_eq!(tx.tx_var("ua_hash").map(|v| v.len()), Some(40));
    assert_eq!(run("DELETE", "/", &[]).0.unwrap().rule_id, 949110);
    assert_eq!(run("GET", "/backup.sql", &[]).0.unwrap().rule_id, 949110);
    let (it, tx) = run("GET", "/", &[("X-HTTP-Method-Override", "PUT")]);
    assert_eq!(it.unwrap().rule_id, 949110);
    assert!(tx.matched_rules().iter().any(|m| m.id == 920450));
}
