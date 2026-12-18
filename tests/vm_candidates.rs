//! VM-01..VM-03 candidates from the 2026-12-17 VM differential run
//! (CORUS fase6 vs a reference engine under full CRS, PL1/PL4).
//!
//! VM-01 root cause, proven below in isolation: the only-reference
//! PL4 ids (921210/921220/942200/942370/942430/942431/942432/942490)
//! fired exclusively on `application/json` cases (63/63). CRS rule
//! 901340 forces `ctl:requestBodyProcessor=URLENCODED` when no body
//! processor was selected; an engine that does not auto-select the
//! JSON processor from the Content-Type therefore parses the whole
//! JSON document as one urlencoded argument *name* (brackets, quotes
//! and commas included), and the ARGS_NAMES rules fire on that name.
//! CORUS selects JSON from the Content-Type, flattens to
//! `json.itens.0.sku`, and inspects the values instead. Mimicking
//! the reference ids would mean blinding ARGS values, so VM-01 is
//! pinned as an intentional divergence, not "fixed" towards it.
use corus::Waf;

fn waf(rules: &str) -> Waf {
    Waf::new(&format!("SecRuleEngine On\nSecRequestBodyAccess On\n{rules}")).unwrap_or_else(|e| panic!("{e}"))
}

fn post(w: &Waf, uri: &str, ct: &str, body: &[u8]) -> (Option<corus::Interruption>, corus::Transaction) {
    let mut tx = w.new_transaction();
    tx.process_uri(uri.as_bytes(), "POST", "HTTP/1.1");
    tx.add_request_header(b"Host", b"example.com");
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

const BENIGN_JSON: &[u8] = br#"{"usuario":"fernanda","itens":[{"sku":"SKU-49311","qtd":3,"preco":565.26},{"sku":"SKU-45387","qtd":4}],"endereco":{"rua":"Rua das Flores","cidade":"Sao Paulo"}}"#;

// CRS 921210/921220 verbatim operators, deny instead of block so the
// test does not depend on SecDefaultAction.
const ARRAY_NAME_RULES: &str = r#"SecRule ARGS_NAMES "@rx (][^\]]+$|][^\]]+\[)" "id:921210,phase:2,deny,status:403,capture,log,msg:'bogus char after parameter array'"
SecRule ARGS_NAMES "@rx \[" "id:921220,phase:2,deny,status:403,capture,log,msg:'array notation'"
SecRule ARGS "@contains OR '1'='1" "id:942100,phase:2,deny,status:403,log,msg:'sqli marker in value'""#;

#[test]
fn vm01_benign_json_array_does_not_fire_array_name_rules() {
    let w = waf(ARRAY_NAME_RULES);
    let (it, tx) = post(&w, "/api/v1/pedidos", "application/json", BENIGN_JSON);
    assert!(it.is_none(), "benign JSON array blocked: {it:?}");
    assert_eq!(tx.variable("REQBODY_PROCESSOR"), Some(&b"JSON"[..]));
    let names: Vec<&[u8]> = tx.collection("ARGS_POST").iter().map(|(n, _)| *n).collect();
    assert!(names.contains(&&b"json.itens.0.sku"[..]), "{names:?}");
    assert!(names.contains(&&b"json.itens.1.qtd"[..]), "{names:?}");
    assert!(names.iter().all(|n| !n.contains(&b'[')), "{names:?}");
}

#[test]
fn vm01_hostile_json_value_is_inspected() {
    // The value the urlencoded-forced parse would hide inside an
    // argument name is a real ARGS value here and blocks.
    let w = waf(ARRAY_NAME_RULES);
    let (it, _) = post(
        &w,
        "/api/v1/pedidos",
        "application/json",
        br#"{"itens":[{"sku":"x' OR '1'='1"}]}"#,
    );
    let it = it.expect("hostile JSON value passed");
    assert_eq!((it.rule_id, it.status), (942100, 403));
}

#[test]
fn vm01_forced_urlencoded_reproduces_reference_ids() {
    // Mechanism proof: force the processor CRS 901340 forces on an
    // engine without JSON auto-selection, and the same benign body
    // fires the array-name rule on the whole-document argument name.
    // Pass instead of deny so both reference ids are collected.
    let pass_rules = ARRAY_NAME_RULES.replace("deny,status:403", "pass");
    let rules = format!(
        "SecRule REQUEST_URI \"@beginsWith /\" \"id:901340,phase:1,pass,nolog,ctl:requestBodyProcessor=URLENCODED\"\n{pass_rules}"
    );
    let w = waf(&rules);
    let (it, tx) = post(&w, "/api/v1/pedidos", "application/json", BENIGN_JSON);
    assert!(it.is_none(), "{it:?}");
    let ids: Vec<i64> = tx.matched_rules().iter().map(|m| m.id).collect();
    assert_eq!(ids, vec![921210, 921220], "VM-01 ids not reproduced");
    assert_eq!(tx.variable("REQBODY_PROCESSOR"), Some(&b"URLENCODED"[..]));
}

#[test]
fn vm01_real_bracket_names_still_fire() {
    // Controls: the rules themselves work on genuine bracket names,
    // in the query string and in a literal JSON key.
    let w = waf(ARRAY_NAME_RULES);
    let (it, _) = post(&w, "/x?a[b]=1", "application/x-www-form-urlencoded", b"");
    assert_eq!(it.expect("query bracket name passed").rule_id, 921220);
    let (it, _) = post(&w, "/x", "application/json", br#"{"a[b":"1"}"#);
    assert_eq!(it.expect("JSON bracket key passed").rule_id, 921220);
    let (it, _) = post(&w, "/x", "application/x-www-form-urlencoded", b"a[b]c=1");
    assert_eq!(it.expect("bogus-after-array name passed").rule_id, 921210);
}

/// VM-02: anomaly scores are capturable per paranoia level through
/// the public API, in blocking and DetectionOnly modes alike, so a
/// differential harness can compare scores, not only rule ids.
#[test]
fn vm02_anomaly_scores_capturable_per_paranoia_level() {
    let rules = r#"SecAction "id:900,phase:1,pass,nolog,setvar:tx.critical_anomaly_score=5,setvar:tx.warning_anomaly_score=3,setvar:tx.inbound_anomaly_score_pl2=0,setvar:tx.inbound_anomaly_score_pl3=0,setvar:tx.inbound_anomaly_score_pl4=0"
SecRule ARGS "@contains PL2MARK" "id:942200,phase:2,pass,log,msg:'pl2',setvar:'tx.inbound_anomaly_score_pl2=+%{tx.critical_anomaly_score}'"
SecRule ARGS "@contains PL3MARK" "id:942490,phase:2,pass,log,msg:'pl3',setvar:'tx.inbound_anomaly_score_pl3=+%{tx.critical_anomaly_score}'"
SecRule ARGS "@contains PL4MARK" "id:942432,phase:2,pass,log,msg:'pl4',setvar:'tx.inbound_anomaly_score_pl4=+%{tx.warning_anomaly_score}'"
SecRule TX:INBOUND_ANOMALY_SCORE_PL2 "@ge 5" "id:949110,phase:2,deny,status:403,msg:'blocking evaluation'""#;
    for engine in ["On", "DetectionOnly"] {
        let w = Waf::new(&format!("SecRuleEngine {engine}\nSecRequestBodyAccess On\n{rules}")).unwrap();
        let (it, tx) = post(
            &w,
            "/x",
            "application/x-www-form-urlencoded",
            b"a=PL2MARK&b=PL3MARK&c=PL4MARK",
        );
        assert_eq!(tx.tx_var("inbound_anomaly_score_pl2"), Some(&b"5"[..]), "{engine}");
        assert_eq!(tx.tx_var("inbound_anomaly_score_pl3"), Some(&b"5"[..]), "{engine}");
        assert_eq!(tx.tx_var("inbound_anomaly_score_pl4"), Some(&b"3"[..]), "{engine}");
        let ids: Vec<i64> = tx.matched_rules().iter().map(|m| m.id).collect();
        if engine == "On" {
            assert_eq!(it.expect("blocking evaluation did not fire").rule_id, 949110);
            assert_eq!(ids, vec![942200, 942490, 942432, 949110]);
        } else {
            assert!(it.is_none(), "DetectionOnly blocked: {it:?}");
            assert_eq!(ids, vec![942200, 942490, 942432, 949110]);
        }
    }
    // Benign control: scores stay at their initialized zero.
    let w = waf(rules);
    let (it, tx) = post(&w, "/x", "application/x-www-form-urlencoded", b"a=hello");
    assert!(it.is_none());
    assert_eq!(tx.tx_var("inbound_anomaly_score_pl2"), Some(&b"0"[..]));
}

/// VM-03: a deterministic transform-expansion cap is not a transient
/// overload. The same request will exceed it on every retry, so it
/// must answer 403 (policy), never 503 (retry later). The time
/// budget keeps 503; that distinction is pinned in budget tests.
#[test]
fn vm03_transform_expansion_cap_is_403_not_503() {
    let mut actions = String::from("id:1,phase:1,deny,status:403");
    for _ in 0..20 {
        actions.push_str(",t:hexEncode");
    }
    for extra in ["", "SecRuleEngine DetectionOnly\n"] {
        let rules = format!("{extra}SecRule ARGS \"@rx ^[0-9a-f]+$\" \"{actions}\"");
        let w = if extra.is_empty() {
            waf(&rules)
        } else {
            Waf::new(&format!("SecRequestBodyAccess On\n{rules}")).unwrap()
        };
        let mut tx = w.new_transaction();
        let uri = format!("/?a={}", "A".repeat(1024));
        tx.process_uri(uri.as_bytes(), "GET", "HTTP/1.1");
        tx.add_request_header(b"Host", b"example.com");
        let it = tx.process_request_headers();
        if extra.is_empty() {
            let it = it.expect("expansive chain passed silently");
            assert_eq!(it.status, 403, "deterministic cap must not invite retry: {it:?}");
            assert_eq!(it.rule_id, 0);
            assert!(
                tx.matched_rules()
                    .iter()
                    .any(|m| m.tags.iter().any(|t| t == "corus-transform-cap")),
                "cap match must be distinguishable: {:?}",
                tx.matched_rules()
            );
        } else {
            assert!(it.is_none(), "DetectionOnly blocked on cap: {it:?}");
        }
    }
    // Multimatch path takes the same decision.
    let mut actions = String::from("id:1,phase:1,deny,status:403,multiMatch");
    for _ in 0..20 {
        actions.push_str(",t:hexEncode");
    }
    let w = waf(&format!(
        "CorusTimeBudget 0\nSecRule ARGS \"@rx ^[0-9a-f]+$\" \"{actions}\""
    ));
    let mut tx = w.new_transaction();
    let uri = format!("/?a={}", "A".repeat(1024));
    tx.process_uri(uri.as_bytes(), "GET", "HTTP/1.1");
    tx.add_request_header(b"Host", b"example.com");
    let it = tx.process_request_headers().expect("multimatch cap passed");
    assert_eq!(it.status, 403, "{it:?}");
    // Benign control: an ordinary expansive chain still evaluates.
    let w = waf("SecRule ARGS \"@streq 3631\" \"id:1,phase:1,deny,status:403,t:hexEncode,t:hexEncode\"");
    let mut tx = w.new_transaction();
    tx.process_uri(b"/?a=a", "GET", "HTTP/1.1");
    tx.add_request_header(b"Host", b"example.com");
    assert_eq!(tx.process_request_headers().unwrap().rule_id, 1);
}
