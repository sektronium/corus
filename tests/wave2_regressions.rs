//! Wave 2 regression tests: lazy TIME*/UNIQUE_ID/port/default scalars,
//! lazy audit_parts ctl mutation, TLS transaction recycling isolation,
//! and concurrent unique transaction ID generation.
use corus::Waf;
use std::collections::HashSet;
use std::sync::Arc;

#[test]
fn lazy_scalars_time_unique_id_ports_and_defaults_work_in_api_and_rules() {
    let conf = r#"
SecRuleEngine On
SecWebAppId "corus-test-app"
SecRule UNIQUE_ID "!@rx ^[0-9a-f]{24}$" "id:1,phase:1,deny,status:400"
SecRule TIME_EPOCH "!@rx ^\d{10,}$" "id:2,phase:1,deny,status:400"
SecRule TIME_YEAR "!@rx ^\d{4}$" "id:3,phase:1,deny,status:400"
SecRule TIME_MON "!@rx ^(?:0[1-9]|1[0-2])$" "id:4,phase:1,deny,status:400"
SecRule TIME_DAY "!@rx ^(?:0[1-9]|[12]\d|3[01])$" "id:5,phase:1,deny,status:400"
SecRule TIME "!@rx ^\d{2}:\d{2}:\d{2}$" "id:6,phase:1,deny,status:400"
SecRule REMOTE_PORT "!@streq 54321" "id:7,phase:1,deny,status:400"
SecRule SERVER_PORT "!@streq 8443" "id:8,phase:1,deny,status:400"
SecRule WEBAPPID "!@streq corus-test-app" "id:9,phase:1,deny,status:400"
SecRule REQBODY_ERROR "!@streq 0" "id:10,phase:1,deny,status:400"
SecRule REQUEST_METHOD "@streq GET" "id:11,phase:1,pass,ctl:auditLogParts=-J"
"#;
    let waf = Waf::new(conf).unwrap();
    let mut tx = waf.new_transaction();
    tx.process_connection("10.0.0.1", 54321, "10.0.0.2", 8443);
    tx.process_uri(b"/hello", "GET", "HTTP/1.1");
    tx.add_request_header(b"Host", b"example.com");
    assert!(
        tx.process_request_headers().is_none(),
        "matched: {:?}",
        tx.matched_rules()
    );
    tx.process_logging();

    assert_eq!(tx.id().len(), 24);
    assert_eq!(tx.variable("UNIQUE_ID"), Some(tx.id().as_bytes()));
    assert_eq!(tx.variable("REMOTE_PORT"), Some(b"54321".as_slice()));
    assert_eq!(tx.variable("SERVER_PORT"), Some(b"8443".as_slice()));
    assert_eq!(tx.variable("WEBAPPID"), Some(b"corus-test-app".as_slice()));
    assert_eq!(tx.variable("REQBODY_ERROR"), Some(b"0".as_slice()));
    assert_eq!(tx.variable("QUERY_STRING"), Some(b"".as_slice()));
    assert!(tx.variable("TIME_EPOCH").is_some());
    assert!(tx
        .variable("TIME_WDAY")
        .is_some_and(|w| w.len() == 1 && (b'0'..=b'6').contains(&w[0])));
    let audit = tx.audit_json();
    assert!(audit.contains(tx.id()), "audit missing tx id: {audit}");
}

#[test]
fn recycled_transactions_never_leak_state_between_requests() {
    let waf = Waf::new("SecRuleEngine On\nSecRule ARGS:secret \"@streq leak\" \"id:100,phase:2,deny\"").unwrap();
    {
        let mut tx1 = waf.new_transaction();
        tx1.process_connection("1.2.3.4", 1111, "5.6.7.8", 80);
        tx1.process_uri(b"/a?secret=leak", "POST", "HTTP/1.1");
        tx1.add_request_header(b"Host", b"a.example");
        tx1.add_request_header(b"X-Prev", b"dirty");
        assert!(tx1.process_request_headers().is_none());
        assert!(tx1.process_request_body().is_some());
        tx1.process_logging();
    }
    let mut tx2 = waf.new_transaction();
    tx2.process_connection("9.9.9.9", 0, "8.8.8.8", 443);
    tx2.process_uri(b"/clean", "GET", "HTTP/1.1");
    tx2.add_request_header(b"Host", b"b.example");
    assert!(tx2.process_request_headers().is_none());
    assert!(tx2.process_request_body().is_none());
    assert_eq!(tx2.variable("REMOTE_PORT"), Some(b"0".as_slice()));
    assert_eq!(tx2.variable("QUERY_STRING"), Some(b"".as_slice()));
    assert!(tx2.collection("REQUEST_HEADERS").iter().all(|(k, _)| k != b"x-prev"));
}

#[test]
fn concurrent_tx_ids_are_unique() {
    let waf = Arc::new(Waf::new("SecRuleEngine On").unwrap());
    let hs: Vec<_> = (0..8)
        .map(|_| {
            let w = waf.clone();
            std::thread::spawn(move || {
                (0..1000)
                    .map(|_| w.new_transaction().id().to_string())
                    .collect::<Vec<_>>()
            })
        })
        .collect();
    let mut seen = HashSet::with_capacity(8000);
    for h in hs {
        for id in h.join().unwrap() {
            assert_eq!(id.len(), 24);
            assert!(seen.insert(id), "duplicate tx id");
        }
    }
    assert_eq!(seen.len(), 8000);
}
