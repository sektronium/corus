//! Minimal integration example.
use corus::Waf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let waf = Waf::new(
        r#"
        SecRuleEngine On
        SecRequestBodyAccess On
        SecRule REMOTE_ADDR "@ipMatch 203.0.113.0/24" "id:1,phase:1,deny,status:403,msg:'blocked network'"
        SecRule ARGS "@detectSQLi" "id:2,phase:2,deny,status:403,msg:'SQL injection'"
        "#,
    )?;
    let mut tx = waf.new_transaction();
    tx.process_connection("198.51.100.20", 51234, "10.0.0.1", 443);
    tx.process_uri(b"/login", "POST", "HTTP/1.1");
    tx.add_request_header(b"Host", b"app.example.com");
    tx.add_request_header(b"Content-Type", b"application/x-www-form-urlencoded");
    if let Some(it) = tx.process_request_headers() {
        println!("blocked in phase 1: {it:?}");
        return Ok(());
    }
    tx.write_request_body(b"user=admin'--&pass=x");
    match tx.process_request_body() {
        Some(it) => println!("blocked by rule {} with status {}", it.rule_id, it.status),
        None => println!("allowed"),
    }
    tx.process_logging();
    Ok(())
}
