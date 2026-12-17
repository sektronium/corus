//! # CORUS
//!
//! A memory-safe, linear-time Web Application Firewall engine compatible with
//! ModSecurity SecLang and the OWASP Core Rule Set.
//!
//! ```
//! let waf = corus::Waf::new(r#"
//!     SecRuleEngine On
//!     SecRule ARGS "@detectSQLi" "id:1,phase:1,deny,status:403"
//! "#).unwrap();
//! let mut tx = waf.new_transaction();
//! tx.process_uri(b"/login?user=admin'--", "GET", "HTTP/1.1");
//! let it = tx.process_request_headers();
//! assert_eq!(it.unwrap().status, 403);
//! ```
#![forbid(unsafe_code)]

pub mod ahocorasick;
pub mod audit;
pub mod body;
pub mod budget;
pub mod byteset;
mod eval;
pub mod hash;
pub mod macros;
pub mod operators;
pub mod persist;
pub mod proxy;
pub mod regex;
pub mod rule;
pub mod seclang;
pub mod sqli;
pub mod transaction;
pub mod transforms;
pub mod variables;
pub mod waf;
pub mod xss;

pub use transaction::{Interruption, MatchedRule, Transaction};
pub use waf::{Config, Error, ReloadableWaf, Waf, WafBuilder};
