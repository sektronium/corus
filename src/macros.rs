//! Macro expansion templates: `%{TX.anomaly_score}`, `%{MATCHED_VAR}`, `%{rule.id}`.

use crate::variables::VarKind;

#[derive(Clone, Debug)]
pub enum Part {
    Lit(Vec<u8>),
    Var { kind: VarKind, key: Option<Vec<u8>> },
}

#[derive(Clone, Debug, Default)]
pub struct Macro {
    pub parts: Vec<Part>,
    pub raw: String,
}

impl Macro {
    pub fn parse(s: &str) -> Macro {
        let b = s.as_bytes();
        let mut parts = Vec::new();
        let mut lit = Vec::new();
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'%' && b.get(i + 1) == Some(&b'{') {
                if let Some(end) = b[i + 2..].iter().position(|&c| c == b'}') {
                    let inner = &s[i + 2..i + 2 + end];
                    let (name, key) = match inner.find(['.', ':']) {
                        Some(p) => (&inner[..p], Some(inner.as_bytes()[p + 1..].to_vec())),
                        None => (inner, None),
                    };
                    if let Some(kind) = VarKind::from_name(name.trim()) {
                        // Only case-insensitive collections (TX, headers,
                        // persistent vars, RULE) get a lowercased key;
                        // %{ARGS.Password} must stay exact.
                        let key = key.map(|k| {
                            if kind.key_case_insensitive() {
                                k.to_ascii_lowercase()
                            } else {
                                k
                            }
                        });
                        if !lit.is_empty() {
                            parts.push(Part::Lit(std::mem::take(&mut lit)));
                        }
                        parts.push(Part::Var { kind, key });
                        i += 2 + end + 1;
                        continue;
                    }
                }
            }
            lit.push(b[i]);
            i += 1;
        }
        if !lit.is_empty() {
            parts.push(Part::Lit(lit));
        }
        Macro {
            parts,
            raw: s.to_string(),
        }
    }

    pub fn literal(&self) -> Option<&[u8]> {
        match self.parts.as_slice() {
            [] => Some(b""),
            [Part::Lit(l)] => Some(l),
            _ => None,
        }
    }

    /// Whether the template expands variable `kind` (used to decide if
    /// REQUEST_BODY / RESPONSE_BODY must be materialized at all).
    pub fn uses(&self, kind: VarKind) -> bool {
        self.parts
            .iter()
            .any(|p| matches!(p, Part::Var { kind: k, .. } if *k == kind))
    }

    pub fn is_literal(&self) -> bool {
        self.literal().is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parse() {
        let m = Macro::parse("score %{tx.critical_anomaly_score} at %{MATCHED_VAR_NAME}%{bogus}");
        assert_eq!(m.parts.len(), 5);
        assert!(Macro::parse("plain").is_literal());
    }
}
