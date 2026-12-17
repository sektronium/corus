//! Minimal, safe XML body processor. It extracts text nodes and attribute values
//! (what CRS inspects through `XML:/*` and `XML://@*`).
//!
//! A DOCTYPE is an anomaly; a DOCTYPE with an internal subset is a parse
//! error (strict): a backend that processes the DTD expands internal
//! entities — and resolves external ones (XXE) — into content the WAF would
//! otherwise inspect only as `&name;`. Internal entity values are still
//! expanded into the extracted text/attributes (bounded, so "billion
//! laughs" cannot amplify), so rules see the payload even in
//! DetectionOnly mode; external entities are never resolved.
//!
//! Well-formedness is checked where a lenient backend and the WAF could
//! disagree: closing tags must match the open element (a depth counter
//! accepts `<a><b></a></b>`), attribute values must be quoted, valueless
//! and duplicate attributes are errors. Offending values are still
//! extracted for inspection.

#[derive(Debug, Default)]
pub struct XmlResult {
    /// Concatenated text content of the document (XPath string-value of /*).
    pub text: Vec<u8>,
    pub attrs: Vec<Vec<u8>>,
    /// Comment contents (`//comment()`), kept out of `text` so `/*`
    /// keeps exact XPath semantics while the content stays inspectable.
    pub comments: Vec<Vec<u8>>,
    /// Processing-instruction contents (`//processing-instruction()`),
    /// excluding the XML declaration. A backend may act on these
    /// (stylesheet, server-side handlers), so they are never dropped
    /// silently.
    pub pis: Vec<Vec<u8>>,
    pub doctype: bool,
    /// The DOCTYPE carried an internal subset `[...]` (entity declarations).
    pub internal_subset: bool,
    pub error: Option<String>,
}

/// Cap on entity expansion of one text/attribute value.
const MAX_EXPANSION: usize = 256 << 10;

fn decode_basic_entities(s: &[u8]) -> Vec<u8> {
    crate::transforms::Transform::HtmlEntityDecode.apply(s).into_owned()
}

/// Expands internal entities (iteratively, bounded) and the predefined /
/// numeric references. Unknown references are left as-is.
fn decode_entities(s: &[u8], entities: &std::collections::HashMap<Vec<u8>, Vec<u8>>) -> Vec<u8> {
    let mut cur = decode_basic_entities(s);
    if entities.is_empty() || !cur.contains(&b'&') {
        return cur;
    }
    for _ in 0..8 {
        let mut out = Vec::with_capacity(cur.len());
        let mut i = 0;
        let mut changed = false;
        while i < cur.len() {
            if cur[i] == b'&' {
                if let Some(semi) = cur[i..].iter().take(64).position(|&b| b == b';') {
                    let name = &cur[i + 1..i + semi];
                    if let Some(val) = entities.get(name) {
                        out.extend_from_slice(val);
                        i += semi + 1;
                        changed = true;
                        if out.len() > MAX_EXPANSION {
                            out.truncate(MAX_EXPANSION);
                            return decode_basic_entities(&out);
                        }
                        continue;
                    }
                }
            }
            out.push(cur[i]);
            i += 1;
        }
        cur = decode_basic_entities(&out);
        if !changed {
            break;
        }
    }
    cur
}

fn is_name_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b':' || b >= 0x80
}
fn is_name_char(b: u8) -> bool {
    is_name_start(b) || b.is_ascii_digit() || b == b'-' || b == b'.'
}

/// Reads a name at `s[i..]`, returning (name, next index).
fn read_name(s: &[u8], mut i: usize) -> (&[u8], usize) {
    let st = i;
    if i < s.len() && is_name_start(s[i]) {
        i += 1;
        while i < s.len() && is_name_char(s[i]) {
            i += 1;
        }
    }
    (&s[st..i], i)
}

fn skip_ws(s: &[u8], mut i: usize) -> usize {
    while i < s.len() && s[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

/// Collects `<!ENTITY name "value">` declarations (internal entities only;
/// SYSTEM/PUBLIC external entities are never resolved) from a DOCTYPE
/// internal subset.
fn collect_entities(subset: &[u8], entities: &mut std::collections::HashMap<Vec<u8>, Vec<u8>>) {
    let mut i = 0;
    while let Some(p) = find(subset, b"<!ENTITY", i) {
        i = p + 8;
        let mut j = skip_ws(subset, i);
        if subset.get(j) == Some(&b'%') {
            continue; // parameter entity: subset error already covers it
        }
        let (name, nj) = read_name(subset, j);
        j = skip_ws(subset, nj);
        if name.is_empty() || subset[j..].starts_with(b"SYSTEM") || subset[j..].starts_with(b"PUBLIC") {
            continue;
        }
        if let Some(&q) = subset.get(j) {
            if q == b'"' || q == b'\'' {
                if let Some(e) = subset[j + 1..].iter().position(|&b| b == q) {
                    if entities.len() < 1024 {
                        entities
                            .entry(name.to_vec())
                            .or_insert_with(|| subset[j + 1..j + 1 + e].to_vec());
                    }
                    i = j + 1 + e;
                }
            }
        }
    }
}

pub fn parse(data: &[u8], max_depth: usize) -> XmlResult {
    let mut r = XmlResult::default();
    let n = data.len();
    let mut i = 0;
    // A UTF-8 BOM is legal before the declaration/root and is skipped;
    // a UTF-16 BOM means the backend transcodes a body inspected here
    // as raw bytes -- an error, never a silent pass.
    if data.starts_with(b"\xef\xbb\xbf") {
        i = 3;
    } else if data.starts_with(b"\xff\xfe") || data.starts_with(b"\xfe\xff") {
        r.error = Some("XML: UTF-16 byte order mark".into());
        return r;
    }
    let decl_start = i;
    let mut stack: Vec<Vec<u8>> = Vec::new();
    let mut seen_root = false;
    let mut entities: std::collections::HashMap<Vec<u8>, Vec<u8>> = std::collections::HashMap::new();
    // Global extracted-bytes budget: per-value expansion caps alone let
    // many small chunks each expand to the cap (entity amplification).
    let extract_cap = data.len().saturating_mul(4).saturating_add(1 << 20);
    let mut extracted = 0usize;
    let mut loops = 0u32;
    let set_error = |r: &mut XmlResult, msg: &str| {
        if r.error.is_none() {
            r.error = Some(msg.to_string());
        }
    };
    while i < n {
        loops += 1;
        if loops % 1024 == 0 && crate::budget::expired() {
            set_error(&mut r, "XML: time budget exhausted");
            break;
        }
        if extracted >= extract_cap {
            set_error(&mut r, "XML: entity expansion budget exceeded");
            break;
        }
        if data[i] != b'<' {
            let st = i;
            while i < n && data[i] != b'<' {
                i += 1;
            }
            let t = &data[st..i];
            if stack.is_empty() && t.iter().any(|b| !b.is_ascii_whitespace()) {
                set_error(&mut r, "XML: text outside the root element");
            }
            if !stack.is_empty() {
                // XML line-ending normalization before entity decoding, so
                // a literal CRLF becomes LF but &#13; stays CR.
                let norm = normalize_eol(t);
                let mut decoded = decode_entities(&norm, &entities);
                let room = extract_cap.saturating_sub(extracted);
                if decoded.len() > room {
                    decoded.truncate(room);
                    set_error(&mut r, "XML: entity expansion budget exceeded");
                }
                extracted += decoded.len();
                r.text.extend_from_slice(&decoded);
            }
            continue;
        }
        let rest = &data[i..];
        if rest.starts_with(b"<!--") {
            match find(data, b"-->", i + 4) {
                Some(e) => {
                    let content = &data[i + 4..e];
                    // `--` inside a comment (or a trailing `-`) is not
                    // well-formed XML: lenient backends and strict ones
                    // disagree about where the comment ends, which is
                    // exactly how markup gets hidden from one of them.
                    if content.windows(2).any(|w| w == b"--") || content.ends_with(b"-") {
                        set_error(&mut r, "XML: malformed comment");
                    }
                    let room = extract_cap.saturating_sub(extracted);
                    let keep = content.len().min(room);
                    if keep < content.len() {
                        set_error(&mut r, "XML: entity expansion budget exceeded");
                    }
                    extracted += keep;
                    r.comments.push(normalize_eol(&content[..keep]));
                    i = e + 3;
                }
                None => {
                    set_error(&mut r, "XML: unterminated comment");
                    break;
                }
            }
            continue;
        }
        if rest.starts_with(b"<![CDATA[") {
            match find(data, b"]]>", i + 9) {
                Some(e) => {
                    if stack.is_empty() {
                        set_error(&mut r, "XML: CDATA outside the root element");
                    }
                    let mut norm = normalize_eol(&data[i + 9..e]);
                    let room = extract_cap.saturating_sub(extracted);
                    if norm.len() > room {
                        norm.truncate(room);
                        set_error(&mut r, "XML: entity expansion budget exceeded");
                    }
                    extracted += norm.len();
                    r.text.extend_from_slice(&norm);
                    i = e + 3;
                }
                None => {
                    set_error(&mut r, "XML: unterminated CDATA");
                    break;
                }
            }
            continue;
        }
        if rest.starts_with(b"<!") {
            r.doctype = true;
            if !rest.starts_with(b"<!DOCTYPE") {
                set_error(&mut r, "XML: invalid markup declaration");
            }
            // Skip the declaration, tracking quotes and an internal subset.
            let mut j = i + 2;
            let mut quote = 0u8;
            let mut subset: Option<(usize, usize)> = None;
            let mut bracket = 0i32;
            while j < n {
                let c = data[j];
                if quote != 0 {
                    if c == quote {
                        quote = 0;
                    }
                } else if c == b'"' || c == b'\'' {
                    quote = c;
                } else if c == b'[' {
                    if bracket == 0 {
                        subset = Some((j + 1, n));
                    }
                    bracket += 1;
                } else if c == b']' {
                    bracket -= 1;
                    if bracket == 0 {
                        if let Some((st, _)) = subset {
                            subset = Some((st, j));
                        }
                    }
                } else if c == b'>' && bracket <= 0 {
                    break;
                }
                j += 1;
            }
            {
                // External DTD (SYSTEM/PUBLIC outside the subset): a backend
                // may fetch it and expand entities the WAF never saw.
                let decl = &data[i..j.min(n)];
                let head = match decl.iter().position(|&b| b == b'[') {
                    Some(p) => &decl[..p],
                    None => decl,
                };
                if head.windows(6).any(|w| w == b"SYSTEM") || head.windows(6).any(|w| w == b"PUBLIC") {
                    r.doctype = true;
                    set_error(&mut r, "XML: external DTD");
                }
            }
            if let Some((st, en)) = subset {
                r.internal_subset = true;
                // A backend expanding this subset sees content the WAF
                // cannot verify (internal entities, XXE): strict error,
                // with internal values still exposed via decode_entities.
                set_error(&mut r, "XML: DOCTYPE internal subset");
                collect_entities(&data[st..en.min(n)], &mut entities);
            }
            i = (j + 1).min(n);
            continue;
        }
        if rest.starts_with(b"<?") {
            match find(data, b"?>", i + 2) {
                Some(e) => {
                    let pi = &data[i..e];
                    let content = &data[i + 2..e];
                    let (target, after) = read_name(content, 0);
                    let target_lc = target.to_ascii_lowercase();
                    if target.is_empty() || (!content[after..].is_empty() && !content[after].is_ascii_whitespace()) {
                        set_error(&mut r, "XML: malformed processing instruction");
                    } else if target == b"xml" {
                        // The XML declaration: only at the very start,
                        // with a version. Anywhere else a strict backend
                        // rejects what a lenient one might honour.
                        if i != decl_start || !content[after..].windows(7).any(|w| w.eq_ignore_ascii_case(b"version")) {
                            set_error(&mut r, "XML: misplaced or malformed XML declaration");
                        }
                        // <?xml encoding="utf-16"?>: the backend
                        // transcodes a body the WAF inspected as raw bytes.
                        if let Some(p) = pi.windows(8).position(|w| w.eq_ignore_ascii_case(b"encoding")) {
                            let v = &pi[p + 8..];
                            let v: Vec<u8> = v
                                .iter()
                                .copied()
                                .filter(|b| b.is_ascii_alphanumeric() || *b == b'-')
                                .map(|b| b.to_ascii_lowercase())
                                .collect();
                            // v starts with the encoding label (quotes/= stripped)
                            if super::dangerous_charset(&v) {
                                set_error(&mut r, "XML: dangerous declared encoding");
                            }
                        }
                    } else if target_lc.starts_with(b"xml")
                        && target_lc != b"xml-stylesheet"
                        && target_lc != b"xml-model"
                    {
                        // PI targets beginning with "xml" are reserved
                        // (<?XML ...?> is not a declaration a backend
                        // may quietly treat as one).
                        set_error(&mut r, "XML: reserved processing instruction target");
                    } else {
                        let room = extract_cap.saturating_sub(extracted);
                        let keep = content.len().min(room);
                        if keep < content.len() {
                            set_error(&mut r, "XML: entity expansion budget exceeded");
                        }
                        extracted += keep;
                        r.pis.push(normalize_eol(&content[..keep]));
                    }
                    i = e + 2;
                }
                None => {
                    set_error(&mut r, "XML: unterminated processing instruction");
                    break;
                }
            }
            continue;
        }
        // Element tag: find '>' outside quotes.
        let mut j = i + 1;
        let mut quote = 0u8;
        while j < n {
            let c = data[j];
            if quote != 0 {
                if c == quote {
                    quote = 0;
                }
            } else if c == b'"' || c == b'\'' {
                quote = c;
            } else if c == b'>' {
                break;
            } else if c == b'<' {
                set_error(&mut r, "XML: '<' inside a tag");
            }
            j += 1;
        }
        if j >= n {
            set_error(&mut r, "XML: unterminated tag");
            break;
        }
        let inner = &data[i + 1..j];
        i = j + 1;
        if let Some(close) = inner.strip_prefix(b"/") {
            let (name, after) = read_name(close, 0);
            if name.is_empty() || !close[after..].iter().all(|b| b.is_ascii_whitespace()) {
                set_error(&mut r, "XML: malformed closing tag");
            }
            match stack.iter().rposition(|t| t == name) {
                Some(p) if p + 1 == stack.len() => {
                    stack.pop();
                }
                Some(p) => {
                    set_error(&mut r, "XML: mismatched closing tag");
                    stack.truncate(p);
                }
                None => set_error(&mut r, "XML: unbalanced closing tag"),
            }
            continue;
        }
        // Open or self-closing tag: name, then quoted attributes only.
        let (name, mut k) = read_name(inner, 0);
        if name.is_empty() {
            set_error(&mut r, "XML: malformed tag");
            continue;
        }
        let name = name.to_vec();
        let mut self_closing = false;
        let mut seen_attrs: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
        loop {
            let before_ws = k;
            k = skip_ws(inner, k);
            if k >= inner.len() {
                break;
            }
            if inner[k] == b'/' {
                if k + 1 == inner.len() {
                    self_closing = true;
                    break;
                }
                set_error(&mut r, "XML: malformed tag");
                k += 1;
                continue;
            }
            if k == before_ws {
                set_error(&mut r, "XML: attributes must be whitespace-separated");
            }
            let (aname, ak) = read_name(inner, k);
            if aname.is_empty() {
                set_error(&mut r, "XML: malformed attribute");
                break;
            }
            if !seen_attrs.insert(aname.to_vec()) {
                set_error(&mut r, "XML: duplicate attribute");
            }
            k = skip_ws(inner, ak);
            if inner.get(k) != Some(&b'=') {
                // Valueless attribute: HTML, not XML; backends disagree.
                set_error(&mut r, "XML: attribute without value");
                continue;
            }
            k = skip_ws(inner, k + 1);
            match inner.get(k) {
                Some(&q) if q == b'"' || q == b'\'' => {
                    let st = k + 1;
                    match inner[st..].iter().position(|&b| b == q) {
                        Some(e) => {
                            let v = &inner[st..st + e];
                            if v.contains(&b'<') {
                                set_error(&mut r, "XML: '<' in attribute value");
                            }
                            let mut decoded = decode_entities(&normalize_attr(v), &entities);
                            let room = extract_cap.saturating_sub(extracted);
                            if decoded.len() > room {
                                decoded.truncate(room);
                                set_error(&mut r, "XML: entity expansion budget exceeded");
                            }
                            extracted += decoded.len();
                            r.attrs.push(decoded);
                            k = st + e + 1;
                        }
                        None => {
                            set_error(&mut r, "XML: unterminated attribute value");
                            k = inner.len();
                        }
                    }
                }
                _ => {
                    // Unquoted value: extract it for inspection, but error.
                    set_error(&mut r, "XML: unquoted attribute value");
                    let st = k;
                    while k < inner.len() && !inner[k].is_ascii_whitespace() && inner[k] != b'/' {
                        k += 1;
                    }
                    let mut decoded = decode_entities(&normalize_attr(&inner[st..k]), &entities);
                    let room = extract_cap.saturating_sub(extracted);
                    if decoded.len() > room {
                        decoded.truncate(room);
                        set_error(&mut r, "XML: entity expansion budget exceeded");
                    }
                    extracted += decoded.len();
                    r.attrs.push(decoded);
                }
            }
        }
        if stack.is_empty() {
            if seen_root {
                set_error(&mut r, "XML: multiple root elements");
            }
            seen_root = true;
        }
        if !self_closing {
            stack.push(name);
            if stack.len() > max_depth {
                r.error = Some(format!("XML: nesting deeper than {max_depth}"));
                break;
            }
        }
    }
    if r.error.is_none() && (!stack.is_empty() || !seen_root) {
        r.error = Some("XML: unbalanced or empty document".into());
    }
    r
}

/// XML 2.11 line-ending normalization: CRLF and CR become LF.
fn normalize_eol(s: &[u8]) -> Vec<u8> {
    if !s.contains(&b'\r') {
        return s.to_vec();
    }
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'\r' {
            out.push(b'\n');
            i += if s.get(i + 1) == Some(&b'\n') { 2 } else { 1 };
        } else {
            out.push(s[i]);
            i += 1;
        }
    }
    out
}

/// XML 3.3.3 attribute-value normalization: literal tab/newline/CR
/// become space (character references are decoded afterwards and keep
/// their value, so &#9; stays a tab).
fn normalize_attr(s: &[u8]) -> Vec<u8> {
    let eol = normalize_eol(s);
    eol.iter()
        .map(|&b| if matches!(b, b'\t' | b'\n') { b' ' } else { b })
        .collect()
}

fn find(h: &[u8], n: &[u8], from: usize) -> Option<usize> {
    if from >= h.len() {
        return None;
    }
    h[from..].windows(n.len()).position(|w| w == n).map(|p| p + from)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn extracts_text_and_attrs_without_entities() {
        let r = parse(b"<?xml version=\"1.0\"?><!DOCTYPE x [<!ENTITY e SYSTEM \"file:///etc/passwd\">]><a id=\"1' or 1=1\"><b>hi &lt;script&gt;</b><![CDATA[raw]]>&e;</a>", 32);
        assert!(r.doctype && r.internal_subset);
        // internal subset is a strict error; the external entity is not expanded
        assert!(r.error.is_some(), "{:?}", r.error);
        assert_eq!(r.attrs, vec![b"1' or 1=1".to_vec()]);
        assert_eq!(r.text, b"hi <script>raw&e;");
        // internal subset: strict error, and the entity value is exposed
        let r = parse(b"<!DOCTYPE r [<!ENTITY x \"<script>\">]><r a=\"&x;\">&x;</r>", 32);
        assert!(r.doctype && r.error.is_some(), "{:?}", r.error);
        assert_eq!(r.text, b"<script>");
        assert_eq!(r.attrs, vec![b"<script>".to_vec()]);
        // mismatched (but depth-balanced) tags and unquoted attributes
        assert!(parse(b"<a><b></a></b>", 32).error.is_some());
        let r = parse(b"<a id=evil>x</a>", 32);
        assert!(r.error.is_some());
        assert_eq!(r.attrs, vec![b"evil".to_vec()]);
        assert!(parse(b"<a disabled>x</a>", 32).error.is_some());
        assert!(parse(b"<a id=\"1\" id=\"2\">x</a>", 32).error.is_some());
        assert!(parse(b"<ns:a ns:id=\"1\">x</ns:a>", 32).error.is_none());
        assert!(parse(b"<a><b></a>", 32).error.is_some());
        // plain DOCTYPE without a subset: anomaly only, no error
        let r = parse(b"<!DOCTYPE r><r>ok</r>", 32);
        assert!(r.doctype && !r.internal_subset && r.error.is_none());
        // nested entities expand but stay bounded
        let r = parse(
            b"<!DOCTYPE r [<!ENTITY a \"0123456789\"><!ENTITY b \"&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;\">]><r>&b;</r>",
            32,
        );
        assert_eq!(r.text.len(), 100);
    }
}
