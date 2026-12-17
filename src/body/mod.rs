//! Request parsing primitives: request-target, cookies, urlencoded data and media types.
//! Every parser here is total (never fails, never panics) and reports anomalies
//! instead of silently dropping data, so the WAF never sees less than the backend.

pub mod json;
pub mod multipart;
pub mod xml;

use crate::transforms::url_decode_bytes;

pub type Pairs = Vec<(Vec<u8>, Vec<u8>)>;

/// RFC 9110 token (header names, methods).
pub fn is_token(b: &[u8]) -> bool {
    !b.is_empty()
        && b.iter().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(
                    c,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// Charsets that some backends decode while a WAF inspects the raw bytes:
/// UTF-7, UTF-16/32, UCS-2/4 and the EBCDIC families (the IBM037-style bypass).
/// The label is canonicalized first (case and every separator dropped), so
/// aliases a backend may resolve — `x-utf-16le`, `utf_16`, `utf.16`, `x-utf7`,
/// `unicode`, `csunicode`, `iso-10646-ucs-2`, `x-unicode-2-0-utf-7` — cannot
/// slip past a prefix list. Matching is by containment of the family name in
/// the canonical label; a false positive only strict-blocks an exotic label.
pub fn dangerous_charset(cs: &[u8]) -> bool {
    let c: Vec<u8> = cs
        .iter()
        .filter(|b| b.is_ascii_alphanumeric())
        .map(|b| b.to_ascii_lowercase())
        .collect();
    let has = |p: &[u8]| c.windows(p.len()).any(|w| w == p);
    if has(b"utf7")
        || has(b"utf16")
        || has(b"utf32")
        || has(b"ucs2")
        || has(b"ucs4")
        || has(b"ebcdic")
        || c == b"unicode"
        || c.starts_with(b"unicodefeff")
        || c.starts_with(b"unicodefffe")
        || c.starts_with(b"csunicode")
        || c.starts_with(b"ibm")
        || c.starts_with(b"csibm")
        || c.starts_with(b"cpis")
    {
        return true;
    }
    // EBCDIC code pages written as cpNNN / ccsidNNN.
    const EBCDIC: &[u32] = &[
        37, 273, 277, 278, 280, 284, 285, 290, 297, 420, 423, 424, 500, 838, 870, 871, 875, 880, 905, 924, 1025, 1026,
        1047, 1097, 1112, 1122, 1123, 1140, 1141, 1142, 1143, 1144, 1145, 1146, 1147, 1148, 1149,
    ];
    if let Some(num) = c.strip_prefix(b"cp").or_else(|| c.strip_prefix(b"ccsid")) {
        if let Some(n) = std::str::from_utf8(num).ok().and_then(|d| d.parse::<u32>().ok()) {
            return EBCDIC.contains(&n);
        }
    }
    false
}

/// A parameter name that carries a charset: `charset`, the RFC 5987
/// `charset*` ext-value form, or an RFC 2231 continuation `charset*0[*]`.
pub fn charset_param(name: &[u8]) -> bool {
    name == b"charset" || name.starts_with(b"charset*")
}

/// True if ANY charset parameter in the list is dangerous — a safe first
/// value must not hide a later one, and `charset*` counts both as the
/// encoding named before the quotes and as the value it decodes to
/// (`charset*=utf-16''x` and `charset*=utf-8''utf-16` are both UTF-16).
/// Continuation fragments are also checked joined, so splitting the label
/// across `charset*0`/`charset*1` does not hide it.
pub fn any_dangerous_charset(params: &Pairs) -> bool {
    let mut joined: Vec<u8> = Vec::new();
    for (k, v) in params {
        if !charset_param(k) {
            continue;
        }
        if dangerous_charset(v) {
            return true;
        }
        if k.starts_with(b"charset*") {
            // ext-value: charset'lang'pct-encoded
            let mut it = v.splitn(3, |&b| b == b'\'');
            let first = it.next().unwrap_or(b"");
            let decoded = match (it.next(), it.next()) {
                (Some(_), Some(enc)) => url_decode_bytes(enc, false, false),
                _ => v.clone(),
            };
            if dangerous_charset(first) || dangerous_charset(&decoded) {
                return true;
            }
            joined.extend_from_slice(&decoded);
        }
    }
    !joined.is_empty() && dangerous_charset(&joined)
}

/// Path segments that a Java servlet container (Tomcat/Jetty/Spring) folds into
/// `.` / `..` after stripping `;params`: `/..;/admin`, `/.;/x`, `/foo;x=y/../`.
pub fn path_parameter_traversal(path: &[u8]) -> bool {
    let segs: Vec<&[u8]> = path.split(|&b| b == b'/' || b == b'\\').collect();
    segs.iter().enumerate().any(|(i, seg)| {
        seg.contains(&b';') && {
            let base = &seg[..seg.iter().position(|&b| b == b';').unwrap_or(seg.len())];
            // `/..;/`, `/.;/`; an empty base is only a trick when more path
            // follows (`/;x/admin`), not for `/;jsessionid=...` at the end.
            base == b".." || base == b"." || (base.is_empty() && i + 1 < segs.len())
        }
    })
}

#[derive(Debug, Default, Clone)]
pub struct Target {
    pub path: Vec<u8>,
    pub query: Vec<u8>,
    pub has_query: bool,
    /// Raw control bytes or whitespace in the request-target.
    pub control_chars: bool,
    /// A '#' in the request-target (never sent by browsers; kept inside the data, not dropped).
    pub fragment: bool,
    pub absolute_form: bool,
}

/// Splits an HTTP request-target (RFC 9112 §3.2). Never fails: on malformed input
/// the query is still split at the first '?', so QUERY_STRING / ARGS_GET are always
/// populated, and a target starting with '/' is
/// always a path, even "//host/x".
pub fn parse_target(raw: &[u8]) -> Target {
    let mut t = Target {
        control_chars: raw.iter().any(|&b| b < 0x21 || b == 0x7f),
        fragment: raw.contains(&b'#'),
        ..Default::default()
    };
    let mut rest: &[u8] = raw;
    if !raw.starts_with(b"/") {
        let lower = raw.iter().take(8).map(|b| b.to_ascii_lowercase()).collect::<Vec<_>>();
        if lower.starts_with(b"http://") || lower.starts_with(b"https://") {
            t.absolute_form = true;
            let after = &raw[raw.iter().position(|&b| b == b':').unwrap_or(0) + 3..];
            let end = after
                .iter()
                .position(|&b| b == b'/' || b == b'?')
                .unwrap_or(after.len());
            rest = &after[end..];
        }
    }
    match rest.iter().position(|&b| b == b'?') {
        Some(q) => {
            t.path = rest[..q].to_vec();
            t.query = rest[q + 1..].to_vec();
            t.has_query = true;
        }
        None => t.path = rest.to_vec(),
    }
    t
}

/// Basename of a path (after the last '/' or '\\').
pub fn basename(path: &[u8]) -> Vec<u8> {
    match path.iter().rposition(|&b| b == b'/' || b == b'\\') {
        Some(p) => path[p + 1..].to_vec(),
        None => path.to_vec(),
    }
}

pub struct UrlencodedResult {
    pub invalid_encoding: bool,
    pub limit_reached: bool,
}

/// Parses `a=1&b=2`. Arguments beyond `limit` are not silently dropped: the
/// caller is told (`limit_reached`) and CORUS fails closed by default.
pub fn parse_urlencoded(data: &[u8], limit: usize, out: &mut Pairs) -> UrlencodedResult {
    let mut r = UrlencodedResult {
        invalid_encoding: false,
        limit_reached: false,
    };
    let mut n = 0u32;
    for pair in data.split(|&b| b == b'&') {
        n += 1;
        if n % 1024 == 0 && crate::budget::expired() {
            r.limit_reached = true;
            break;
        }
        if pair.is_empty() {
            continue;
        }
        if out.len() >= limit {
            r.limit_reached = true;
            break;
        }
        let (k, v) = match pair.iter().position(|&b| b == b'=') {
            Some(p) => (&pair[..p], &pair[p + 1..]),
            None => (pair, &b""[..]),
        };
        if has_invalid_pct(k) || has_invalid_pct(v) {
            r.invalid_encoding = true;
        }
        out.push((url_decode_bytes(k, true, false), url_decode_bytes(v, true, false)));
    }
    r
}

fn has_invalid_pct(s: &[u8]) -> bool {
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'%' {
            if !s.get(i + 1).is_some_and(|c| c.is_ascii_hexdigit())
                || !s.get(i + 2).is_some_and(|c| c.is_ascii_hexdigit())
            {
                return true;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    false
}

/// Parses a Cookie header. Names and values are trimmed of whitespace and
/// control characters the way lenient backends do, so the WAF and the
/// application agree on cookie names.
/// Returns true if control characters were present (anomaly).
pub fn parse_cookies(header: &[u8], out: &mut Pairs) -> bool {
    let mut ctl = false;
    let trim = |s: &[u8]| -> (Vec<u8>, bool) {
        let is_t = |b: &u8| *b <= 0x20 || *b == 0x7f;
        let had = s.iter().any(|b| (*b < 0x20 && *b != b'\t') || *b == 0x7f);
        let st = s.iter().position(|b| !is_t(b)).unwrap_or(s.len());
        let en = s.iter().rposition(|b| !is_t(b)).map_or(st, |p| p + 1);
        (s[st..en.max(st)].to_vec(), had)
    };
    // Split on ';' outside double quotes: a quoted cookie value may
    // contain ';' and backends that honor quoting see one cookie.
    let mut items: Vec<&[u8]> = Vec::new();
    let (mut start, mut in_q) = (0usize, false);
    for i in 0..header.len() {
        match header[i] {
            b'"' => in_q = !in_q,
            b';' if !in_q => {
                items.push(&header[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    items.push(&header[start..]);
    for item in items {
        if item.iter().all(|&b| b <= 0x20) {
            continue;
        }
        let (k, v) = match item.iter().position(|&b| b == b'=') {
            Some(p) => (&item[..p], &item[p + 1..]),
            None => (item, &b""[..]),
        };
        let (k, c1) = trim(k);
        let (v, c2) = trim(v);
        ctl |= c1 || c2;
        if k.is_empty() && v.is_empty() {
            continue;
        }
        out.push((k, v));
    }
    ctl
}

/// Returns (lowercase media type, params with lowercase names).
pub fn media_type(ct: &[u8]) -> (Vec<u8>, Pairs) {
    let mut parts = split_params(ct);
    let mt = if parts.is_empty() { Vec::new() } else { parts.remove(0) };
    // Go's mime.ParseMediaType (strings.TrimSpace) and other backends strip
    // Unicode whitespace around the type: so must the WAF, or a leading NBSP
    // hides the body from its processor.
    let mt: Vec<u8> = trim_unicode_space(&mt)
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace() && *b >= 0x20 && *b != 0x7f)
        .collect::<Vec<u8>>()
        .to_ascii_lowercase();
    let mut params = Vec::new();
    for p in parts {
        let p = trim_ws(&p);
        if let Some(eq) = p.iter().position(|&b| b == b'=') {
            let name = trim_ws(&p[..eq]).to_ascii_lowercase();
            let mut val = trim_ws(&p[eq + 1..]).to_vec();
            if val.len() >= 2 && val[0] == b'"' && val[val.len() - 1] == b'"' {
                val = unquote(&val[1..val.len() - 1]);
            }
            params.push((name, val));
        }
    }
    (mt, params)
}

/// Splits on ';' outside double quotes.
pub fn split_params(s: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut cur = Vec::new();
    let mut inq = false;
    let mut i = 0;
    while i < s.len() {
        let c = s[i];
        if inq && c == b'\\' && i + 1 < s.len() {
            cur.push(c);
            cur.push(s[i + 1]);
            i += 2;
            continue;
        }
        if c == b'"' {
            inq = !inq;
        }
        if c == b';' && !inq {
            out.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
        i += 1;
    }
    out.push(cur);
    out
}

/// Length of a Unicode White_Space character (UTF-8, or a Latin-1 NEL/NBSP
/// byte) starting at `s[0]`, if any.
fn unicode_space_len(s: &[u8]) -> Option<usize> {
    match s {
        [b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c, ..] => Some(1),
        [0xc2, 0x85 | 0xa0, ..] => Some(2),
        [0xe1, 0x9a, 0x80, ..] => Some(3),                // U+1680
        [0xe2, 0x80, 0x80..=0x8a | 0xa8 | 0xa9 | 0xaf, ..] // U+2000-200A, 2028, 2029, 202F
        | [0xe2, 0x81, 0x9f, ..]                          // U+205F
        | [0xe3, 0x80, 0x80, ..] => Some(3),              // U+3000
        [0x85 | 0xa0, ..] => Some(1),                     // Latin-1 NEL / NBSP
        _ => None,
    }
}

/// Trims ASCII and Unicode whitespace (as `strings.TrimSpace` would) from both ends.
pub fn trim_unicode_space(mut s: &[u8]) -> &[u8] {
    while let Some(n) = unicode_space_len(s) {
        s = &s[n..];
    }
    loop {
        let cut = (1..=3.min(s.len()))
            .rev()
            .find(|&n| unicode_space_len(&s[s.len() - n..]) == Some(n));
        match cut {
            Some(n) => s = &s[..s.len() - n],
            None => return s,
        }
    }
}

/// A media type that is not made of token characters around '/' (after
/// HTTP OWS trimming): parsers disagree about it, so it is an anomaly.
pub fn suspicious_media_type(ct: &[u8]) -> bool {
    let parts = split_params(ct);
    let raw = parts.first().map_or(&b""[..], |p| trim_ws(p));
    !raw.iter().all(|&c| c == b'/' || is_token(&[c]))
}

pub fn trim_ws(s: &[u8]) -> &[u8] {
    let st = s.iter().position(|b| !b.is_ascii_whitespace()).unwrap_or(s.len());
    let en = s.iter().rposition(|b| !b.is_ascii_whitespace()).map_or(st, |p| p + 1);
    &s[st..en.max(st)]
}

pub fn unquote(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'\\' && i + 1 < s.len() && matches!(s[i + 1], b'"' | b'\\') {
            // Only \" and \\ are escapes; other backslashes are data
            // (multipart filenames like 1.j\s\p or ..\file must survive).
            out.push(s[i + 1]);
            i += 2;
        } else {
            out.push(s[i]);
            i += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn targets() {
        let t = parse_target(b"//uploads/shell.php?x=1");
        assert_eq!(t.path, b"//uploads/shell.php");
        assert_eq!(t.query, b"x=1");
        let t = parse_target(b"/search?q=ATTACK\rhdr: x");
        assert!(t.control_chars);
        assert_eq!(t.query, b"q=ATTACK\rhdr: x");
        let t = parse_target(b"http://h.example/a/b?c=d");
        assert_eq!(t.path, b"/a/b");
        assert!(t.absolute_form);
        let t = parse_target(b"/a#frag?x='or 1=1");
        assert!(t.fragment);
        assert_eq!(t.query, b"x='or 1=1");
    }
    #[test]
    fn dangerous_charset_aliases() {
        for cs in [
            &b"x-utf-16le"[..],
            b"utf_16",
            b"utf_7",
            b"x-utf7",
            b"unicode",
            b"iso-10646-ucs-2",
            b"X-UTF-32BE",
            b"utf.16",
            b"csunicode",
            b"unicodeFEFF",
            b"x-unicode-2-0-utf-7",
            b"iso-10646-ucs-4",
            b"ucs_4",
            b"x-ebcdic-cp-us",
            b"cp-37",
            b"ccsid_1047",
        ] {
            assert!(dangerous_charset(cs), "{:?}", String::from_utf8_lossy(cs));
        }
        for cs in [
            &b"utf-8"[..],
            b"x-utf-8",
            b"iso-8859-1",
            b"windows-1252",
            b"cp866",
            b"utf8",
            b"ascii",
        ] {
            assert!(!dangerous_charset(cs), "{:?}", String::from_utf8_lossy(cs));
        }
    }
    #[test]
    fn cookies() {
        let mut v = Vec::new();
        let ctl = parse_cookies(b"a\x01=1; b=2 ;c; =x;  ", &mut v);
        assert!(ctl);
        assert_eq!(v[0], (b"a".to_vec(), b"1".to_vec()));
        assert_eq!(v[1], (b"b".to_vec(), b"2".to_vec()));
        assert_eq!(v[2], (b"c".to_vec(), b"".to_vec()));
        assert_eq!(v[3], (b"".to_vec(), b"x".to_vec()));
    }
    #[test]
    fn urlencoded() {
        let mut v = Vec::new();
        let r = parse_urlencoded(b"a=1&b=%zz&&c&d=x+y", 10, &mut v);
        assert!(r.invalid_encoding);
        assert_eq!(v.len(), 4);
        assert_eq!(v[3].1, b"x y");
        let mut v = Vec::new();
        assert!(parse_urlencoded(b"a=1&b=2&c=3", 2, &mut v).limit_reached);
        for ct in [
            &b"\xc2\xa0application/json"[..],
            b"\xe3\x80\x80multipart/form-data\xc2\xa0",
            b"\xa0text/xml",
        ] {
            let (mt, _) = media_type(ct);
            assert!(
                !mt.is_empty() && mt[0].is_ascii_alphabetic() && mt.last().unwrap().is_ascii_alphabetic(),
                "{mt:?}"
            );
            assert!(suspicious_media_type(ct));
        }
        assert!(!suspicious_media_type(b"application/json; charset=utf-8"));
        assert!(!suspicious_media_type(b"  application/vnd.api+json "));
        assert!(!suspicious_media_type(b""));
        assert_eq!(trim_unicode_space(b"\xe2\x80\x80a b\xe2\x80\xaf"), b"a b");
        assert_eq!(trim_unicode_space(b"\xe2\x80"), b"\xe2\x80");
        let (mt, p) = media_type(b" Multipart/Form-Data ; boundary=\"abc\"; charset=utf-8");
        assert_eq!(mt, b"multipart/form-data");
        assert_eq!(p[0], (b"boundary".to_vec(), b"abc".to_vec()));
    }
}
