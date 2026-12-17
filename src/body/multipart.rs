//! Strict multipart/form-data processor (RFC 7578 / RFC 2046).
//!
//! Hardening: truncated bodies are strict errors; `filename*` (RFC 5987/2231) is decoded and *both* names
//! are exposed, with a conflict flag; duplicate
//! parameters are strict errors; form fields count against the arguments limit
//! and the file limit is enforced; no temporary files or descriptors are used
//! (nothing to leak).

use super::{split_params, trim_ws, unquote};

#[derive(Debug, Default, Clone)]
pub struct Part {
    pub name: Vec<u8>,
    /// RFC 5987 `name*`, decoded. When it differs from `name`, both are
    /// exposed (a field part is duplicated under the star name).
    pub name_star: Option<Vec<u8>>,
    pub filename: Option<Vec<u8>>,
    pub filename_star: Option<Vec<u8>>,
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
    pub data: Vec<u8>,
    pub size: usize,
}

impl Part {
    pub fn is_file(&self) -> bool {
        self.filename.is_some() || self.filename_star.is_some()
    }
}

#[derive(Debug, Default, Clone)]
pub struct Flags {
    pub boundary_quoted: bool,
    pub boundary_whitespace: bool,
    pub data_before: bool,
    pub data_after: bool,
    pub header_folding: bool,
    pub invalid_header_folding: bool,
    pub invalid_part: bool,
    pub invalid_quoting: bool,
    pub lf_line: bool,
    pub crlf_lf_lines: bool,
    pub missing_semicolon: bool,
    pub unmatched_boundary: bool,
    pub file_limit_exceeded: bool,
    pub args_limit_reached: bool,
    pub filename_conflict: bool,
    pub duplicate_param: bool,
    pub part_charset: bool,
    /// A part declares a charset backends decode differently (UTF-7/16, EBCDIC...).
    pub part_dangerous_charset: bool,
    pub part_transfer_encoding: bool,
    /// A non-identity transfer encoding (base64, quoted-printable, ...):
    /// the backend decodes a body the WAF inspected encoded.
    pub transfer_encoding_strict: bool,
    /// `name` and `name*` disagree about the field name.
    pub name_conflict: bool,
    /// A file part was larger than the bytes kept for inspection: the tail
    /// was never inspected, so this is strict, never silent.
    pub file_truncated: bool,
}

impl Flags {
    pub fn strict_error(&self) -> bool {
        self.header_folding
            || self.boundary_whitespace
            || self.data_before
            || self.data_after
            || self.invalid_header_folding
            || self.invalid_part
            || self.invalid_quoting
            || self.lf_line
            || self.crlf_lf_lines
            || self.missing_semicolon
            || self.unmatched_boundary
            || self.file_limit_exceeded
            || self.duplicate_param
            || self.filename_conflict
            || self.part_dangerous_charset
            || self.transfer_encoding_strict
            || self.name_conflict
            || self.file_truncated
    }
}

#[derive(Debug, Default)]
pub struct Multipart {
    pub parts: Vec<Part>,
    pub flags: Flags,
    pub error: Option<String>,
}

/// Header lines accepted per part (browsers send 1-3).
pub const MAX_PART_HEADERS: usize = 64;

pub struct Limits {
    pub max_fields: usize,
    pub max_files: usize,
    pub max_file_bytes_kept: usize,
}

/// Extracts and validates the boundary from the Content-Type parameters.
pub fn boundary(params: &[(Vec<u8>, Vec<u8>)], raw_ct: &[u8], flags: &mut Flags) -> Result<Vec<u8>, String> {
    let bs: Vec<&Vec<u8>> = params
        .iter()
        .filter(|(k, _)| k == b"boundary")
        .map(|(_, v)| v)
        .collect();
    if bs.len() != 1 {
        return Err(if bs.is_empty() {
            "multipart: missing boundary".into()
        } else {
            "multipart: multiple boundary parameters".into()
        });
    }
    let b = bs[0].clone();
    let lc = raw_ct.to_ascii_lowercase();
    if let Some(p) = lc.windows(9).position(|w| w == b"boundary=") {
        if raw_ct.get(p + 9) == Some(&b'"') {
            flags.boundary_quoted = true;
        }
    }
    if b.is_empty() || b.len() > 70 {
        return Err("multipart: invalid boundary length".into());
    }
    if b.iter().any(|c| *c == b' ' || *c == b'\t') {
        flags.boundary_whitespace = true;
    }
    if !b
        .iter()
        .all(|c| c.is_ascii_alphanumeric() || b"'()+_,-./:=? ".contains(c))
    {
        return Err("multipart: invalid character in boundary".into());
    }
    Ok(b)
}

/// Finds `delim` at a line start at or after `from` (position 0 counts).
/// Scanning newline positions keeps this linear even when the attacker
/// chooses a boundary whose prefix repeats through the whole body
/// (naive windows search is O(body x boundary) there).
fn find_delim(body: &[u8], delim: &[u8], from: usize) -> Option<usize> {
    if from == 0 && body.starts_with(delim) {
        return Some(0);
    }
    let mut i = from;
    while i < body.len() {
        let p = body[i..].iter().position(|&b| b == b'\n')?;
        let cand = i + p + 1;
        if body[cand..].starts_with(delim) {
            return Some(cand);
        }
        i = cand;
    }
    None
}

/// RFC 5987 ext-value: charset'lang'pct-encoded. Returns the decoded bytes
/// and whether the named charset is one backends decode differently
/// (UTF-16/32, UCS-2/4, UTF-7, EBCDIC). UTF-16/32 and UCS values are
/// transcoded to UTF-8, so `filename*=utf-16le''%65%00%76%00...` is exposed
/// as the name the backend sees, not as NUL-interleaved bytes no rule matches.
fn decode_ext_value(v: &[u8]) -> (Vec<u8>, bool) {
    let mut parts = v.splitn(3, |&b| b == b'\'');
    let first = parts.next().unwrap_or(b"");
    let second = parts.next();
    let third = parts.next();
    let (charset, enc) = match (second, third) {
        (Some(_), Some(t)) => (first, t),
        _ => (&b""[..], first),
    };
    let raw = crate::transforms::url_decode_bytes(enc, false, false);
    if !super::dangerous_charset(charset) {
        return (raw, false);
    }
    (transcode_wide(charset, &raw).unwrap_or(raw), true)
}

/// Transcodes UTF-16/32 / UCS-2/4 bytes (either endianness, BOM honoured)
/// to UTF-8. None for charsets with no wide form here (UTF-7, EBCDIC):
/// the caller keeps the raw bytes and strict-flags the part instead.
fn transcode_wide(charset: &[u8], raw: &[u8]) -> Option<Vec<u8>> {
    let c: Vec<u8> = charset
        .iter()
        .filter(|b| b.is_ascii_alphanumeric())
        .map(|b| b.to_ascii_lowercase())
        .collect();
    let has = |p: &[u8]| c.windows(p.len()).any(|w| w == p);
    let width = if has(b"utf32") || has(b"ucs4") {
        4
    } else if has(b"utf16")
        || has(b"ucs2")
        || c == b"unicode"
        || c.starts_with(b"unicodefe")
        || c.starts_with(b"csunicode")
    {
        2
    } else {
        return None;
    };
    let mut be = has(b"be") || c.starts_with(b"unicodefffe");
    let read = |chunk: &[u8], be: bool| -> u32 {
        let mut v = 0u32;
        for (i, &b) in chunk.iter().enumerate() {
            let shift = if be { 8 * (chunk.len() - 1 - i) } else { 8 * i };
            v |= (b as u32) << shift;
        }
        v
    };
    let mut units: Vec<u32> = raw
        .chunks(width)
        .filter(|ch| ch.len() == width)
        .map(|ch| read(ch, be))
        .collect();
    if units.first() == Some(&0xFFFE) {
        // BOM in the opposite endianness: swap every unit.
        be = !be;
        units = raw
            .chunks(width)
            .filter(|ch| ch.len() == width)
            .map(|ch| read(ch, be))
            .collect();
    }
    if units.first() == Some(&0xFEFF) {
        units.remove(0);
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < units.len() {
        let u = units[i];
        i += 1;
        let cp = if width == 2 && (0xD800..0xDC00).contains(&u) {
            match units.get(i) {
                Some(&lo) if (0xDC00..0xE000).contains(&lo) => {
                    i += 1;
                    0x10000 + ((u - 0xD800) << 10) + (lo - 0xDC00)
                }
                _ => 0xFFFD,
            }
        } else {
            u
        };
        let ch = char::from_u32(cp).unwrap_or('\u{FFFD}');
        let mut buf = [0u8; 4];
        out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
    }
    Some(out)
}

fn parse_disposition(value: &[u8], part: &mut Part, flags: &mut Flags) {
    let items = split_params(value);
    let mut it = items.iter();
    let kind = it.next().map(|k| trim_ws(k).to_ascii_lowercase()).unwrap_or_default();
    if kind != b"form-data" {
        // "form-data name=x" (missing semicolon) or another disposition type
        if kind.starts_with(b"form-data") {
            flags.missing_semicolon = true;
        } else {
            flags.invalid_part = true;
        }
    }
    let mut seen: Vec<Vec<u8>> = Vec::new();
    let mut continuation: Vec<(usize, Vec<u8>)> = Vec::new();
    let mut name_continuation: Vec<(usize, Vec<u8>)> = Vec::new();
    for raw in it {
        let p = trim_ws(raw);
        if p.is_empty() {
            continue;
        }
        let Some(eq) = p.iter().position(|&b| b == b'=') else {
            flags.invalid_part = true;
            continue;
        };
        let pname = trim_ws(&p[..eq]).to_ascii_lowercase();
        let rawv = trim_ws(&p[eq + 1..]);
        if trim_ws(&p[..eq]).iter().any(|b| b.is_ascii_whitespace()) {
            flags.missing_semicolon = true;
        }
        let val = if rawv.len() >= 2 && rawv[0] == b'"' && rawv[rawv.len() - 1] == b'"' {
            let inner = &rawv[1..rawv.len() - 1];
            if inner.contains(&b'\\') {
                flags.invalid_quoting = true;
            }
            unquote(inner)
        } else {
            if rawv.first() == Some(&b'\'') || rawv.first() == Some(&b'"') || rawv.contains(&b'"') {
                flags.invalid_quoting = true;
            }
            if rawv.iter().any(|b| b.is_ascii_whitespace()) {
                flags.missing_semicolon = true;
            }
            rawv.to_vec()
        };
        if seen.contains(&pname) {
            flags.duplicate_param = true;
        }
        seen.push(pname.clone());
        // RFC 2231 continuation segment: name*0=..., filename*1*=...
        let cont = |n: &[u8], base: &[u8]| -> Option<(usize, bool)> {
            let rest = n.strip_prefix(base)?.strip_prefix(b"*")?;
            let digits: Vec<u8> = rest.iter().copied().take_while(|b| b.is_ascii_digit()).collect();
            if digits.is_empty() {
                return None;
            }
            let idx = std::str::from_utf8(&digits).ok()?.parse().ok()?;
            Some((idx, rest.ends_with(b"*")))
        };
        if matches!(pname.as_slice(), b"name" | b"filename" | b"name*" | b"filename*")
            && val.iter().any(|b| *b < 0x20 || *b == 0x7f)
        {
            // NUL/control in a name or filename: C backends truncate at
            // the NUL (evil.php\0.txt -> evil.php), rules see the tail.
            flags.invalid_part = true;
        }
        match pname.as_slice() {
            b"name" => part.name = val,
            b"filename" => part.filename = Some(val),
            b"filename*" => {
                let (v, dangerous) = decode_ext_value(&val);
                if dangerous {
                    flags.filename_conflict = true;
                }
                part.filename_star = Some(v);
            }
            b"name*" => {
                let (v, dangerous) = decode_ext_value(&val);
                if dangerous {
                    flags.name_conflict = true;
                }
                part.name_star = Some(v);
            }
            n if cont(n, b"filename").is_some() => {
                let (idx, encoded) = cont(n, b"filename").unwrap();
                let v = if encoded {
                    let (v, dangerous) = decode_ext_value(&val);
                    if dangerous {
                        flags.filename_conflict = true;
                    }
                    v
                } else {
                    val
                };
                continuation.push((idx, v));
                flags.filename_conflict = true;
            }
            n if cont(n, b"name").is_some() => {
                let (idx, encoded) = cont(n, b"name").unwrap();
                let v = if encoded {
                    let (v, dangerous) = decode_ext_value(&val);
                    if dangerous {
                        flags.name_conflict = true;
                    }
                    v
                } else {
                    val
                };
                name_continuation.push((idx, v));
                flags.name_conflict = true;
            }
            _ => {}
        }
    }
    if !continuation.is_empty() {
        continuation.sort_by_key(|(i, _)| *i);
        let joined: Vec<u8> = continuation.into_iter().flat_map(|(_, v)| v).collect();
        if part.filename_star.is_none() {
            part.filename_star = Some(joined);
        }
    }
    if let (Some(a), Some(b)) = (&part.filename, &part.filename_star) {
        if a != b {
            flags.filename_conflict = true;
        }
    }
    if !name_continuation.is_empty() {
        name_continuation.sort_by_key(|(i, _)| *i);
        let joined: Vec<u8> = name_continuation.into_iter().flat_map(|(_, v)| v).collect();
        if part.name_star.is_none() {
            part.name_star = Some(joined);
        }
    }
    if let Some(star) = &part.name_star {
        if part.name.is_empty() {
            part.name = star.clone();
        } else if &part.name != star {
            flags.name_conflict = true;
        }
    }
}

/// Parses a complete multipart body.
pub fn parse(body: &[u8], boundary: &[u8], lim: &Limits, flags: Flags) -> Multipart {
    let mut m = Multipart {
        flags,
        ..Default::default()
    };
    let mut delim = b"--".to_vec();
    delim.extend_from_slice(boundary);
    // first delimiter must start a line
    let first = find_delim(body, &delim, 0);
    let Some(first) = first else {
        m.flags.unmatched_boundary = true;
        m.error = Some("multipart: no boundary found".into());
        return m;
    };
    if body[..first].iter().any(|b| !b.is_ascii_whitespace()) {
        m.flags.data_before = true;
    }
    let mut i = first;
    let mut saw_crlf = false;
    let mut saw_lf = false;
    let mut fields = 0usize;
    let mut files = 0usize;
    loop {
        if crate::budget::expired() {
            m.error = Some("multipart: time budget exhausted".into());
            m.flags.unmatched_boundary = true;
            break;
        }
        // at a delimiter
        i += delim.len();
        if body[i..].starts_with(b"--") {
            // closing delimiter; anything but whitespace after it is epilogue data
            let rest = &body[i + 2..];
            if rest.iter().any(|b| !b.is_ascii_whitespace()) {
                m.flags.data_after = true;
            }
            break;
        }
        // transport padding then line break
        while i < body.len() && (body[i] == b' ' || body[i] == b'\t') {
            i += 1;
        }
        if body[i..].starts_with(b"\r\n") {
            saw_crlf = true;
            i += 2;
        } else if body[i..].starts_with(b"\n") {
            saw_lf = true;
            i += 1;
        } else {
            m.flags.unmatched_boundary = true;
            m.error = Some("multipart: invalid boundary line".into());
            break;
        }
        // headers
        let mut part = Part::default();
        loop {
            let eol = match body[i..].iter().position(|&b| b == b'\n') {
                Some(p) => i + p,
                None => {
                    m.flags.unmatched_boundary = true;
                    m.error = Some("multipart: truncated part headers".into());
                    finish(&mut m, saw_crlf, saw_lf);
                    return m;
                }
            };
            let mut line = &body[i..eol];
            if line.last() == Some(&b'\r') {
                line = &line[..line.len() - 1];
                saw_crlf = true;
            } else {
                saw_lf = true;
            }
            i = eol + 1;
            if line.is_empty() {
                break;
            }
            if line[0] == b' ' || line[0] == b'\t' {
                m.flags.header_folding = true;
                match part.headers.last_mut() {
                    Some(h) => {
                        h.1.push(b' ');
                        h.1.extend_from_slice(trim_ws(line));
                    }
                    None => m.flags.invalid_header_folding = true,
                }
                continue;
            }
            if part.headers.len() >= MAX_PART_HEADERS {
                // a part with thousands of header lines is an attack, not a form
                m.flags.invalid_part = true;
                continue;
            }
            match line.iter().position(|&b| b == b':') {
                Some(c) => {
                    // "Content-Disposition :" or a non-token name: some
                    // backends ignore the header the WAF just read.
                    if !super::is_token(&line[..c]) {
                        m.flags.invalid_part = true;
                    }
                    part.headers
                        .push((trim_ws(&line[..c]).to_vec(), trim_ws(&line[c + 1..]).to_vec()))
                }
                None => m.flags.invalid_part = true,
            }
        }
        let mut disp = 0;
        for (k, v) in &part.headers.clone() {
            let lk = k.to_ascii_lowercase();
            if lk == b"content-disposition" {
                disp += 1;
                parse_disposition(v, &mut part, &mut m.flags);
            } else if lk == b"content-type" {
                // No substring gate: `charset =utf-7` (space before '='),
                // a second charset parameter, and `charset*` must all count.
                let (_, params) = super::media_type(v);
                if params.iter().any(|(k, _)| super::charset_param(k)) {
                    m.flags.part_charset = true;
                    if super::any_dangerous_charset(&params) {
                        m.flags.part_dangerous_charset = true;
                    }
                }
            } else if lk == b"content-transfer-encoding" {
                m.flags.part_transfer_encoding = true;
                // Only identity encodings leave the inspected bytes equal to
                // what the backend reads; base64/quoted-printable/unknown
                // encodings are strict, not just an anomaly.
                let token: Vec<u8> = trim_ws(v)
                    .iter()
                    .take_while(|b| !b.is_ascii_whitespace() && **b != b';' && **b != b'(')
                    .map(|b| b.to_ascii_lowercase())
                    .filter(|b| *b != b'"' && *b != b'\'')
                    .collect();
                if !matches!(token.as_slice(), b"" | b"7bit" | b"8bit" | b"binary") {
                    m.flags.transfer_encoding_strict = true;
                }
            }
        }
        if disp != 1 {
            m.flags.invalid_part = true;
        }
        // content until next delimiter at line start
        // content starts right after the header blank line, so a
        // delimiter there is at a line start by construction
        let next = if body[i..].starts_with(&delim) {
            Some(i)
        } else {
            find_delim(body, &delim, i)
        };
        let Some(next) = next else {
            m.flags.unmatched_boundary = true;
            m.error = Some("multipart: truncated body (no closing boundary)".into());
            part.size = body.len() - i;
            if part.size > lim.max_file_bytes_kept {
                m.flags.file_truncated = true;
            }
            part.data = body[i..].iter().copied().take(lim.max_file_bytes_kept).collect();
            push_part(&mut m, part, lim, &mut fields, &mut files);
            break;
        };
        let mut end = next;
        if end > i && body[end - 1] == b'\n' {
            end -= 1;
            if end > i && body[end - 1] == b'\r' {
                end -= 1;
            }
        }
        let data = &body[i..end.max(i)];
        part.size = data.len();
        if part.is_file() && data.len() > lim.max_file_bytes_kept {
            // The tail beyond the kept bytes is never inspected: strict.
            m.flags.file_truncated = true;
        }
        part.data = if part.is_file() {
            data.iter().copied().take(lim.max_file_bytes_kept).collect()
        } else {
            data.to_vec()
        };
        push_part(&mut m, part, lim, &mut fields, &mut files);
        i = next;
    }
    finish(&mut m, saw_crlf, saw_lf);
    m
}

fn push_part(m: &mut Multipart, part: Part, lim: &Limits, fields: &mut usize, files: &mut usize) {
    // Inspection clones, so no interpretation of the part escapes the
    // collections rules read:
    // - `name` vs a differing `name*`: the field also appears under the
    //   star name (ARGS_POST key). File parts are not cloned (that would
    //   double-count FILES sizes); name_conflict strict-blocks them.
    // - `filename=""` with a payload: browsers mean "no file", some
    //   backends read it as a field, so the payload also appears as a
    //   field (ARGS_POST), not only in FILES_TMP_CONTENT.
    let mut clones: Vec<Part> = Vec::new();
    if !part.is_file() {
        if let Some(star) = &part.name_star {
            if *star != part.name {
                let mut c = part.clone();
                c.name = star.clone();
                c.name_star = None;
                clones.push(c);
            }
        }
    }
    let empty_filename = part.filename.as_deref() == Some(&b""[..]) || part.filename_star.as_deref() == Some(&b""[..]);
    let only_empty = [part.filename.as_deref(), part.filename_star.as_deref()]
        .iter()
        .all(|f| f.is_none() || *f == Some(&b""[..]));
    if empty_filename && only_empty && !part.data.is_empty() {
        let mut c = part.clone();
        c.filename = None;
        c.filename_star = None;
        clones.push(c);
    }
    push_one(m, part, lim, fields, files);
    for c in clones {
        push_one(m, c, lim, fields, files);
    }
}

fn push_one(m: &mut Multipart, part: Part, lim: &Limits, fields: &mut usize, files: &mut usize) {
    if part.is_file() {
        *files += 1;
        if *files > lim.max_files {
            m.flags.file_limit_exceeded = true;
            return;
        }
    } else {
        *fields += 1;
        if *fields > lim.max_fields {
            m.flags.args_limit_reached = true;
            return;
        }
    }
    m.parts.push(part);
}

fn finish(m: &mut Multipart, crlf: bool, lf: bool) {
    if lf {
        m.flags.lf_line = true;
    }
    if crlf && lf {
        m.flags.crlf_lf_lines = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const L: Limits = Limits {
        max_fields: 100,
        max_files: 10,
        max_file_bytes_kept: 1 << 20,
    };

    fn mp(body: &str) -> Multipart {
        parse(body.as_bytes(), b"XyZ", &L, Flags::default())
    }

    #[test]
    fn well_formed() {
        let m = mp("--XyZ\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhello\r\n--XyZ\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x.txt\"\r\nContent-Type: text/plain\r\n\r\nfile body\r\n--XyZ--\r\n");
        assert!(!m.flags.strict_error(), "{:?}", m.flags);
        assert_eq!(m.parts.len(), 2);
        assert_eq!(m.parts[0].data, b"hello");
        assert_eq!(m.parts[1].filename.as_deref(), Some(&b"x.txt"[..]));
    }

    #[test]
    fn truncated_is_strict_error() {
        let m = mp("--XyZ\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n' or 1=1--");
        assert!(m.flags.strict_error());
        assert_eq!(m.parts[0].data, b"' or 1=1--");
    }

    #[test]
    fn filename_star_decoy() {
        let m = mp("--XyZ\r\nContent-Disposition: form-data; name=\"f\"; filename=\"safe.txt\"; filename*=ISO-8859-1''evil.php\r\n\r\nx\r\n--XyZ--");
        assert!(m.flags.filename_conflict);
        assert_eq!(m.parts[0].filename_star.as_deref(), Some(&b"evil.php"[..]));
    }

    #[test]
    fn duplicate_and_quoting() {
        let m = mp("--XyZ\r\nContent-Disposition: form-data; name=\"a\"; name=\"b\"\r\n\r\nx\r\n--XyZ--");
        assert!(m.flags.duplicate_param);
        let m = mp("--XyZ\r\nContent-Disposition: form-data; name='a'\r\n\r\nx\r\n--XyZ--");
        assert!(m.flags.invalid_quoting);
        let m = mp("--XyZ\nContent-Disposition: form-data; name=\"a\"\n\nx\n--XyZ--");
        assert!(m.flags.lf_line && m.flags.strict_error());
        let m = mp("junk\r\n--XyZ\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--XyZ--\r\nmore");
        assert!(m.flags.data_before && m.flags.data_after);
    }

    #[test]
    fn part_charset_space_before_equals() {
        let m = mp("--XyZ\r\nContent-Disposition: form-data; name=\"q\"\r\nContent-Type: text/plain; charset =utf-7\r\n\r\nx\r\n--XyZ--");
        assert!(m.flags.part_charset && m.flags.part_dangerous_charset, "{:?}", m.flags);
        assert!(m.flags.strict_error());
        let m = mp("--XyZ\r\nContent-Disposition: form-data; name=\"q\"\r\nContent-Type: text/plain; charset*=utf-8''utf-16\r\n\r\nx\r\n--XyZ--");
        assert!(m.flags.part_dangerous_charset, "{:?}", m.flags);
    }

    #[test]
    fn transfer_encoding_base64_is_strict() {
        let m = mp("--XyZ\r\nContent-Disposition: form-data; name=\"q\"\r\nContent-Transfer-Encoding: base64\r\n\r\nPHNjcmlwdD4=\r\n--XyZ--");
        assert!(
            m.flags.part_transfer_encoding && m.flags.strict_error(),
            "{:?}",
            m.flags
        );
        for cte in ["binary", "7bit", "8BIT"] {
            let body = format!("--XyZ\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a\"\r\nContent-Transfer-Encoding: {cte}\r\n\r\nx\r\n--XyZ--");
            let m = mp(&body);
            assert!(!m.flags.strict_error(), "{cte} {:?}", m.flags);
        }
    }

    #[test]
    fn filename_star_utf16_is_transcoded_and_strict() {
        let m = mp("--XyZ\r\nContent-Disposition: form-data; name=\"f\"; filename*=utf-16le''%65%00%76%00%69%00%6c%00%2e%00%70%00%68%00%70%00\r\n\r\nx\r\n--XyZ--");
        assert_eq!(m.parts[0].filename_star.as_deref(), Some(&b"evil.php"[..]));
        assert!(m.flags.strict_error(), "{:?}", m.flags);
    }

    #[test]
    fn name_star_is_not_ignored() {
        let m = mp("--XyZ\r\nContent-Disposition: form-data; name*=utf-8''evil%5fname\r\n\r\npayload\r\n--XyZ--");
        assert_eq!(m.parts[0].name, b"evil_name");
        let m =
            mp("--XyZ\r\nContent-Disposition: form-data; name=\"safe\"; name*=utf-8''evil\r\n\r\npayload\r\n--XyZ--");
        assert!(m.flags.strict_error(), "{:?}", m.flags);
        assert!(
            m.parts.iter().any(|p| p.name == b"evil" && p.data == b"payload"),
            "{:?}",
            m.parts
        );
    }

    #[test]
    fn empty_filename_payload_also_a_field() {
        let m = mp("--XyZ\r\nContent-Disposition: form-data; name=\"f\"; filename=\"\"\r\n\r\n<script>\r\n--XyZ--");
        assert!(m.parts.iter().any(|p| p.is_file()), "{:?}", m.parts);
        assert!(
            m.parts
                .iter()
                .any(|p| !p.is_file() && p.name == b"f" && p.data == b"<script>"),
            "{:?}",
            m.parts
        );
    }

    #[test]
    fn upload_truncation_is_strict() {
        let body = format!(
            "--XyZ\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a\"\r\n\r\n{}\r\n--XyZ--",
            "A".repeat(100)
        );
        let m = parse(
            body.as_bytes(),
            b"XyZ",
            &Limits {
                max_fields: 100,
                max_files: 10,
                max_file_bytes_kept: 10,
            },
            Flags::default(),
        );
        assert_eq!(m.parts[0].data.len(), 10);
        assert_eq!(m.parts[0].size, 100);
        assert!(m.flags.strict_error(), "{:?}", m.flags);
    }

    #[test]
    fn limits() {
        let mut body = String::new();
        for i in 0..5 {
            body.push_str(&format!(
                "--XyZ\r\nContent-Disposition: form-data; name=\"f{i}\"; filename=\"{i}\"\r\n\r\nx\r\n"
            ));
        }
        body.push_str("--XyZ--");
        let m = parse(
            body.as_bytes(),
            b"XyZ",
            &Limits {
                max_fields: 100,
                max_files: 3,
                max_file_bytes_kept: 10,
            },
            Flags::default(),
        );
        assert!(m.flags.file_limit_exceeded);
    }
}
