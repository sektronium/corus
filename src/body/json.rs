//! Iterative JSON body processor. No recursion (no stack overflow on deep
//! input), explicit depth / argument / byte budgets, and
//! flattened names never overwrite each other: `{"a":{"b":1},"a.b":2}` yields two
//! `json.a.b` arguments that are both inspected.

use super::Pairs;
use std::collections::HashSet;

#[derive(Default, Debug)]
pub struct JsonResult {
    pub args: Pairs,
    /// A UTF-8 byte-order mark was skipped (some backends accept it, others not).
    pub bom: bool,
    pub duplicate_key: bool,
    pub name_collision: bool,
    pub limit_reached: bool,
    pub error: Option<String>,
}

enum Frame {
    Obj {
        path_len: usize,
        /// Hashes of the keys seen (duplicate detection is an anomaly flag,
        /// so a 64-bit hash suffices and avoids cloning every key).
        keys: HashSet<u64>,
        expect_key: bool,
    },
    Arr {
        path_len: usize,
        index: usize,
    },
}

struct P<'a> {
    s: &'a [u8],
    i: usize,
}

impl<'a> P<'a> {
    fn ws(&mut self) {
        while self.i < self.s.len() && matches!(self.s[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }
    fn err(&self, m: &str) -> String {
        format!("JSON parsing error at offset {}: {}", self.i, m)
    }
    fn string(&mut self) -> Result<Vec<u8>, String> {
        // at opening quote
        self.i += 1;
        let mut out = Vec::new();
        loop {
            let c = *self.s.get(self.i).ok_or_else(|| self.err("unterminated string"))?;
            self.i += 1;
            match c {
                b'"' => return Ok(out),
                b'\\' => {
                    let e = *self.s.get(self.i).ok_or_else(|| self.err("unterminated escape"))?;
                    self.i += 1;
                    match e {
                        b'"' | b'\\' | b'/' => out.push(e),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let mut cp = self.hex4()?;
                            if (0xD800..0xDC00).contains(&cp)
                                && self.s.get(self.i) == Some(&b'\\')
                                && self.s.get(self.i + 1) == Some(&b'u')
                            {
                                let save = self.i;
                                self.i += 2;
                                let lo = self.hex4()?;
                                if (0xDC00..0xE000).contains(&lo) {
                                    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                                } else {
                                    self.i = save;
                                }
                            }
                            let ch = char::from_u32(cp).unwrap_or('\u{FFFD}');
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        }
                        _ => return Err(self.err("invalid escape")),
                    }
                }
                c if c < 0x20 => return Err(self.err("control character in string")),
                c => out.push(c),
            }
        }
    }
    fn hex4(&mut self) -> Result<u32, String> {
        let h = self
            .s
            .get(self.i..self.i + 4)
            .ok_or_else(|| self.err("truncated \\u escape"))?;
        let mut v = 0u32;
        for &c in h {
            v = v * 16 + (c as char).to_digit(16).ok_or_else(|| self.err("invalid \\u escape"))?;
        }
        self.i += 4;
        Ok(v)
    }
    fn scalar(&mut self) -> Result<Vec<u8>, String> {
        let st = self.i;
        while self.i < self.s.len()
            && matches!(self.s[self.i], b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E' | b'a'..=b'z')
        {
            self.i += 1;
        }
        let tok = &self.s[st..self.i];
        match tok {
            b"true" | b"false" => Ok(tok.to_vec()),
            b"null" => Ok(Vec::new()),
            _ if valid_number(tok) => Ok(tok.to_vec()),
            _ => {
                self.i = st;
                Err(self.err("unexpected token"))
            }
        }
    }
}

/// RFC 8259 number grammar: `-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?`.
/// Lenient backends accept `01`, `1.`, `1e`, `+1`, `.5`, `1..2` differently
/// (or reject what the WAF passed), so anything outside the grammar is a
/// parse error, not a number argument.
fn valid_number(tok: &[u8]) -> bool {
    let mut i = 0;
    if tok.get(i) == Some(&b'-') {
        i += 1;
    }
    match tok.get(i) {
        Some(b'0') => i += 1,
        Some(b'1'..=b'9') => {
            i += 1;
            while tok.get(i).is_some_and(|c| c.is_ascii_digit()) {
                i += 1;
            }
        }
        _ => return false,
    }
    if tok.get(i) == Some(&b'.') {
        i += 1;
        let st = i;
        while tok.get(i).is_some_and(|c| c.is_ascii_digit()) {
            i += 1;
        }
        if i == st {
            return false;
        }
    }
    if matches!(tok.get(i), Some(b'e') | Some(b'E')) {
        i += 1;
        if matches!(tok.get(i), Some(b'+') | Some(b'-')) {
            i += 1;
        }
        let st = i;
        while tok.get(i).is_some_and(|c| c.is_ascii_digit()) {
            i += 1;
        }
        if i == st {
            return false;
        }
    }
    i == tok.len()
}

fn hash_bytes(b: &[u8]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    b.hash(&mut h);
    h.finish()
}

pub fn parse(data: &[u8], max_depth: usize, max_args: usize, max_bytes: usize) -> JsonResult {
    let mut r = JsonResult::default();
    if let Err(e) = run(data, max_depth, max_args, max_bytes, &mut r) {
        r.error = Some(e);
    }
    r
}

fn run(data: &[u8], max_depth: usize, max_args: usize, max_bytes: usize, r: &mut JsonResult) -> Result<(), String> {
    let data = match data.strip_prefix(b"\xEF\xBB\xBF") {
        Some(rest) => {
            r.bom = true;
            rest
        }
        None => data,
    };
    let mut p = P { s: data, i: 0 };
    let mut path: Vec<u8> = b"json".to_vec();
    let mut stack: Vec<Frame> = Vec::new();
    // Hashes of flattened paths already emitted (name-collision anomaly):
    // no second clone of the path per leaf.
    let mut seen: HashSet<u64> = HashSet::new();
    let mut bytes = 0usize;
    let mut emit = |path: &[u8], v: Vec<u8>, r: &mut JsonResult| -> Result<(), String> {
        if r.args.len() >= max_args {
            r.limit_reached = true;
            return Err("JSON argument limit reached".into());
        }
        bytes += path.len() + v.len();
        if bytes > max_bytes {
            r.limit_reached = true;
            return Err("JSON flattening budget exceeded".into());
        }
        if !seen.insert(hash_bytes(path)) {
            r.name_collision = true;
        }
        r.args.push((path.to_vec(), v));
        Ok(())
    };
    p.ws();
    if p.i >= data.len() {
        return Err("empty JSON body".into());
    }
    // value-expected state machine
    let mut expect_value = true;
    let mut loops = 0u32;
    loop {
        loops += 1;
        if loops % 1024 == 0 && crate::budget::expired() {
            return Err("JSON parsing error: time budget exhausted".into());
        }
        p.ws();
        if expect_value {
            let c = *data.get(p.i).ok_or_else(|| p.err("unexpected end of input"))?;
            match c {
                b'{' | b'[' => {
                    if stack.len() >= max_depth {
                        return Err(format!("JSON nesting deeper than {max_depth}"));
                    }
                    p.i += 1;
                    let path_len = path.len();
                    if c == b'{' {
                        stack.push(Frame::Obj {
                            path_len,
                            keys: HashSet::new(),
                            expect_key: true,
                        });
                    } else {
                        stack.push(Frame::Arr { path_len, index: 0 });
                    }
                    p.ws();
                    // empty container?
                    let close = if c == b'{' { b'}' } else { b']' };
                    if data.get(p.i) == Some(&close) {
                        p.i += 1;
                        stack.pop();
                        path.truncate(path_len);
                        expect_value = false;
                    } else if c == b'[' {
                        path.extend_from_slice(b".0");
                    } else {
                        // read first key
                        read_key(&mut p, &mut stack, &mut path, r)?;
                    }
                    continue;
                }
                b'"' => {
                    let v = p.string()?;
                    emit(&path, v, r)?;
                }
                _ => {
                    let v = p.scalar()?;
                    emit(&path, v, r)?;
                }
            }
            expect_value = false;
        } else {
            // after a value: ',' or closing bracket
            match stack.last_mut() {
                None => {
                    p.ws();
                    if p.i < data.len() {
                        return Err(p.err("trailing data after JSON value"));
                    }
                    return Ok(());
                }
                Some(Frame::Arr { path_len, index }) => {
                    let pl = *path_len;
                    match data.get(p.i) {
                        Some(b',') => {
                            p.i += 1;
                            *index += 1;
                            let idx = *index;
                            path.truncate(pl);
                            path.push(b'.');
                            // decimal digits without a String allocation
                            let mut buf = [0u8; 20];
                            let mut n = idx;
                            let mut pos = buf.len();
                            loop {
                                pos -= 1;
                                buf[pos] = b'0' + (n % 10) as u8;
                                n /= 10;
                                if n == 0 {
                                    break;
                                }
                            }
                            path.extend_from_slice(&buf[pos..]);
                            expect_value = true;
                        }
                        Some(b']') => {
                            p.i += 1;
                            stack.pop();
                            path.truncate(pl);
                        }
                        _ => return Err(p.err("expected ',' or ']'")),
                    }
                }
                Some(Frame::Obj { path_len, .. }) => {
                    let pl = *path_len;
                    match data.get(p.i) {
                        Some(b',') => {
                            p.i += 1;
                            path.truncate(pl);
                            read_key(&mut p, &mut stack, &mut path, r)?;
                            expect_value = true;
                        }
                        Some(b'}') => {
                            p.i += 1;
                            stack.pop();
                            path.truncate(pl);
                        }
                        _ => return Err(p.err("expected ',' or '}'")),
                    }
                }
            }
        }
    }
}

fn read_key(p: &mut P<'_>, stack: &mut [Frame], path: &mut Vec<u8>, r: &mut JsonResult) -> Result<(), String> {
    p.ws();
    if p.s.get(p.i) != Some(&b'"') {
        return Err(p.err("expected object key"));
    }
    let k = p.string()?;
    p.ws();
    if p.s.get(p.i) != Some(&b':') {
        return Err(p.err("expected ':'"));
    }
    p.i += 1;
    if let Some(Frame::Obj { keys, expect_key, .. }) = stack.last_mut() {
        if !keys.insert(hash_bytes(&k)) {
            r.duplicate_key = true;
        }
        *expect_key = false;
    }
    path.push(b'.');
    path.extend_from_slice(&k);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn get<'a>(r: &'a JsonResult, k: &str) -> Vec<&'a [u8]> {
        r.args
            .iter()
            .filter(|(n, _)| n == k.as_bytes())
            .map(|(_, v)| v.as_slice())
            .collect()
    }
    #[test]
    fn flattening() {
        let r = parse(br#"{"a":{"b":[1,"x'",{"c":null}]},"d":true}"#, 32, 100, 1 << 20);
        assert!(r.error.is_none(), "{:?}", r.error);
        assert_eq!(get(&r, "json.a.b.0"), vec![b"1".as_slice()]);
        assert_eq!(get(&r, "json.a.b.1"), vec![b"x'".as_slice()]);
        assert_eq!(get(&r, "json.a.b.2.c"), vec![b"".as_slice()]);
        assert_eq!(get(&r, "json.d"), vec![b"true".as_slice()]);
    }
    #[test]
    fn key_collision_keeps_both() {
        let r = parse(
            br#"{"account":{"role":"1' OR '1'='1"},"account.role":"safe"}"#,
            32,
            100,
            1 << 20,
        );
        assert!(r.name_collision);
        assert_eq!(get(&r, "json.account.role").len(), 2);
    }
    #[test]
    fn deep_nesting_is_an_error_not_a_crash() {
        let deep = "[".repeat(1_000_000);
        let r = parse(deep.as_bytes(), 64, 100, 1 << 20);
        assert!(r.error.unwrap().contains("deeper"));
    }
    #[test]
    fn errors() {
        for bad in [&b"{"[..], b"{\"a\" 1}", b"[1,]", b"{\"a\":tru}", b"\"x", b"1 2", b""] {
            assert!(
                parse(bad, 32, 100, 1 << 20).error.is_some(),
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
        for bad in [
            &b"1..2"[..],
            b"01",
            b"1e",
            b"1e+",
            b"-",
            b"+1",
            b".5",
            b"1.",
            b"-01",
            b"1e1.5",
            b"[01]",
            b"{\"a\":1..2}",
        ] {
            assert!(
                parse(bad, 32, 100, 1 << 20).error.is_some(),
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
        for good in [&b"0"[..], b"-0", b"123", b"-1.5e+10", b"1E-9", b"0.5", b"6.02e23"] {
            assert!(
                parse(good, 32, 100, 1 << 20).error.is_none(),
                "{:?}",
                String::from_utf8_lossy(good)
            );
        }
        assert!(parse(br#"{"a":1,"a":2}"#, 32, 100, 1 << 20).duplicate_key);
    }
}
