//! SecLang transformations (`t:` actions). Every function is total (never panics,
//! never fails) and returns `None` when the input is unchanged, so the caller can
//! avoid copying. Decoders map security-relevant Unicode look-alikes (fullwidth
//! forms, best-fit quotes/slashes) to their ASCII meaning so that encodings a
//! backend would normalize cannot be used to slip past the rules.

use crate::hash;
use std::borrow::Cow;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Transform {
    None,
    Lowercase,
    Uppercase,
    UrlDecode,
    UrlDecodeUni,
    UrlEncode,
    HtmlEntityDecode,
    JsDecode,
    CssDecode,
    Base64Decode,
    Base64DecodeExt,
    Base64Encode,
    HexDecode,
    HexEncode,
    CompressWhitespace,
    RemoveWhitespace,
    RemoveNulls,
    ReplaceNulls,
    RemoveComments,
    ReplaceComments,
    RemoveCommentsChar,
    NormalizePath,
    NormalizePathWin,
    CmdLine,
    Trim,
    TrimLeft,
    TrimRight,
    Length,
    Md5,
    Sha1,
    Utf8ToUnicode,
    EscapeSeqDecode,
    SqlHexDecode,
    ParityEven7bit,
    ParityOdd7bit,
    ParityZero7bit,
}

impl Transform {
    pub fn from_name(name: &str) -> Option<Transform> {
        use Transform::*;
        Some(match name.to_ascii_lowercase().as_str() {
            "none" => None,
            "lowercase" => Lowercase,
            "uppercase" => Uppercase,
            "urldecode" => UrlDecode,
            "urldecodeuni" => UrlDecodeUni,
            "urlencode" => UrlEncode,
            "htmlentitydecode" => HtmlEntityDecode,
            "jsdecode" => JsDecode,
            "cssdecode" => CssDecode,
            "base64decode" => Base64Decode,
            "base64decodeext" => Base64DecodeExt,
            "base64encode" => Base64Encode,
            "hexdecode" => HexDecode,
            "hexencode" => HexEncode,
            "compresswhitespace" => CompressWhitespace,
            "removewhitespace" => RemoveWhitespace,
            "removenulls" => RemoveNulls,
            "replacenulls" => ReplaceNulls,
            "removecomments" => RemoveComments,
            "replacecomments" => ReplaceComments,
            "removecommentschar" => RemoveCommentsChar,
            "normalizepath" | "normalisepath" => NormalizePath,
            "normalizepathwin" | "normalisepathwin" => NormalizePathWin,
            "cmdline" => CmdLine,
            "trim" => Trim,
            "trimleft" => TrimLeft,
            "trimright" => TrimRight,
            "length" => Length,
            "md5" => Md5,
            "sha1" => Sha1,
            "utf8tounicode" => Utf8ToUnicode,
            "escapeseqdecode" => EscapeSeqDecode,
            "sqlhexdecode" => SqlHexDecode,
            "parityeven7bit" => ParityEven7bit,
            "parityodd7bit" => ParityOdd7bit,
            "parityzero7bit" => ParityZero7bit,
            _ => return Option::None,
        })
    }

    pub fn apply<'a>(&self, input: &'a [u8]) -> Cow<'a, [u8]> {
        use Transform::*;
        let r = match self {
            None => Option::None,
            Lowercase => lowercase(input),
            Uppercase => uppercase(input),
            UrlDecode => url_decode(input, false),
            UrlDecodeUni => url_decode(input, true),
            UrlEncode => url_encode(input),
            HtmlEntityDecode => html_entity_decode(input),
            JsDecode => js_decode(input),
            CssDecode => css_decode(input),
            Base64Decode => Some(base64_decode(input, false)),
            Base64DecodeExt => Some(base64_decode(input, true)),
            Base64Encode => Some(base64_encode(input)),
            HexDecode => hex_decode(input),
            HexEncode => Some(hash::to_hex(input).into_bytes()),
            CompressWhitespace => compress_whitespace(input),
            RemoveWhitespace => remove_whitespace(input),
            RemoveNulls => {
                if input.contains(&0) {
                    filter(input, |b| b != 0)
                } else {
                    Option::None
                }
            }
            ReplaceNulls => {
                if input.contains(&0) {
                    Some(input.iter().map(|&b| if b == 0 { b' ' } else { b }).collect())
                } else {
                    Option::None
                }
            }
            RemoveComments => remove_comments(input),
            ReplaceComments => replace_comments(input),
            RemoveCommentsChar => remove_comments_char(input),
            NormalizePath => normalize_path(input, false),
            NormalizePathWin => normalize_path(input, true),
            CmdLine => cmd_line(input),
            Trim => trim(input, true, true),
            TrimLeft => trim(input, true, false),
            TrimRight => trim(input, false, true),
            Length => Some(input.len().to_string().into_bytes()),
            Md5 => Some(hash::md5(input).to_vec()),
            Sha1 => Some(hash::sha1(input).to_vec()),
            Utf8ToUnicode => utf8_to_unicode(input),
            EscapeSeqDecode => escape_seq_decode(input),
            SqlHexDecode => sql_hex_decode(input),
            ParityEven7bit => parity7bit(input, Parity::Even),
            ParityOdd7bit => parity7bit(input, Parity::Odd),
            ParityZero7bit => parity7bit(input, Parity::Zero),
        };
        // No final equality scan: a transform that returns Some has either
        // changed the bytes or produced an equal owned copy, which is
        // semantically identical for every caller and cheaper than a
        // full-length compare on every application.
        match r {
            Some(v) => Cow::Owned(v),
            Option::None => Cow::Borrowed(input),
        }
    }
}

/// Why a checked transform refused: the transaction deadline ran out
/// (transient -- the same request may succeed on retry) or the
/// deterministic expansion cap was exceeded (the same request exceeds
/// it on every retry). The evaluator answers those differently
/// (503 vs 403), so they must not share one error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CheckedError {
    Timeout,
    CapExceeded,
}

impl From<crate::budget::Timeout> for CheckedError {
    fn from(_: crate::budget::Timeout) -> CheckedError {
        CheckedError::Timeout
    }
}

/// Absolute ceiling on one checked transform output. A single expansive
/// step (hexEncode of a 40 MiB value) must be refused *before* it
/// allocates, not discovered after the copy: the deadline check alone
/// cannot stop one giant linear pass from overshooting the budget by
/// seconds and gigabytes.
pub const MAX_TRANSFORM_OUTPUT: usize = 64 << 20;
/// A checked chain may grow its input at most this many times (with a
/// floor, so small values keep working through ordinary expansive
/// chains, and the absolute ceiling above). Repeated hexEncode /
/// urlEncode / base64Encode in a rule is exponential growth from a
/// small attacker-controlled value; past the cap the chain fails
/// closed instead of materializing the expansion. This is the default
/// of `CorusTransformGrowthLimit`, for rulesets whose legitimate chains
/// grow large values further.
pub const MAX_CHAIN_GROWTH: usize = 32;
/// Upper bound accepted by `CorusTransformGrowthLimit` (the absolute
/// ceiling [`MAX_TRANSFORM_OUTPUT`] applies regardless).
pub const MAX_CHAIN_GROWTH_LIMIT: usize = 4096;
pub const MIN_CHAIN_OUTPUT: usize = 1 << 20;

impl Transform {
    /// Worst-case output size for `input_len`, used to refuse an
    /// expansive step before allocating its output. Shrinking and
    /// same-size transforms report the input size (case folding can
    /// expand a few Unicode code points, hence 2x there); the caller
    /// also checks the actual output, so an underestimate here can
    /// never let an over-cap value through.
    fn max_output(&self, input_len: usize) -> usize {
        use Transform::*;
        if matches!(self, Base64Encode) {
            return input_len.div_ceil(3).saturating_mul(4);
        }
        let (num, den, floor) = match self {
            HexEncode => (2, 1, 0),
            UrlEncode => (3, 1, 0),
            Utf8ToUnicode => (6, 1, 0),
            Lowercase | Uppercase => (2, 1, 0),
            Length => (1, 1, 20),
            Md5 => (1, 1, 16),
            Sha1 => (1, 1, 20),
            _ => (1, 1, 0),
        };
        input_len.saturating_mul(num).div_ceil(den).max(floor)
    }

    /// Like [`Transform::apply`], but a large input is never transformed
    /// past the transaction deadline: expiry before or after the (linear)
    /// pass is reported instead of silently finishing the work. An
    /// output past [`MAX_TRANSFORM_OUTPUT`] is refused up front
    /// (fail-closed).
    pub fn apply_checked<'a>(&self, input: &'a [u8]) -> Result<Cow<'a, [u8]>, crate::budget::Timeout> {
        self.apply_capped(input, MAX_TRANSFORM_OUTPUT)
            .map_err(|_| crate::budget::Timeout)
    }

    pub(crate) fn apply_checked_detailed<'a>(&self, input: &'a [u8]) -> Result<Cow<'a, [u8]>, CheckedError> {
        self.apply_capped(input, MAX_TRANSFORM_OUTPUT)
    }

    fn apply_capped<'a>(&self, input: &'a [u8], cap: usize) -> Result<Cow<'a, [u8]>, CheckedError> {
        if self.max_output(input.len()) > cap {
            return Err(CheckedError::CapExceeded);
        }
        if input.len() > 8192 {
            crate::budget::check()?;
        }
        let r = self.apply(input);
        if r.len() > cap {
            return Err(CheckedError::CapExceeded);
        }
        if input.len() > 8192 {
            crate::budget::check()?;
        }
        Ok(r)
    }
}

/// Applies a chain of transformations.
pub fn apply_chain<'a>(chain: &[Transform], input: &'a [u8]) -> Cow<'a, [u8]> {
    let mut cur: Cow<'a, [u8]> = Cow::Borrowed(input);
    for t in chain {
        cur = match cur {
            Cow::Borrowed(b) => t.apply(b),
            Cow::Owned(v) => match t.apply(&v) {
                Cow::Borrowed(_) => Cow::Owned(v),
                Cow::Owned(n) => Cow::Owned(n),
            },
        };
    }
    cur
}

/// Like [`apply_chain`], checking the transaction deadline between
/// transforms (and around each large one), so a long chain over a large
/// value stops at the budget instead of running to completion. Output
/// growth is capped at [`MAX_CHAIN_GROWTH`]x the chain input (floor
/// [`MIN_CHAIN_OUTPUT`], ceiling [`MAX_TRANSFORM_OUTPUT`]): an
/// expansive chain such as hexEncode repeated 20 times on a 1 KiB
/// value fails closed at the cap instead of materializing 1 GiB.
pub fn apply_chain_checked<'a>(chain: &[Transform], input: &'a [u8]) -> Result<Cow<'a, [u8]>, crate::budget::Timeout> {
    apply_chain_checked_with(chain, input, MAX_CHAIN_GROWTH)
}

/// [`apply_chain_checked`] with an explicit growth factor
/// (`CorusTransformGrowthLimit`).
pub fn apply_chain_checked_with<'a>(
    chain: &[Transform],
    input: &'a [u8],
    growth: usize,
) -> Result<Cow<'a, [u8]>, crate::budget::Timeout> {
    apply_chain_checked_detailed_with(chain, input, growth).map_err(|_| crate::budget::Timeout)
}

/// Detailed-error variant of [`apply_chain_checked_with`]: the cap and
/// the deadline stay distinct so the evaluator can answer them
/// differently (403 vs 503).
pub(crate) fn apply_chain_checked_detailed_with<'a>(
    chain: &[Transform],
    input: &'a [u8],
    growth: usize,
) -> Result<Cow<'a, [u8]>, CheckedError> {
    // Never below the input itself: shrinking transforms on an
    // already-large value must keep working; only growth is capped.
    let cap = input
        .len()
        .saturating_mul(growth.max(1))
        .clamp(MIN_CHAIN_OUTPUT, MAX_TRANSFORM_OUTPUT)
        .max(input.len());
    let mut cur: Cow<'a, [u8]> = Cow::Borrowed(input);
    for t in chain {
        cur = match cur {
            Cow::Borrowed(b) => t.apply_capped(b, cap)?,
            Cow::Owned(v) => match t.apply_capped(&v, cap)? {
                Cow::Borrowed(_) => Cow::Owned(v),
                Cow::Owned(n) => Cow::Owned(n),
            },
        };
    }
    Ok(cur)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Parity {
    Even,
    Odd,
    Zero,
}

/// ModSecurity `t:parity{Even,Odd,Zero}7bit`: replace the 8th bit of each
/// byte with the parity bit computed over its low 7 bits (zero parity
/// simply clears it). Returns `None` when no byte changes.
fn parity7bit(input: &[u8], kind: Parity) -> Option<Vec<u8>> {
    let map = |b: u8| -> u8 {
        let low = b & 0x7f;
        let bit = match kind {
            Parity::Zero => 0,
            Parity::Even => (low.count_ones() % 2) as u8,
            Parity::Odd => 1 - (low.count_ones() % 2) as u8,
        };
        low | (bit << 7)
    };
    if input.iter().all(|&b| map(b) == b) {
        Option::None
    } else {
        Some(input.iter().map(|&b| map(b)).collect())
    }
}

#[inline]
fn hexv(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn filter(input: &[u8], keep: impl Fn(u8) -> bool) -> Option<Vec<u8>> {
    if input.iter().all(|&b| keep(b)) {
        return None;
    }
    Some(input.iter().copied().filter(|&b| keep(b)).collect())
}

// SWAR prescans: the scalar `iter().any(...)` prescans cost several times
// the transform itself on clean input (the common case). These scan eight
// bytes per step with a handful of ops; `contains` (memchr) covers the
// single-byte cases.
const ONES: u64 = 0x0101_0101_0101_0101;
const HIGHS: u64 = 0x8080_8080_8080_8080;

#[inline]
fn has_zero_byte(x: u64) -> bool {
    x.wrapping_sub(ONES) & !x & HIGHS != 0
}

/// (any letter of the wanted case, any non-ASCII) in one SWAR pass. The
/// range test is exact for ASCII bytes; a non-ASCII byte may also set the
/// case flag, which is harmless because callers take the Unicode path
/// whenever the non-ASCII flag is set.
fn case_scan(input: &[u8], want_upper: bool) -> (bool, bool) {
    // b in A-Z iff (b+0x3F) sets the high bit and (b+0x25) does not;
    // a-z likewise with +0x1F / +0x05. Masked bytes cannot carry into
    // the next byte (max 0x7F+0x3F < 0x100).
    let (lo, hi) = if want_upper { (0x3F, 0x25) } else { (0x1F, 0x05) };
    let (mut case, mut nonascii) = (0u64, 0u64);
    let mut chunks = input.chunks_exact(8);
    for ch in &mut chunks {
        let Ok(arr) = <[u8; 8]>::try_from(ch) else {
            continue;
        };
        let x = u64::from_le_bytes(arr);
        let m = x & !HIGHS;
        nonascii |= x & HIGHS;
        case |= m.wrapping_add(ONES * lo) & !m.wrapping_add(ONES * hi) & HIGHS;
    }
    let (mut c, mut na) = (case != 0, nonascii != 0);
    for &b in chunks.remainder() {
        c |= if want_upper {
            b.is_ascii_uppercase()
        } else {
            b.is_ascii_lowercase()
        };
        na |= !b.is_ascii();
    }
    (c, na)
}

/// Whitespace prescan in one SWAR pass. `compress` triggers on
/// \t\n\r\v\f, NBSP, or a double space; `remove` on any whitespace
/// including a single space. A non-ASCII byte may false-positive the
/// range test, which only costs the transform's allocation.
fn whitespace_trigger(input: &[u8], compress: bool) -> bool {
    let mut prev_space = false;
    let mut chunks = input.chunks_exact(8);
    for ch in &mut chunks {
        let Ok(arr) = <[u8; 8]>::try_from(ch) else {
            continue;
        };
        let x = u64::from_le_bytes(arr);
        let m = x & !HIGHS;
        // b in 0x09..=0x0D (\t\n\v\f\r) via the masked-add range test.
        let range = m.wrapping_add(ONES * 0x77) & !m.wrapping_add(ONES * 0x72) & HIGHS;
        if range != 0 || has_zero_byte(x ^ ONES.wrapping_mul(0xa0)) {
            return true;
        }
        if compress {
            let y = x ^ ONES.wrapping_mul(b' ' as u64);
            let spaces = y.wrapping_sub(ONES) & !y & HIGHS;
            if spaces & (spaces << 8) != 0 || (prev_space && ch[0] == b' ') {
                return true;
            }
            prev_space = ch[7] == b' ';
        } else if has_zero_byte(x ^ ONES.wrapping_mul(b' ' as u64)) {
            return true;
        }
    }
    let r = chunks.remainder();
    if compress {
        (prev_space && r.first() == Some(&b' '))
            || r.iter()
                .any(|b| matches!(b, b'\t' | b'\n' | b'\r' | 0x0b | 0x0c | 0xa0))
            || r.windows(2).any(|w| w == b"  ")
    } else {
        r.iter().any(|&b| is_ws(b))
    }
}

fn push_utf8(out: &mut Vec<u8>, cp: u32) {
    let mut buf = [0u8; 4];
    match char::from_u32(cp) {
        Some(c) => out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes()),
        None => out.extend_from_slice("\u{FFFD}".as_bytes()),
    }
}

/// Maps a decoded code point to what backends commonly turn it into: fullwidth
/// ASCII (U+FF01..U+FF5E) and best-fit look-alikes become plain ASCII.
pub fn push_codepoint(out: &mut Vec<u8>, cp: u32) {
    let ascii = match cp {
        0..=0x7F => Some(cp as u8),
        0xFF01..=0xFF5E => Some((cp - 0xFEE0) as u8),
        0x2018 | 0x2019 | 0x201B | 0x2032 | 0x02B9 | 0x02BC | 0x02C8 => Some(b'\''),
        0x201C | 0x201D | 0x201F | 0x2033 | 0x02BA | 0x02DD => Some(b'"'),
        0x2215 | 0x2044 | 0x29F8 => Some(b'/'),
        0x2216 | 0xFE68 | 0x29F5 | 0x29F9 => Some(b'\\'),
        0x00AB | 0x2039 | 0xFE64 | 0x2329 | 0x27E8 | 0x3008 => Some(b'<'),
        0x00BB | 0x203A | 0xFE65 | 0x232A | 0x27E9 | 0x3009 => Some(b'>'),
        0xFE59 => Some(b'('),
        0xFE5A => Some(b')'),
        0xFE54 => Some(b';'),
        0x2024 | 0xFE52 => Some(b'.'),
        _ => None,
    };
    match ascii {
        Some(b) => out.push(b),
        None => push_utf8(out, cp),
    }
}

fn lowercase(input: &[u8]) -> Option<Vec<u8>> {
    let (upper, nonascii) = case_scan(input, true);
    if !nonascii {
        return upper.then(|| input.to_ascii_lowercase());
    }
    // Unicode lowercase, then fold look-alikes a normalizing backend
    // (NFKC / case-folding collation) would turn into ASCII: fullwidth
    // forms, long s (U+017F -> s), Kelvin sign (U+212A -> k via lowercase).
    let mut out = Vec::with_capacity(input.len());
    for chunk in input.utf8_chunks() {
        for c in chunk.valid().chars() {
            for lc in c.to_lowercase() {
                if lc == '\u{17f}' {
                    out.push(b's');
                } else {
                    push_codepoint(&mut out, lc as u32);
                }
            }
        }
        out.extend_from_slice(chunk.invalid());
    }
    (out.as_slice() != input).then_some(out)
}

fn uppercase(input: &[u8]) -> Option<Vec<u8>> {
    let (lower, nonascii) = case_scan(input, false);
    if !nonascii {
        return lower.then(|| input.to_ascii_uppercase());
    }
    let mut out = Vec::with_capacity(input.len());
    for chunk in input.utf8_chunks() {
        for c in chunk.valid().chars() {
            for uc in c.to_uppercase() {
                push_codepoint(&mut out, uc as u32);
            }
        }
        out.extend_from_slice(chunk.invalid());
    }
    (out.as_slice() != input).then_some(out)
}

/// Shared by t:urlDecode and the argument parsers.
pub fn url_decode_bytes(input: &[u8], plus_as_space: bool, unicode: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        // Copy the plain span up to the next escape in one slice copy
        // instead of pushing byte by byte.
        let span = input[i..]
            .iter()
            .position(|&c| c == b'%' || (plus_as_space && c == b'+'))
            .unwrap_or(input.len() - i);
        out.extend_from_slice(&input[i..i + span]);
        i += span;
        if i >= input.len() {
            break;
        }
        let c = input[i];
        if c == b'%' {
            if unicode && i + 5 < input.len() && (input[i + 1] == b'u' || input[i + 1] == b'U') {
                let h = (
                    hexv(input[i + 2]),
                    hexv(input[i + 3]),
                    hexv(input[i + 4]),
                    hexv(input[i + 5]),
                );
                if let (Some(a), Some(b), Some(d), Some(e)) = h {
                    let cp = ((a as u32 * 16 + b as u32) * 16 + d as u32) * 16 + e as u32;
                    push_codepoint(&mut out, cp);
                    i += 6;
                    continue;
                }
            }
            if let (Some(a), Some(b)) = (
                input.get(i + 1).copied().and_then(hexv),
                input.get(i + 2).copied().and_then(hexv),
            ) {
                out.push(a * 16 + b);
                i += 3;
                continue;
            }
            out.push(c);
            i += 1;
        } else {
            // '+' with plus_as_space (the only other span stopper)
            out.push(b' ');
            i += 1;
        }
    }
    out
}

fn url_decode(input: &[u8], unicode: bool) -> Option<Vec<u8>> {
    if !input.contains(&b'%') && !input.contains(&b'+') {
        return None;
    }
    Some(url_decode_bytes(input, true, unicode))
}

fn url_encode(input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3);
    for &b in input {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'*') {
            out.push(b);
        } else if b == b' ' {
            out.push(b'+');
        } else {
            out.push(b'%');
            out.extend_from_slice(hash::to_hex(&[b]).as_bytes());
        }
    }
    Some(out)
}

const ENTITIES: &[(&[u8], u32)] = &[
    (b"quot", 34),
    (b"amp", 38),
    (b"lt", 60),
    (b"gt", 62),
    (b"apos", 39),
    (b"nbsp", 160),
    (b"colon", 58),
    (b"lpar", 40),
    (b"rpar", 41),
    (b"sol", 47),
    (b"bsol", 92),
    (b"Tab", 9),
    (b"NewLine", 10),
    (b"UnderBar", 95),
    (b"VerticalBar", 124),
    (b"DoubleVerticalBar", 124),
    (b"ensp", 32),
    (b"emsp", 32),
    (b"thinsp", 32),
    (b"hairsp", 32),
    (b"ThickSpace", 32),
    (b"MediumSpace", 32),
    (b"excl", 33),
    (b"num", 35),
    (b"dollar", 36),
    (b"percnt", 37),
    (b"ast", 42),
    (b"plus", 43),
    (b"comma", 44),
    (b"period", 46),
    (b"semi", 59),
    (b"equals", 61),
    (b"quest", 63),
    (b"commat", 64),
    (b"lsqb", 91),
    (b"lbrack", 91),
    (b"rsqb", 93),
    (b"rbrack", 93),
    (b"lcub", 123),
    (b"lbrace", 123),
    (b"rcub", 125),
    (b"rbrace", 125),
    (b"verbar", 124),
    (b"vert", 124),
    (b"grave", 96),
    (b"Hat", 94),
    (b"lowbar", 95),
    (b"hyphen", 45),
    (b"dash", 8208),
    (b"lsquo", 8216),
    (b"rsquo", 8217),
    (b"ldquo", 8220),
    (b"rdquo", 8221),
    (b"laquo", 171),
    (b"raquo", 187),
    (b"QUOT", 34),
    (b"AMP", 38),
    (b"LT", 60),
    (b"GT", 62),
];

fn html_entity_decode(input: &[u8]) -> Option<Vec<u8>> {
    if !input.contains(&b'&') {
        return None;
    }
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] != b'&' {
            let span = input[i..].iter().position(|&c| c == b'&').unwrap_or(input.len() - i);
            out.extend_from_slice(&input[i..i + span]);
            i += span;
            continue;
        }
        let rest = &input[i + 1..];
        if rest.first() == Some(&b'#') {
            let (hex, mut j) = match rest.get(1) {
                Some(b'x') | Some(b'X') => (true, 2),
                _ => (false, 1),
            };
            let start = j;
            let mut v: u64 = 0;
            while j < rest.len() {
                let d = if hex {
                    hexv(rest[j])
                } else {
                    rest[j].is_ascii_digit().then(|| rest[j] - b'0')
                };
                match d {
                    Some(d) => {
                        v = (v * if hex { 16 } else { 10 } + d as u64).min(0x110000);
                        j += 1;
                    }
                    None => break,
                }
            }
            if j > start {
                if rest.get(j) == Some(&b';') {
                    j += 1;
                }
                push_codepoint(&mut out, if v > 0x10FFFF { 0xFFFD } else { v as u32 });
                i += 1 + j;
                continue;
            }
        } else {
            let mut matched = false;
            for (name, cp) in ENTITIES {
                // First-byte gate; list order (hence the comma/commat
                // prefix resolution) is unchanged for candidates.
                if rest.first() == Some(&name[0]) && rest.len() >= name.len() && &rest[..name.len()] == *name {
                    let mut adv = 1 + name.len();
                    if rest.get(name.len()) == Some(&b';') {
                        adv += 1;
                    }
                    push_codepoint(&mut out, *cp);
                    i += adv;
                    matched = true;
                    break;
                }
            }
            if matched {
                continue;
            }
        }
        out.push(b'&');
        i += 1;
    }
    Some(out)
}

fn js_decode(input: &[u8]) -> Option<Vec<u8>> {
    if !input.contains(&b'\\') {
        return None;
    }
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    let n = input.len();
    while i < n {
        if input[i] != b'\\' || i + 1 >= n {
            out.push(input[i]);
            i += 1;
            continue;
        }
        let c = input[i + 1];
        match c {
            b'x' | b'X' if i + 3 < n => {
                if let (Some(a), Some(b)) = (hexv(input[i + 2]), hexv(input[i + 3])) {
                    push_codepoint(&mut out, (a * 16 + b) as u32);
                    i += 4;
                } else {
                    out.push(c);
                    i += 2;
                }
            }
            b'u' | b'U' => {
                if input.get(i + 2) == Some(&b'{') {
                    let mut j = i + 3;
                    let mut v: u32 = 0;
                    while j < n && j < i + 11 {
                        match hexv(input[j]) {
                            Some(d) => {
                                v = v * 16 + d as u32;
                                j += 1;
                            }
                            None => break,
                        }
                    }
                    if j > i + 3 && input.get(j) == Some(&b'}') && v <= 0x10FFFF {
                        push_codepoint(&mut out, v);
                        i = j + 1;
                        continue;
                    }
                    out.push(c);
                    i += 2;
                    continue;
                }
                let h = |k: usize| -> Option<u32> {
                    let s = input.get(k..k + 4)?;
                    s.iter().try_fold(0u32, |a, &x| hexv(x).map(|d| a * 16 + d as u32))
                };
                match h(i + 2) {
                    Some(hi)
                        if (0xD800..0xDC00).contains(&hi)
                            && input.get(i + 6) == Some(&b'\\')
                            && matches!(input.get(i + 7), Some(b'u') | Some(b'U')) =>
                    {
                        match h(i + 8) {
                            Some(lo) if (0xDC00..0xE000).contains(&lo) => {
                                push_codepoint(&mut out, 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00));
                                i += 12;
                            }
                            _ => {
                                push_codepoint(&mut out, 0xFFFD);
                                i += 6;
                            }
                        }
                    }
                    Some(v) => {
                        push_codepoint(&mut out, v);
                        i += 6;
                    }
                    None => {
                        out.push(c);
                        i += 2;
                    }
                }
            }
            b'0'..=b'7' => {
                // Octal escape: up to 3 digits, value <= 0o377. (The backslash is NOT part
                // of the number.)
                let mut v: u32 = 0;
                let mut j = i + 1;
                while j < n && j < i + 4 && (b'0'..=b'7').contains(&input[j]) {
                    let nv = v * 8 + (input[j] - b'0') as u32;
                    if nv > 0o377 {
                        break;
                    }
                    v = nv;
                    j += 1;
                }
                out.push(v as u8);
                i = j;
            }
            b'a' => {
                out.push(7);
                i += 2;
            }
            b'b' => {
                out.push(8);
                i += 2;
            }
            b'f' => {
                out.push(12);
                i += 2;
            }
            b'n' => {
                out.push(10);
                i += 2;
            }
            b'r' => {
                out.push(13);
                i += 2;
            }
            b't' => {
                out.push(9);
                i += 2;
            }
            b'v' => {
                out.push(11);
                i += 2;
            }
            _ => {
                out.push(c);
                i += 2;
            }
        }
    }
    Some(out)
}

fn css_decode(input: &[u8]) -> Option<Vec<u8>> {
    if !input.contains(&b'\\') {
        return None;
    }
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    let n = input.len();
    while i < n {
        if input[i] != b'\\' {
            out.push(input[i]);
            i += 1;
            continue;
        }
        if i + 1 >= n {
            i += 1; // trailing backslash is dropped (as ModSecurity)
            continue;
        }
        let mut j = i + 1;
        let mut v: u32 = 0;
        while j < n && j < i + 7 {
            match hexv(input[j]) {
                Some(d) => {
                    v = v * 16 + d as u32;
                    j += 1;
                }
                None => break,
            }
        }
        if j > i + 1 {
            push_codepoint(&mut out, if v > 0x10FFFF || v == 0 { 0xFFFD } else { v });
            if j < n && matches!(input[j], b' ' | b'\t' | b'\n' | b'\r' | 0x0c) {
                j += 1;
            }
            i = j;
        } else if input[i + 1] == b'\n' {
            i += 2;
        } else {
            out.push(input[i + 1]);
            i += 2;
        }
    }
    Some(out)
}

fn b64val(c: u8, ext: bool) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        b'-' if ext => Some(62),
        b'_' if ext => Some(63),
        _ => None,
    }
}

/// base64Decode stops at the first invalid byte; base64DecodeExt skips invalid
/// bytes and also accepts the URL-safe alphabet.
pub fn base64_decode(input: &[u8], ext: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for &c in input {
        if matches!(c, b' ' | b'\t' | b'\r' | b'\n') {
            // MIME line wrapping: a decoder that skips whitespace sees the
            // whole payload, so inspection must not stop at the first wrap.
            continue;
        }
        if c == b'=' {
            if ext {
                continue;
            }
            break;
        }
        match b64val(c, ext) {
            Some(v) => {
                acc = (acc << 6) | v as u32;
                bits += 6;
                if bits >= 8 {
                    bits -= 8;
                    out.push((acc >> bits) as u8);
                    acc &= (1 << bits) - 1;
                }
            }
            None => {
                if ext {
                    continue;
                }
                break;
            }
        }
    }
    out
}

fn base64_encode(input: &[u8]) -> Vec<u8> {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::with_capacity(input.len().div_ceil(3) * 4);
    for ch in input.chunks(3) {
        let b = [ch[0], *ch.get(1).unwrap_or(&0), *ch.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(T[(n >> 18) as usize & 63]);
        out.push(T[(n >> 12) as usize & 63]);
        out.push(if ch.len() > 1 { T[(n >> 6) as usize & 63] } else { b'=' });
        out.push(if ch.len() > 2 { T[n as usize & 63] } else { b'=' });
    }
    out
}

fn hex_decode(input: &[u8]) -> Option<Vec<u8>> {
    // Whitespace between byte pairs is skipped (hex dumps / wrapped
    // payloads), not a stop: stopping inspected only the first chunk.
    let filtered: Vec<u8>;
    let input = if input.iter().any(|b| b.is_ascii_whitespace()) {
        filtered = input.iter().copied().filter(|b| !b.is_ascii_whitespace()).collect();
        &filtered[..]
    } else {
        input
    };
    let mut out = Vec::with_capacity(input.len() / 2);
    for pair in input.chunks(2) {
        match (
            pair.first().copied().and_then(hexv),
            pair.get(1).copied().and_then(hexv),
        ) {
            (Some(a), Some(b)) => out.push(a * 16 + b),
            _ => break,
        }
    }
    Some(out)
}

#[inline]
fn is_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c | 0xa0)
}

/// Length of a whitespace sequence at input[i..] (also UTF-8 NBSP C2 A0), 0 if none.
#[inline]
fn ws_len(input: &[u8], i: usize) -> usize {
    if is_ws(input[i]) {
        1
    } else if input[i] == 0xC2 && input.get(i + 1) == Some(&0xA0) {
        2
    } else {
        0
    }
}

fn compress_whitespace(input: &[u8]) -> Option<Vec<u8>> {
    let simple = !whitespace_trigger(input, true);
    if simple {
        return None;
    }
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    let mut in_ws = false;
    while i < input.len() {
        let l = ws_len(input, i);
        if l > 0 {
            if !in_ws {
                out.push(b' ');
                in_ws = true;
            }
            i += l;
        } else {
            out.push(input[i]);
            in_ws = false;
            i += 1;
        }
    }
    Some(out)
}

fn remove_whitespace(input: &[u8]) -> Option<Vec<u8>> {
    if !whitespace_trigger(input, false) {
        return None;
    }
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let l = ws_len(input, i);
        if l > 0 {
            i += l;
        } else {
            out.push(input[i]);
            i += 1;
        }
    }
    Some(out)
}

fn starts(input: &[u8], i: usize, pat: &[u8]) -> bool {
    input.len() >= i + pat.len() && &input[i..i + pat.len()] == pat
}

/// True if any pattern occurs in `input`. One SWAR pass finds candidate
/// positions (a pattern's first byte); only those are verified, instead of
/// a scalar `windows()` scan per pattern.
fn has_any(input: &[u8], pats: &[&[u8]]) -> bool {
    let mut firsts = [0u8; 8];
    let mut nf = 0;
    for p in pats {
        if let Some(&f) = p.first() {
            if !firsts[..nf].contains(&f) && nf < firsts.len() {
                firsts[nf] = f;
                nf += 1;
            }
        }
    }
    let firsts = &firsts[..nf];
    let verify = |i: usize| firsts.contains(&input[i]) && pats.iter().any(|p| starts(input, i, p));
    // Pre-multiplied first bytes, matched by count so the chunk loop has
    // no iterator/bounds overhead.
    let m = [
        ONES.wrapping_mul(firsts.first().copied().unwrap_or(0) as u64),
        ONES.wrapping_mul(firsts.get(1).copied().unwrap_or(0) as u64),
        ONES.wrapping_mul(firsts.get(2).copied().unwrap_or(0) as u64),
        ONES.wrapping_mul(firsts.get(3).copied().unwrap_or(0) as u64),
    ];
    let mut base = 0;
    let mut chunks = input.chunks_exact(8);
    for ch in &mut chunks {
        let Ok(arr) = <[u8; 8]>::try_from(ch) else {
            continue;
        };
        let x = u64::from_le_bytes(arr);
        let candidate = match nf {
            0 => false,
            1 => has_zero_byte(x ^ m[0]),
            2 => has_zero_byte(x ^ m[0]) || has_zero_byte(x ^ m[1]),
            3 => has_zero_byte(x ^ m[0]) || has_zero_byte(x ^ m[1]) || has_zero_byte(x ^ m[2]),
            _ => {
                has_zero_byte(x ^ m[0])
                    || has_zero_byte(x ^ m[1])
                    || has_zero_byte(x ^ m[2])
                    || has_zero_byte(x ^ m[3])
                    || firsts[4..]
                        .iter()
                        .any(|&b| has_zero_byte(x ^ ONES.wrapping_mul(b as u64)))
            }
        };
        if candidate && (base..base + 8).any(verify) {
            return true;
        }
        base += 8;
    }
    (base..input.len()).any(verify)
}

fn remove_comments(input: &[u8]) -> Option<Vec<u8>> {
    // `<!--` needs no prescan entry: it contains `--`.
    if !input.contains(&b'#') && !has_any(input, &[b"/*", b"--"]) {
        return None;
    }
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    let mut in_c = false;
    while i < input.len() {
        if !in_c {
            if starts(input, i, b"/*!") {
                // MySQL conditional comment: the content EXECUTES. Expose
                // it (dropping the /*!version and */ markers) instead of
                // removing the payload from the inspected value.
                i += 3;
                while i < input.len() && input[i].is_ascii_digit() {
                    i += 1;
                }
                while i < input.len() && !starts(input, i, b"*/") {
                    out.push(input[i]);
                    i += 1;
                }
                i = (i + 2).min(input.len());
                out.push(b' ');
            } else if starts(input, i, b"/*") {
                in_c = true;
                i += 2;
            } else if starts(input, i, b"<!--") {
                in_c = true;
                i += 4;
            } else if starts(input, i, b"--") || input[i] == b'#' {
                // Line comment: only to end of line. Truncating the rest
                // of the value hid executable code after the newline.
                out.push(b' ');
                while i < input.len() && input[i] != b'\n' {
                    i += 1;
                }
            } else {
                out.push(input[i]);
                i += 1;
            }
        } else if starts(input, i, b"*/") {
            in_c = false;
            i += 2;
        } else if starts(input, i, b"-->") {
            in_c = false;
            i += 3;
        } else {
            i += 1;
        }
    }
    if in_c {
        out.push(b' ');
    }
    Some(out)
}

fn replace_comments(input: &[u8]) -> Option<Vec<u8>> {
    if !has_any(input, &[b"/*"]) {
        return None;
    }
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    let mut in_c = false;
    while i < input.len() {
        if !in_c {
            if starts(input, i, b"/*!") {
                i += 3;
                while i < input.len() && input[i].is_ascii_digit() {
                    i += 1;
                }
                while i < input.len() && !starts(input, i, b"*/") {
                    out.push(input[i]);
                    i += 1;
                }
                i = (i + 2).min(input.len());
                out.push(b' ');
            } else if starts(input, i, b"/*") {
                in_c = true;
                i += 2;
            } else {
                out.push(input[i]);
                i += 1;
            }
        } else if starts(input, i, b"*/") {
            in_c = false;
            out.push(b' ');
            i += 2;
        } else {
            i += 1;
        }
    }
    if in_c {
        out.push(b' ');
    }
    Some(out)
}

fn remove_comments_char(input: &[u8]) -> Option<Vec<u8>> {
    if !input.contains(&b'#') && !has_any(input, &[b"/*", b"*/", b"--"]) {
        return None;
    }
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if starts(input, i, b"<!--") {
            i += 4;
        } else if starts(input, i, b"-->") {
            i += 3;
        } else if starts(input, i, b"/*") || starts(input, i, b"*/") || starts(input, i, b"--") {
            i += 2;
        } else if input[i] == b'#' {
            i += 1;
        } else {
            out.push(input[i]);
            i += 1;
        }
    }
    Some(out)
}

fn normalize_path(input: &[u8], win: bool) -> Option<Vec<u8>> {
    if input.is_empty() {
        return None;
    }
    let dotty = input.first() == Some(&b'.') || input.contains(&b';') || has_any(input, &[b"//", b"/."]);
    let winny = win
        && (input.contains(&b'\\')
            || input.contains(&b':')
            || has_any(input, &[b". ", b" /", b"./"])
            || input.ends_with(b".")
            || input.ends_with(b" "));
    if !dotty && !winny {
        return None;
    }
    let src: Cow<'_, [u8]> = if win && input.contains(&b'\\') {
        Cow::Owned(input.iter().map(|&b| if b == b'\\' { b'/' } else { b }).collect())
    } else {
        Cow::Borrowed(input)
    };
    let absolute = src.first() == Some(&b'/');
    let trailing = src.last() == Some(&b'/')
        || src.ends_with(b"/.")
        || src.ends_with(b"/..")
        || &src[..] == b"."
        || &src[..] == b"..";
    let mut stack: Vec<Vec<u8>> = Vec::new();
    for seg in src.split(|&b| b == b'/') {
        // Servlet containers strip ;path-params per segment before
        // routing (/a/..;/admin -> /admin, /admin;.css -> /admin).
        let seg = match seg.iter().position(|&b| b == b';') {
            Some(p) => &seg[..p],
            None => seg,
        };
        let mut seg = seg.to_vec();
        if win && seg != b"." && seg != b".." {
            // Windows: strip ADS suffix (file::$DATA) and trailing dots/spaces.
            let lower = seg.to_ascii_lowercase();
            if let Some(p) = lower.windows(7).position(|w| w == b"::$data") {
                seg.truncate(p);
            } else if let Some(p) = lower.windows(6).position(|w| w == b":$data") {
                seg.truncate(p);
            }
            while seg.len() > 1 && matches!(seg.last(), Some(b'.') | Some(b' ')) {
                seg.pop();
            }
        }
        match &seg[..] {
            b"" | b"." => {}
            b".." => {
                if stack.last().is_some_and(|s| s != b"..") {
                    stack.pop();
                } else if !absolute {
                    stack.push(seg);
                }
            }
            _ => stack.push(seg),
        }
    }
    let mut out = Vec::with_capacity(src.len());
    if absolute {
        out.push(b'/');
    }
    out.extend_from_slice(&stack.join(&b'/'));
    if trailing && !stack.is_empty() {
        out.push(b'/');
    }
    Some(out)
}

fn cmd_line(input: &[u8]) -> Option<Vec<u8>> {
    // Fold fullwidth/look-alike code points first: a normalizing backend
    // (NFKC, best-fit collation) turns U+FF3C into '\' and U+FF0F into
    // '/', so shell syntax spelled fullwidth must normalize identically
    // to its ASCII spelling or it walks past cmdLine rules.
    if input.iter().any(|b| !b.is_ascii()) {
        let mut folded = Vec::with_capacity(input.len());
        for chunk in input.utf8_chunks() {
            for c in chunk.valid().chars() {
                push_codepoint(&mut folded, c as u32);
            }
            folded.extend_from_slice(chunk.invalid());
        }
        if folded.as_slice() != input {
            return Some(cmd_line(&folded).unwrap_or(folded));
        }
    }
    // Scalar prescan kept: the trigger set is too wide for SWAR to win here.
    let clean = input.first() != Some(&b' ')
        && !input.iter().enumerate().any(|(i, &b)| {
            b.is_ascii_uppercase()
                || matches!(
                    b,
                    b'\\' | b'"' | b'\'' | b'^' | b'`' | b',' | b';' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c
                )
                || (b == b' ' && matches!(input.get(i + 1), Some(b' ') | Some(b'/') | Some(b'(') | None))
        });
    if clean {
        return None;
    }
    let mut out = Vec::with_capacity(input.len());
    let mut pending_space = false;
    for &b in input {
        let b = b.to_ascii_lowercase();
        match b {
            b'\\' | b'"' | b'\'' | b'^' | b'`' => {}
            b',' | b';' | b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c => pending_space = true,
            b'/' | b'(' => {
                pending_space = false;
                out.push(b);
            }
            _ => {
                if pending_space && !out.is_empty() {
                    out.push(b' ');
                }
                pending_space = false;
                out.push(b);
            }
        }
    }
    Some(out)
}

fn trim(input: &[u8], left: bool, right: bool) -> Option<Vec<u8>> {
    let ws = |b: &u8| matches!(*b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c | 0);
    let mut s = 0;
    let mut e = input.len();
    if left {
        while s < e && ws(&input[s]) {
            s += 1;
        }
    }
    if right {
        while e > s && ws(&input[e - 1]) {
            e -= 1;
        }
    }
    if s == 0 && e == input.len() {
        None
    } else {
        Some(input[s..e].to_vec())
    }
}

fn utf8_to_unicode(input: &[u8]) -> Option<Vec<u8>> {
    if input.is_ascii() {
        return None;
    }
    let mut out = Vec::with_capacity(input.len() * 2);
    for chunk in input.utf8_chunks() {
        for c in chunk.valid().chars() {
            if (c as u32) < 0x80 {
                out.push(c as u8);
            } else {
                out.extend_from_slice(format!("%u{:04x}", c as u32).as_bytes());
            }
        }
        out.extend_from_slice(chunk.invalid());
    }
    Some(out)
}

fn escape_seq_decode(input: &[u8]) -> Option<Vec<u8>> {
    if !input.contains(&b'\\') {
        return None;
    }
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    let n = input.len();
    while i < n {
        if input[i] != b'\\' || i + 1 >= n {
            out.push(input[i]);
            i += 1;
            continue;
        }
        let c = input[i + 1];
        let simple = match c {
            b'a' => Some(7),
            b'b' => Some(8),
            b'f' => Some(12),
            b'n' => Some(10),
            b'r' => Some(13),
            b't' => Some(9),
            b'v' => Some(11),
            b'\\' | b'?' | b'\'' | b'"' => Some(c),
            _ => None,
        };
        if let Some(v) = simple {
            out.push(v);
            i += 2;
            continue;
        }
        if c == b'x' || c == b'X' {
            if let (Some(a), Some(b)) = (
                input.get(i + 2).copied().and_then(hexv),
                input.get(i + 3).copied().and_then(hexv),
            ) {
                out.push(a * 16 + b);
                i += 4;
                continue;
            }
        }
        if (b'0'..=b'7').contains(&c) {
            let mut v: u32 = 0;
            let mut j = i + 1;
            while j < n && j < i + 4 && (b'0'..=b'7').contains(&input[j]) {
                v = v * 8 + (input[j] - b'0') as u32;
                j += 1;
            }
            out.push((v & 0xFF) as u8);
            i = j;
            continue;
        }
        out.push(input[i]);
        out.push(c);
        i += 2;
    }
    Some(out)
}

fn sql_hex_decode(input: &[u8]) -> Option<Vec<u8>> {
    if !has_any(input, &[b"0x", b"0X", b"x'", b"X'"]) {
        return None;
    }
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    let mut changed = false;
    while i < input.len() {
        if input[i] == b'0'
            && matches!(input.get(i + 1), Some(b'x') | Some(b'X'))
            && input.get(i + 2).copied().and_then(hexv).is_some()
            && input.get(i + 3).copied().and_then(hexv).is_some()
        {
            let mut j = i + 2;
            while let (Some(a), Some(b)) = (
                input.get(j).copied().and_then(hexv),
                input.get(j + 1).copied().and_then(hexv),
            ) {
                out.push(a * 16 + b);
                j += 2;
            }
            i = j;
            changed = true;
        } else if matches!(input[i], b'x' | b'X')
            && input.get(i + 1) == Some(&b'\'')
            && input.get(i + 2).copied().and_then(hexv).is_some()
            && input.get(i + 3).copied().and_then(hexv).is_some()
        {
            // SQL hex literal X'756e696f6e' (= "union" in MySQL/Postgres).
            let mut j = i + 2;
            while let (Some(a), Some(b)) = (
                input.get(j).copied().and_then(hexv),
                input.get(j + 1).copied().and_then(hexv),
            ) {
                out.push(a * 16 + b);
                j += 2;
            }
            if input.get(j) == Some(&b'\'') {
                j += 1;
            }
            i = j;
            changed = true;
        } else {
            out.push(input[i]);
            i += 1;
        }
    }
    if changed {
        Some(out)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::Transform::*;
    use super::*;

    fn t(tr: Transform, s: &[u8]) -> Vec<u8> {
        tr.apply(s).into_owned()
    }

    #[test]
    fn decoders() {
        assert_eq!(t(UrlDecode, b"a%27+b%2"), b"a' b%2");
        assert_eq!(t(UrlDecodeUni, b"%u0027%uff1c"), b"'<");
        assert_eq!(t(HtmlEntityDecode, b"&lt;&#x3c&#0000060;&#39;&quot"), b"<<<'\"");
        assert_eq!(t(JsDecode, b"\\x3c\\u003c\\74\\u{3c}\\'"), b"<<<<'");
        // Regression: octal escapes must decode, not become NUL.
        assert_eq!(t(JsDecode, b"\\141\\154\\145\\162\\164"), b"alert");
        assert_eq!(t(JsDecode, b"\\uD83D\\uDE00"), "\u{1F600}".as_bytes());
        assert_eq!(t(CssDecode, b"\\3c script\\3e"), b"<script>");
        assert_eq!(t(Base64Decode, b"PHNjcmlwdD4="), b"<script>");
        assert_eq!(t(Base64DecodeExt, b"PHN*jcml$wdD4"), b"<script>");
        assert_eq!(t(HexDecode, b"3c73"), b"<s");
        assert_eq!(t(SqlHexDecode, b"select 0x61646d696e"), b"select admin");
        assert_eq!(t(EscapeSeqDecode, b"\\x41\\101\\n"), b"AA\n");
    }

    #[test]
    fn normalizers() {
        assert_eq!(t(NormalizePath, b"/a/./b/../../../etc//passwd"), b"/etc/passwd");
        assert_eq!(t(NormalizePath, b"a/b/"), b"a/b/");
        assert_eq!(t(NormalizePathWin, b"\\a\\..\\b\\x.php::$DATA"), b"/b/x.php");
        assert_eq!(t(NormalizePathWin, b"/up/shell.php. . "), b"/up/shell.php");
        assert_eq!(t(CmdLine, b"c^a\"t /e't'c/p\\asswd ; ls ,x"), b"cat/etc/passwd ls x");
        assert_eq!(t(CompressWhitespace, b"a \t\n b\xc2\xa0c"), b"a b c");
        assert_eq!(t(RemoveWhitespace, b" a b "), b"ab");
        assert_eq!(
            t(RemoveComments, b"un/**/ion sel<!--x-->ect -- rest"),
            b"union select  "
        );
        assert_eq!(t(ReplaceComments, b"un/**/ion"), b"un ion");
        assert_eq!(t(RemoveCommentsChar, b"a/*b*/c--d#e"), b"abcde");
        assert_eq!(t(Trim, b" \t x \n"), b"x");
        assert_eq!(t(Length, b"abcd"), b"4");
        assert_eq!(t(Lowercase, "SÉLECT".as_bytes()), "sélect".as_bytes());
        assert_eq!(t(Utf8ToUnicode, "é".as_bytes()), b"%u00e9");
    }

    #[test]
    fn prescan_boundaries() {
        // SWAR prescans must agree with the scalar semantics at every offset.
        for off in 0..40 {
            let mut v = vec![b'a'; 64];
            v[off] = b'Z';
            assert_eq!(t(Lowercase, &v)[off], b'z', "lowercase @{off}");
            let mut v = vec![b'A'; 64];
            v[off] = b'z';
            assert_eq!(t(Uppercase, &v)[off], b'Z', "uppercase @{off}");
            let mut v = vec![b'a'; 64];
            v[off] = b'%';
            v[off + 1] = b'4';
            v[off + 2] = b'1';
            assert!(t(UrlDecodeUni, &v).contains(&b'A'), "urldecode @{off}");
            let mut v = vec![b'a'; 64];
            v[off] = b'/';
            v[off + 1] = b'*';
            v[off + 2] = b'x';
            v[off + 3] = b'*';
            v[off + 4] = b'/';
            assert_eq!(t(RemoveComments, &v).len(), 59, "comments @{off}");
            let mut v = vec![b'a'; 64];
            v[off] = b' ';
            v[off + 1] = b' ';
            assert_eq!(t(CompressWhitespace, &v).len(), 63, "compress @{off}");
        }
        // clean inputs stay borrowed (no allocation, no change)
        let clean = vec![b'a'; 4096];
        assert!(matches!(Lowercase.apply(&clean), Cow::Borrowed(_)));
        assert!(matches!(UrlDecodeUni.apply(&clean), Cow::Borrowed(_)));
        assert!(matches!(RemoveComments.apply(&clean), Cow::Borrowed(_)));
        assert_eq!(t(Lowercase, "SÉLECT".as_bytes()), "sélect".as_bytes());
        assert_eq!(t(Lowercase, "déjà".as_bytes()), "déjà".as_bytes());
    }

    #[test]
    fn total_on_garbage() {
        let mut seed = 0x1234_5678u64;
        for len in 0..200 {
            let v: Vec<u8> = (0..len)
                .map(|_| {
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    b"%u\\&#x;0123456789abcdefABCDEF/.:-*<!>"[(seed % 36) as usize]
                })
                .collect();
            for tr in [
                UrlDecode,
                UrlDecodeUni,
                HtmlEntityDecode,
                JsDecode,
                CssDecode,
                Base64Decode,
                Base64DecodeExt,
                HexDecode,
                NormalizePath,
                NormalizePathWin,
                CmdLine,
                RemoveComments,
                ReplaceComments,
                EscapeSeqDecode,
                SqlHexDecode,
                Utf8ToUnicode,
                CompressWhitespace,
            ] {
                let _ = tr.apply(&v);
            }
        }
    }
}
