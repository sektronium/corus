//! High-level intermediate representation produced by the parser.
//! All flags (case-insensitivity, dot-all, multi-line) are already resolved here.

use crate::byteset::ByteSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Look {
    StartText,
    EndText,
    StartLine,
    EndLine,
    WordB,
    NotWordB,
}

#[derive(Clone, Debug)]
pub enum Hir {
    Empty,
    /// One byte from the set.
    Class(ByteSet),
    /// ASCII letter (stored lowercase) matched case-insensitively. Like Go/RE2,
    /// `s` also matches U+017F and `k` also matches U+212A.
    Fold(u8),
    /// Exact byte sequence.
    Literal(Vec<u8>),
    Seq(Vec<Hir>),
    Alt(Vec<Hir>),
    Repeat {
        hir: Box<Hir>,
        min: u32,
        max: Option<u32>,
        greedy: bool,
    },
    Group {
        hir: Box<Hir>,
        index: Option<u32>,
    },
    Look(Look),
}

#[inline]
pub fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// UTF-8 encoding of a scalar value (surrogates must be excluded by the caller).
pub fn encode_utf8(cp: u32) -> Vec<u8> {
    if cp < 0x80 {
        vec![cp as u8]
    } else if cp < 0x800 {
        vec![0xC0 | (cp >> 6) as u8, 0x80 | (cp & 0x3F) as u8]
    } else if cp < 0x10000 {
        vec![
            0xE0 | (cp >> 12) as u8,
            0x80 | ((cp >> 6) & 0x3F) as u8,
            0x80 | (cp & 0x3F) as u8,
        ]
    } else {
        vec![
            0xF0 | (cp >> 18) as u8,
            0x80 | ((cp >> 12) & 0x3F) as u8,
            0x80 | ((cp >> 6) & 0x3F) as u8,
            0x80 | (cp & 0x3F) as u8,
        ]
    }
}

/// Splits a code point range into sequences of byte ranges matching exactly its UTF-8 encodings.
pub fn utf8_sequences(lo: u32, hi: u32) -> Vec<Vec<(u8, u8)>> {
    let mut out = Vec::new();
    let mut stack = vec![(lo, hi.min(0x10FFFF))];
    'outer: while let Some((mut s, mut e)) = stack.pop() {
        if s > e {
            continue;
        }
        if s <= 0xD7FF && e >= 0xE000 {
            stack.push((0xE000, e));
            stack.push((s, 0xD7FF));
            continue;
        }
        if (0xD800..=0xDFFF).contains(&s) {
            s = 0xE000;
        }
        if (0xD800..=0xDFFF).contains(&e) {
            e = 0xD7FF;
        }
        if s > e {
            continue;
        }
        for &max in &[0x7Fu32, 0x7FF, 0xFFFF] {
            if s <= max && max < e {
                stack.push((max + 1, e));
                stack.push((s, max));
                continue 'outer;
            }
        }
        if e <= 0x7F {
            out.push(vec![(s as u8, e as u8)]);
            continue;
        }
        let n = encode_utf8(s).len();
        for i in 1..n {
            let m: u32 = (1u32 << (6 * i)) - 1;
            if (s & !m) != (e & !m) {
                if (s & m) != 0 {
                    stack.push(((s | m) + 1, e));
                    stack.push((s, s | m));
                    continue 'outer;
                }
                if (e & m) != m {
                    stack.push((e & !m, e));
                    stack.push((s, (e & !m) - 1));
                    continue 'outer;
                }
            }
        }
        let a = encode_utf8(s);
        let b = encode_utf8(e);
        out.push(a.iter().zip(b.iter()).map(|(&x, &y)| (x, y)).collect());
    }
    out
}

/// The full simple-fold orbit of a code point (Go/RE2 semantics):
/// closure under 1:1 lower/upper mappings, plus the two exotic
/// members Unicode case mapping alone does not reach from ASCII:
/// s/S also fold with U+017F, k/K also fold with U+212A.
pub fn simple_folds(cp: u32) -> Vec<u32> {
    let mut v: Vec<u32> = Vec::new();
    let mut stack = vec![cp];
    while let Some(x) = stack.pop() {
        let exotic: &[u32] = match x {
            0x73 | 0x53 => &[0x17F],
            0x17F => &[0x73, 0x53],
            0x6B | 0x4B => &[0x212A],
            0x212A => &[0x6B, 0x4B],
            _ => &[],
        };
        for &e in exotic {
            if e != cp && !v.contains(&e) {
                v.push(e);
                stack.push(e);
            }
        }
        if let Some(c) = char::from_u32(x) {
            for mapped in [c.to_lowercase().collect::<Vec<_>>(), c.to_uppercase().collect()] {
                if mapped.len() == 1 {
                    let m = mapped[0] as u32;
                    if m != cp && !v.contains(&m) {
                        v.push(m);
                        stack.push(m);
                    }
                }
            }
        }
    }
    v
}
