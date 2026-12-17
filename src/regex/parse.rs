//! RE2/Go-syntax parser. Byte oriented and UTF-8 aware. Rejects constructs that
//! cannot run in linear time (backreferences, lookaround) with a clear error.

use super::hir::{encode_utf8, simple_folds, utf8_sequences, Hir, Look};
use super::RegexError;
use crate::byteset::ByteSet;

pub const MAX_NEST: usize = 100;
pub const MAX_REPEAT: u32 = 1000;

#[derive(Clone, Copy, Default)]
struct Flags {
    i: bool,
    m: bool,
    s: bool,
    u: bool,
}

/// A parsed character: a Unicode scalar, a raw (invalid UTF-8) byte, or a `\xHH`
/// escape >= 0x80, which CORUS matches both as raw byte (Latin-1) and as UTF-8.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ch {
    Cp(u32),
    Byte(u8),
    Dual(u8),
}

impl Ch {
    fn value(self) -> u32 {
        match self {
            Ch::Cp(c) => c,
            Ch::Byte(b) | Ch::Dual(b) => b as u32,
        }
    }
}

pub struct Parsed {
    pub hir: Hir,
    #[allow(dead_code)]
    pub ncap: u32,
}

pub fn parse(pattern: &[u8]) -> Result<Parsed, RegexError> {
    let mut p = Parser {
        b: pattern,
        pos: 0,
        ncap: 0,
        depth: 0,
    };
    let hir = p.alt(Flags::default())?;
    if p.pos < p.b.len() {
        return Err(p.err("unexpected ')'"));
    }
    Ok(Parsed { hir, ncap: p.ncap })
}

struct Parser<'a> {
    b: &'a [u8],
    pos: usize,
    ncap: u32,
    depth: usize,
}

fn utf8_len(b: u8) -> usize {
    match b {
        0xC2..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF4 => 4,
        _ => 1,
    }
}

fn hexval(c: u8) -> Option<u32> {
    (c as char).to_digit(16)
}

fn cls_digit() -> ByteSet {
    let mut s = ByteSet::new();
    s.insert_range(b'0', b'9');
    s
}
fn cls_word() -> ByteSet {
    let mut s = cls_digit();
    s.insert_range(b'a', b'z');
    s.insert_range(b'A', b'Z');
    s.insert(b'_');
    s
}
fn cls_space() -> ByteSet {
    ByteSet::from_bytes(b"\t\n\x0c\r ")
}

impl<'a> Parser<'a> {
    fn err(&self, msg: &str) -> RegexError {
        RegexError::Syntax {
            pos: self.pos,
            msg: msg.to_string(),
        }
    }
    fn peek(&self) -> Option<u8> {
        self.b.get(self.pos).copied()
    }
    fn peek_at(&self, off: usize) -> Option<u8> {
        self.b.get(self.pos + off).copied()
    }
    fn bump(&mut self) -> Option<u8> {
        let c = self.peek()?;
        self.pos += 1;
        Some(c)
    }

    fn next_char(&mut self) -> Ch {
        let b0 = self.b[self.pos];
        if b0 < 0x80 {
            self.pos += 1;
            return Ch::Cp(b0 as u32);
        }
        let len = utf8_len(b0);
        let rest = &self.b[self.pos..];
        if len > 1 && rest.len() >= len {
            if let Ok(s) = std::str::from_utf8(&rest[..len]) {
                if let Some(c) = s.chars().next() {
                    self.pos += len;
                    return Ch::Cp(c as u32);
                }
            }
        }
        self.pos += 1;
        Ch::Byte(b0)
    }

    fn alt(&mut self, flags: Flags) -> Result<Hir, RegexError> {
        self.depth += 1;
        if self.depth > MAX_NEST {
            return Err(self.err("pattern nesting too deep"));
        }
        let mut flags = flags;
        let mut branches = Vec::new();
        loop {
            branches.push(self.concat(&mut flags)?);
            if self.peek() == Some(b'|') {
                self.pos += 1;
            } else {
                break;
            }
        }
        self.depth -= 1;
        Ok(if branches.len() == 1 {
            branches.pop().unwrap_or(Hir::Empty)
        } else {
            Hir::Alt(branches)
        })
    }

    fn concat(&mut self, flags: &mut Flags) -> Result<Hir, RegexError> {
        let mut items = Vec::new();
        while let Some(c) = self.peek() {
            if c == b'|' || c == b')' {
                break;
            }
            if let Some(atom) = self.atom(flags)? {
                let q = self.quant(atom, flags)?;
                items.push(q);
            }
        }
        Ok(match items.len() {
            0 => Hir::Empty,
            1 => items.pop().unwrap_or(Hir::Empty),
            _ => Hir::Seq(items),
        })
    }

    fn quant(&mut self, atom: Hir, flags: &Flags) -> Result<Hir, RegexError> {
        let (min, max) = match self.peek() {
            Some(b'*') => {
                self.pos += 1;
                (0, None)
            }
            Some(b'+') => {
                self.pos += 1;
                (1, None)
            }
            Some(b'?') => {
                self.pos += 1;
                (0, Some(1))
            }
            Some(b'{') => match self.counted()? {
                Some(r) => r,
                None => return Ok(atom),
            },
            _ => return Ok(atom),
        };
        let mut greedy = true;
        if self.peek() == Some(b'?') {
            self.pos += 1;
            greedy = false;
        }
        if flags.u {
            greedy = !greedy;
        }
        // Like Go/RE2, a repetition operator may not follow another one
        // (`a**`, `a+*`, `a{2}{3}`). Besides matching RE2, this bounds the
        // nesting depth of the HIR by the group depth: an unbounded chain of
        // quantifiers would otherwise overflow the stack of the compiler
        // (process abort, not a catchable panic) - reachable from attacker
        // data when a rule builds a pattern from a macro (`@rx %{...}`).
        let save = self.pos;
        let nested = match self.peek() {
            Some(b'*') | Some(b'+') | Some(b'?') => true,
            Some(b'{') => {
                let r = self.counted()?.is_some();
                self.pos = save;
                r
            }
            _ => false,
        };
        if nested {
            return Err(self.err("invalid nested repetition operator"));
        }
        Ok(Hir::Repeat {
            hir: Box::new(atom),
            min,
            max,
            greedy,
        })
    }

    /// `{n}`, `{n,}`, `{n,m}`. Returns None without consuming if not a valid repetition.
    fn counted(&mut self) -> Result<Option<(u32, Option<u32>)>, RegexError> {
        fn num(i: &mut usize, b: &[u8]) -> Option<u32> {
            let s = *i;
            while *i < b.len() && b[*i].is_ascii_digit() && *i - s < 9 {
                *i += 1;
            }
            if *i == s {
                return None;
            }
            std::str::from_utf8(&b[s..*i]).ok()?.parse().ok()
        }
        let mut i = self.pos + 1;
        let min = match num(&mut i, self.b) {
            Some(n) => n,
            None => return Ok(None),
        };
        let max;
        match self.b.get(i) {
            Some(b'}') => max = Some(min),
            Some(b',') => {
                i += 1;
                if self.b.get(i) == Some(&b'}') {
                    max = None;
                } else {
                    match num(&mut i, self.b) {
                        Some(n) => max = Some(n),
                        None => return Ok(None),
                    }
                    if self.b.get(i) != Some(&b'}') {
                        return Ok(None);
                    }
                }
            }
            _ => return Ok(None),
        }
        if min > MAX_REPEAT || max.is_some_and(|m| m > MAX_REPEAT) {
            return Err(self.err("repetition count too large (max 1000)"));
        }
        if let Some(m) = max {
            if m < min {
                return Err(self.err("invalid repetition range"));
            }
        }
        self.pos = i + 1;
        Ok(Some((min, max)))
    }

    fn atom(&mut self, flags: &mut Flags) -> Result<Option<Hir>, RegexError> {
        let c = match self.peek() {
            Some(c) => c,
            None => return Ok(None),
        };
        match c {
            b'(' => self.group(flags),
            b'[' => {
                self.pos += 1;
                self.class(flags).map(Some)
            }
            b'.' => {
                self.pos += 1;
                let mut s = ByteSet::full();
                if !flags.s {
                    s.remove(b'\n');
                }
                Ok(Some(Hir::Class(s)))
            }
            b'^' => {
                self.pos += 1;
                Ok(Some(Hir::Look(if flags.m { Look::StartLine } else { Look::StartText })))
            }
            b'$' => {
                self.pos += 1;
                Ok(Some(Hir::Look(if flags.m { Look::EndLine } else { Look::EndText })))
            }
            b'\\' => {
                self.pos += 1;
                self.escape(flags).map(Some)
            }
            b'*' | b'+' | b'?' => Err(self.err("missing argument to repetition operator")),
            b'{' => {
                let save = self.pos;
                if self.counted()?.is_some() {
                    self.pos = save;
                    return Err(self.err("missing argument to repetition operator"));
                }
                self.pos += 1;
                Ok(Some(Hir::Class(ByteSet::single(b'{'))))
            }
            _ => {
                let ch = self.next_char();
                Ok(Some(literal(ch, flags)))
            }
        }
    }

    fn group(&mut self, flags: &mut Flags) -> Result<Option<Hir>, RegexError> {
        self.pos += 1;
        if self.peek() != Some(b'?') {
            self.ncap += 1;
            let idx = self.ncap;
            let h = self.alt(*flags)?;
            self.expect_close()?;
            return Ok(Some(Hir::Group {
                hir: Box::new(h),
                index: Some(idx),
            }));
        }
        self.pos += 1;
        match self.peek() {
            Some(b'=') | Some(b'!') => Err(self.err("lookahead is not supported (RE2 syntax, linear time)")),
            Some(b'P') | Some(b'<') => {
                if self.peek() == Some(b'P') {
                    self.pos += 1;
                }
                if self.peek() != Some(b'<') {
                    return Err(self.err("invalid named capture"));
                }
                if matches!(self.peek_at(1), Some(b'=') | Some(b'!')) {
                    return Err(self.err("lookbehind is not supported (RE2 syntax, linear time)"));
                }
                self.pos += 1;
                let start = self.pos;
                while let Some(c) = self.peek() {
                    if c.is_ascii_alphanumeric() || c == b'_' {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                if self.pos == start || self.peek() != Some(b'>') {
                    return Err(self.err("invalid named capture"));
                }
                self.pos += 1;
                self.ncap += 1;
                let idx = self.ncap;
                let h = self.alt(*flags)?;
                self.expect_close()?;
                Ok(Some(Hir::Group {
                    hir: Box::new(h),
                    index: Some(idx),
                }))
            }
            _ => {
                let mut nf = *flags;
                let mut neg = false;
                let mut any = false;
                loop {
                    let c = match self.bump() {
                        Some(c) => c,
                        None => return Err(self.err("missing closing )")),
                    };
                    match c {
                        b'i' => {
                            nf.i = !neg;
                            any = true
                        }
                        b'm' => {
                            nf.m = !neg;
                            any = true
                        }
                        b's' => {
                            nf.s = !neg;
                            any = true
                        }
                        b'U' => {
                            nf.u = !neg;
                            any = true
                        }
                        b'-' => {
                            if neg {
                                return Err(self.err("invalid group flags"));
                            }
                            neg = true;
                            any = false;
                        }
                        b')' => {
                            if neg && !any {
                                return Err(self.err("invalid group flags"));
                            }
                            *flags = nf;
                            return Ok(None);
                        }
                        b':' => {
                            let h = self.alt(nf)?;
                            self.expect_close()?;
                            return Ok(Some(Hir::Group {
                                hir: Box::new(h),
                                index: None,
                            }));
                        }
                        _ => return Err(self.err("invalid or unsupported group flag")),
                    }
                }
            }
        }
    }

    fn expect_close(&mut self) -> Result<(), RegexError> {
        if self.peek() == Some(b')') {
            self.pos += 1;
            Ok(())
        } else {
            Err(self.err("missing closing )"))
        }
    }

    fn escape(&mut self, flags: &Flags) -> Result<Hir, RegexError> {
        let c = match self.bump() {
            Some(c) => c,
            None => return Err(self.err("trailing backslash")),
        };
        Ok(match c {
            b'd' => Hir::Class(cls_digit()),
            b'D' => Hir::Class(cls_digit().negated()),
            // Case-fold closure: (?i)\w also matches U+017F/U+212A,
            // (?i)\W must therefore exclude those sequences.
            b'w' if flags.i => Hir::Alt(vec![
                Hir::Class(cls_word()),
                Hir::Literal(encode_utf8(0x17F)),
                Hir::Literal(encode_utf8(0x212A)),
            ]),
            b'W' if flags.i => negated_hir(cls_word(), vec![encode_utf8(0x17F), encode_utf8(0x212A)]),
            b'w' => Hir::Class(cls_word()),
            b'W' => Hir::Class(cls_word().negated()),
            b's' => Hir::Class(cls_space()),
            b'S' => Hir::Class(cls_space().negated()),
            b'b' => Hir::Look(Look::WordB),
            b'B' => Hir::Look(Look::NotWordB),
            b'A' => Hir::Look(Look::StartText),
            b'z' => Hir::Look(Look::EndText),
            b'Q' => {
                let mut items = Vec::new();
                while self.pos < self.b.len() {
                    if self.peek() == Some(b'\\') && self.peek_at(1) == Some(b'E') {
                        self.pos += 2;
                        break;
                    }
                    let ch = self.next_char();
                    items.push(literal(ch, flags));
                }
                match items.len() {
                    0 => Hir::Empty,
                    1 => items.pop().unwrap_or(Hir::Empty),
                    _ => Hir::Seq(items),
                }
            }
            b'p' | b'P' => return Err(self.err("Unicode classes (\\p, \\P) are not supported")),
            _ => {
                let ch = self.escape_char(c)?;
                literal(ch, flags)
            }
        })
    }

    /// Single-character escapes, valid inside and outside classes.
    fn escape_char(&mut self, c: u8) -> Result<Ch, RegexError> {
        Ok(match c {
            b'a' => Ch::Cp(7),
            b'f' => Ch::Cp(12),
            b't' => Ch::Cp(9),
            b'n' => Ch::Cp(10),
            b'r' => Ch::Cp(13),
            b'v' => Ch::Cp(11),
            b'1'..=b'7' if !matches!(self.peek(), Some(b'0'..=b'7')) => {
                return Err(self.err("backreferences are not supported (linear time)"))
            }
            b'0'..=b'7' => {
                let mut v = (c - b'0') as u32;
                for _ in 0..2 {
                    match self.peek() {
                        Some(d @ b'0'..=b'7') => {
                            v = v * 8 + (d - b'0') as u32;
                            self.pos += 1;
                        }
                        _ => break,
                    }
                }
                if (0x80..=0xFF).contains(&v) {
                    Ch::Dual(v as u8)
                } else {
                    Ch::Cp(v)
                }
            }
            b'x' => {
                let v = if self.peek() == Some(b'{') {
                    self.pos += 1;
                    let start = self.pos;
                    let mut v: u32 = 0;
                    while let Some(d) = self.peek().and_then(hexval) {
                        if self.pos - start >= 8 {
                            return Err(self.err("invalid \\x{...} escape"));
                        }
                        v = v * 16 + d;
                        self.pos += 1;
                    }
                    if self.pos == start || self.peek() != Some(b'}') {
                        return Err(self.err("invalid \\x{...} escape"));
                    }
                    self.pos += 1;
                    v
                } else {
                    let h1 = self.bump().and_then(hexval);
                    let h2 = self.bump().and_then(hexval);
                    match (h1, h2) {
                        (Some(a), Some(b)) => a * 16 + b,
                        _ => return Err(self.err("invalid \\x escape")),
                    }
                };
                if v > 0x10FFFF || (0xD800..=0xDFFF).contains(&v) {
                    return Err(self.err("invalid code point"));
                }
                if (0x80..=0xFF).contains(&v) {
                    Ch::Dual(v as u8)
                } else {
                    Ch::Cp(v)
                }
            }
            c if c >= 0x80 => {
                self.pos -= 1;
                self.next_char()
            }
            c if !c.is_ascii_alphanumeric() => Ch::Cp(c as u32),
            _ => return Err(self.err("invalid escape sequence")),
        })
    }

    fn class(&mut self, flags: &Flags) -> Result<Hir, RegexError> {
        let mut neg = false;
        if self.peek() == Some(b'^') {
            self.pos += 1;
            neg = true;
        }
        let mut set = ByteSet::new();
        // Positive members only: the case-fold closure is computed from
        // these, never from negated subclasses (\W, [[:^lower:]]), whose
        // complement bytes would otherwise drag their folds in.
        let mut fold_set = ByteSet::new();
        let mut ranges: Vec<(u32, u32)> = Vec::new();
        let mut special_w = false;
        let mut first = true;
        loop {
            let c = match self.peek() {
                Some(c) => c,
                None => return Err(self.err("missing closing ]")),
            };
            if c == b']' && !first {
                self.pos += 1;
                break;
            }
            first = false;
            if c == b'[' && self.peek_at(1) == Some(b':') && self.posix(&mut set, &mut fold_set, flags.i)? {
                continue;
            }
            let lo = match self.class_item(&mut set, &mut fold_set, flags, &mut special_w)? {
                Some(ch) => ch,
                None => continue,
            };
            if self.peek() == Some(b'-') && self.peek_at(1).is_some_and(|x| x != b']') {
                self.pos += 1;
                let hi = match self.class_item(&mut set, &mut fold_set, flags, &mut special_w)? {
                    Some(h) => h,
                    None => return Err(self.err("invalid character class range")),
                };
                if hi.value() < lo.value() {
                    return Err(self.err("invalid character class range"));
                }
                add_range(&mut set, &mut fold_set, &mut ranges, lo, hi);
            } else {
                add_range(&mut set, &mut fold_set, &mut ranges, lo, lo);
            }
        }
        if flags.i {
            for b in b'a'..=b'z' {
                let u = b - 32;
                if fold_set.contains(b) || fold_set.contains(u) {
                    set.insert(b);
                    set.insert(u);
                }
            }
            // Exotic fold members of s/k inside a class (P2 defect).
            if fold_set.contains(b's') || fold_set.contains(b'S') {
                ranges.push((0x17F, 0x17F));
            }
            if fold_set.contains(b'k') || fold_set.contains(b'K') {
                ranges.push((0x212A, 0x212A));
            }
            let orig = ranges.clone();
            for (lo, hi) in orig {
                if hi - lo <= 1024 {
                    for cp in lo..=hi {
                        for f in simple_folds(cp) {
                            if f < 0x80 {
                                set.insert(f as u8);
                            } else {
                                ranges.push((f, f));
                            }
                        }
                    }
                } else {
                    // Wide range: at least the exotic orbits are exact.
                    if lo <= 0x17F && 0x17F <= hi {
                        set.insert(b's');
                        set.insert(b'S');
                    }
                    if lo <= 0x212A && 0x212A <= hi {
                        set.insert(b'k');
                        set.insert(b'K');
                    }
                }
            }
        }
        if neg {
            if special_w {
                // [^\W...] under (?i): word chars (incl. exotic folds)
                // minus the rest of the class.
                let mut base = cls_word();
                for b in set.iter() {
                    base.remove(b);
                }
                let mut r: Vec<(u32, u32)> = Vec::new();
                for cp in [0x17F, 0x212A] {
                    if !ranges.iter().any(|&(lo, hi)| lo <= cp && cp <= hi) {
                        r.push((cp, cp));
                    }
                }
                return Ok(build_class(base, r));
            }
            // Complement with the fold closure applied BEFORE negation:
            // non-ASCII members (and their folds) are excluded as whole
            // UTF-8 sequences, not just byte-wise. Wide ranges beyond
            // the sequence cap fall back to byte complement (declared).
            let mut seqs: Vec<Vec<u8>> = Vec::new();
            let mut wide = false;
            for &(lo, hi) in &ranges {
                if hi - lo > 1024 {
                    wide = true;
                    continue;
                }
                for cp in lo..=hi {
                    if cp >= 0x80 && seqs.len() < 256 {
                        seqs.push(encode_utf8(cp));
                    }
                }
            }
            if wide {
                seqs.retain(|q| q == &encode_utf8(0x17F) || q == &encode_utf8(0x212A));
            }
            seqs.sort();
            seqs.dedup();
            return Ok(negated_hir(set, seqs));
        }
        if special_w {
            // [\W...] under (?i): union with the exotic-excluding \W.
            let w = negated_hir(cls_word(), vec![encode_utf8(0x17F), encode_utf8(0x212A)]);
            if set.is_empty() && ranges.is_empty() {
                return Ok(w);
            }
            return Ok(Hir::Alt(vec![build_class(set, ranges), w]));
        }
        Ok(build_class(set, ranges))
    }

    fn class_item(
        &mut self,
        set: &mut ByteSet,
        fold_set: &mut ByteSet,
        flags: &Flags,
        special_w: &mut bool,
    ) -> Result<Option<Ch>, RegexError> {
        if self.peek() == Some(b'\\') {
            self.pos += 1;
            let c = match self.bump() {
                Some(c) => c,
                None => return Err(self.err("trailing backslash")),
            };
            // (set, is_positive): negated subclasses do not feed the
            // case-fold closure.
            let cls = match c {
                b'd' => Some((cls_digit(), true)),
                b'D' => Some((cls_digit().negated(), false)),
                b'w' => Some((cls_word(), true)),
                b'W' if flags.i => {
                    *special_w = true;
                    return Ok(None);
                }
                b'W' => Some((cls_word().negated(), false)),
                b's' => Some((cls_space(), true)),
                b'S' => Some((cls_space().negated(), false)),
                b'b' => return Ok(Some(Ch::Cp(8))),
                b'p' | b'P' => return Err(self.err("Unicode classes (\\p, \\P) are not supported")),
                _ => None,
            };
            if let Some((c2, positive)) = cls {
                set.union(&c2);
                if positive {
                    fold_set.union(&c2);
                }
                return Ok(None);
            }
            return self.escape_char(c).map(Some);
        }
        Ok(Some(self.next_char()))
    }

    fn posix(&mut self, set: &mut ByteSet, fold_set: &mut ByteSet, fold: bool) -> Result<bool, RegexError> {
        let rest = &self.b[self.pos..];
        let end = match rest.get(2..).and_then(|r| r.windows(2).position(|w| w == b":]")) {
            Some(e) => e + 2,
            None => return Ok(false),
        };
        let mut name = &rest[2..end];
        let neg = name.first() == Some(&b'^');
        if neg {
            name = &name[1..];
        }
        let mut s = ByteSet::new();
        match name {
            b"alnum" => {
                s = cls_digit();
                s.insert_range(b'a', b'z');
                s.insert_range(b'A', b'Z');
            }
            b"alpha" => {
                s.insert_range(b'a', b'z');
                s.insert_range(b'A', b'Z');
            }
            b"ascii" => s.insert_range(0, 0x7F),
            b"blank" => s = ByteSet::from_bytes(b" \t"),
            b"cntrl" => {
                s.insert_range(0, 0x1F);
                s.insert(0x7F);
            }
            b"digit" => s = cls_digit(),
            b"graph" => s.insert_range(0x21, 0x7E),
            b"lower" => s.insert_range(b'a', b'z'),
            b"print" => s.insert_range(0x20, 0x7E),
            b"punct" => {
                s.insert_range(b'!', b'/');
                s.insert_range(b':', b'@');
                s.insert_range(b'[', b'`');
                s.insert_range(b'{', b'~');
            }
            b"space" => s = ByteSet::from_bytes(b"\t\n\x0b\x0c\r "),
            b"upper" => s.insert_range(b'A', b'Z'),
            b"word" => s = cls_word(),
            b"xdigit" => {
                s = cls_digit();
                s.insert_range(b'a', b'f');
                s.insert_range(b'A', b'F');
            }
            _ => return Err(self.err("invalid POSIX character class")),
        }
        if neg {
            if fold {
                // Fold closure BEFORE negation (Go/RE2): (?i)[[:^lower:]]
                // must not match 'A'. Declared residue: the exotic fold
                // members U+017F/U+212A are multi-byte; their lead byte
                // still passes this byte set unanchored.
                for b in b'a'..=b'z' {
                    if s.contains(b) || s.contains(b - 32) {
                        s.insert(b);
                        s.insert(b - 32);
                    }
                }
            }
            s.negate();
            set.union(&s);
        } else {
            set.union(&s);
            fold_set.union(&s);
        }
        self.pos += end + 2;
        Ok(true)
    }
}

fn add_range(set: &mut ByteSet, fold_set: &mut ByteSet, ranges: &mut Vec<(u32, u32)>, lo: Ch, hi: Ch) {
    let (l, h) = (lo.value(), hi.value());
    let raw = matches!(lo, Ch::Byte(_)) || matches!(hi, Ch::Byte(_));
    let dual = matches!(lo, Ch::Dual(_)) || matches!(hi, Ch::Dual(_));
    if (raw || dual) && h <= 0xFF {
        set.insert_range(l as u8, h as u8);
        if dual && !raw && h >= 0x80 {
            ranges.push((l.max(0x80), h));
        }
        return;
    }
    if l < 0x80 {
        set.insert_range(l as u8, h.min(0x7F) as u8);
        fold_set.insert_range(l as u8, h.min(0x7F) as u8);
    }
    if h >= 0x80 {
        ranges.push((l.max(0x80), h));
    }
}

/// Complement of a byte set minus whole UTF-8 sequences: matches one
/// byte outside `positive`, or a byte that starts an excluded sequence
/// only when the rest does not complete it. (A lone leading byte at end
/// of input does not match; declared approximation, verdict-safe for
/// anchored and unanchored detection of the excluded sequences.)
fn negated_hir(positive: ByteSet, seqs: Vec<Vec<u8>>) -> Hir {
    fn continuation(tails: Vec<Vec<u8>>) -> Hir {
        // tails: suffixes still to exclude after the consumed prefix.
        let mut firsts: Vec<u8> = tails.iter().filter_map(|t| t.first().copied()).collect();
        firsts.sort_unstable();
        firsts.dedup();
        let mut alts = Vec::new();
        let mut rest = ByteSet::full();
        for &b in &firsts {
            rest.remove(b);
        }
        if !rest.is_empty() {
            alts.push(Hir::Class(rest));
        }
        for b in firsts {
            let sub: Vec<Vec<u8>> = tails
                .iter()
                .filter(|t| t.first() == Some(&b))
                .map(|t| t[1..].to_vec())
                .collect();
            if sub.iter().any(|t| t.is_empty()) {
                continue; // this byte completes an excluded sequence
            }
            alts.push(Hir::Seq(vec![Hir::Class(ByteSet::single(b)), continuation(sub)]));
        }
        match alts.len() {
            0 => Hir::Class(ByteSet::new()),
            1 => alts.pop().unwrap_or(Hir::Empty),
            _ => Hir::Alt(alts),
        }
    }
    let mut firsts: Vec<u8> = seqs.iter().filter_map(|q| q.first().copied()).collect();
    firsts.sort_unstable();
    firsts.dedup();
    let mut alts = Vec::new();
    let mut rest = positive.negated();
    for &b in &firsts {
        rest.remove(b);
    }
    if !rest.is_empty() {
        alts.push(Hir::Class(rest));
    }
    for b in firsts {
        if positive.contains(b) {
            continue;
        }
        let tails: Vec<Vec<u8>> = seqs
            .iter()
            .filter(|q| q.first() == Some(&b) && q.len() > 1)
            .map(|q| q[1..].to_vec())
            .collect();
        if tails.is_empty() {
            continue; // single-byte exclusion, already in `positive` complement handling
        }
        alts.push(Hir::Seq(vec![Hir::Class(ByteSet::single(b)), continuation(tails)]));
    }
    match alts.len() {
        0 => Hir::Class(ByteSet::new()),
        1 => alts.pop().unwrap_or(Hir::Empty),
        _ => Hir::Alt(alts),
    }
}

fn build_class(set: ByteSet, mut ranges: Vec<(u32, u32)>) -> Hir {
    if ranges.is_empty() {
        return Hir::Class(set);
    }
    ranges.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::new();
    for (lo, hi) in ranges {
        if let Some(last) = merged.last_mut() {
            if lo <= last.1.saturating_add(1) {
                last.1 = last.1.max(hi);
                continue;
            }
        }
        merged.push((lo, hi));
    }
    let mut alts = Vec::new();
    if !set.is_empty() {
        alts.push(Hir::Class(set));
    }
    for (lo, hi) in merged {
        for seq in utf8_sequences(lo, hi) {
            let items: Vec<Hir> = seq
                .into_iter()
                .map(|(a, b)| {
                    let mut s = ByteSet::new();
                    s.insert_range(a, b);
                    Hir::Class(s)
                })
                .collect();
            alts.push(if items.len() == 1 {
                items.into_iter().next().unwrap_or(Hir::Empty)
            } else {
                Hir::Seq(items)
            });
        }
    }
    if alts.len() == 1 {
        alts.pop().unwrap_or(Hir::Empty)
    } else {
        Hir::Alt(alts)
    }
}

fn literal(ch: Ch, flags: &Flags) -> Hir {
    match ch {
        Ch::Byte(b) => Hir::Class(ByteSet::single(b)),
        Ch::Dual(b) => Hir::Alt(vec![
            Hir::Class(ByteSet::single(b)),
            Hir::Literal(encode_utf8(b as u32)),
        ]),
        Ch::Cp(c) if c < 0x80 => {
            let b = c as u8;
            if flags.i && b.is_ascii_alphabetic() {
                Hir::Fold(b.to_ascii_lowercase())
            } else {
                Hir::Class(ByteSet::single(b))
            }
        }
        Ch::Cp(c) => {
            let mut v = vec![c];
            if flags.i {
                for f in simple_folds(c) {
                    if !v.contains(&f) {
                        v.push(f);
                    }
                }
            }
            if v.len() == 1 {
                Hir::Literal(encode_utf8(c))
            } else {
                Hir::Alt(
                    v.into_iter()
                        .map(|x| {
                            if x < 0x80 {
                                Hir::Class(ByteSet::single(x as u8))
                            } else {
                                Hir::Literal(encode_utf8(x))
                            }
                        })
                        .collect(),
                )
            }
        }
    }
}
