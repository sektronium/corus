//! SecLang operators (`@rx`, `@pm`, `@detectSQLi`, ...).

use crate::ahocorasick::AhoCorasick;
use crate::byteset::ByteSet;
use crate::macros::Macro;
use crate::regex::Regex;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StrOp {
    Contains,
    ContainsWord,
    BeginsWith,
    EndsWith,
    Streq,
    Within,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NumOp {
    Eq,
    Ge,
    Gt,
    Le,
    Lt,
}

#[derive(Debug)]
pub struct IpSet {
    nets: Vec<(u128, u8)>,
}

fn ip_to_u128(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => 0xFFFF_0000_0000u128 | u32::from(v4) as u128,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => 0xFFFF_0000_0000u128 | u32::from(v4) as u128,
            None => u128::from(v6),
        },
    }
}

impl IpSet {
    pub fn parse(list: &str) -> Result<IpSet, String> {
        let mut nets = Vec::new();
        for item in list
            .split(|c: char| c == ',' || c.is_whitespace())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let (addr, plen) = match item.split_once('/') {
                Some((a, p)) => (a, Some(p.parse::<u8>().map_err(|_| format!("bad prefix in {item}"))?)),
                None => (item, None),
            };
            let ip: IpAddr = addr.parse().map_err(|_| format!("bad IP address {item}"))?;
            let (bits, max) = match ip {
                IpAddr::V4(_) => (96u8, 32u8),
                IpAddr::V6(_) => (0u8, 128u8),
            };
            let p = plen.unwrap_or(max);
            if p > max {
                return Err(format!("bad prefix in {item}"));
            }
            let prefix = bits + p;
            nets.push((ip_to_u128(ip) & mask(prefix), prefix));
        }
        if nets.is_empty() {
            return Err("empty IP list".into());
        }
        Ok(IpSet { nets })
    }
    pub fn contains(&self, s: &[u8]) -> bool {
        let Ok(st) = std::str::from_utf8(s) else { return false };
        let Ok(ip) = st.trim().parse::<IpAddr>() else {
            return false;
        };
        let v = ip_to_u128(ip);
        self.nets.iter().any(|&(net, p)| v & mask(p) == net)
    }
}

fn mask(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix as u32)
    }
}

/// Why an operator could not reach an exact decision. The evaluator never
/// treats this as "no match": it fails closed (see `Transaction`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Inconclusive {
    /// The transaction CPU budget (CorusTimeBudget) ran out mid-evaluation.
    Timeout,
    /// A pattern built from macros (`@rx %{...}`) is invalid or too large.
    DynamicRegex(String),
    /// An operator work limit was reached (exact decision impossible).
    Limit(String),
}

/// Instruction limit for patterns built at request time from macros: they can
/// carry attacker data, so they get a much smaller budget than rule patterns.
pub const DYN_PROG_LIMIT: usize = 20_000;
const DYN_CACHE: usize = 16;

/// One compiled (or failed) expanded pattern.
type DynEntry = (Vec<u8>, Result<Arc<Regex>, String>);

/// Small cache of compiled dynamic patterns (successes and failures).
#[derive(Default)]
pub struct DynCache(std::sync::Mutex<Vec<DynEntry>>);

/// Largest dynamic pattern accepted: the pattern can carry request
/// data, and the cache retains it, so an unbounded pattern is a
/// retained-memory amplifier (16 entries x body size).
pub const DYN_PATTERN_LIMIT: usize = 64 << 10;
const DYN_CACHE_BYTES: usize = 1 << 20;

impl DynCache {
    fn get(&self, pat: &[u8]) -> Result<Arc<Regex>, String> {
        if pat.len() > DYN_PATTERN_LIMIT {
            return Err(format!("dynamic pattern too large ({} bytes)", pat.len()));
        }
        {
            let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(i) = g.iter().position(|(p, _)| p.as_slice() == pat) {
                let e = g.remove(i);
                let r = e.1.clone();
                g.push(e);
                return r;
            }
        }
        // Compile WITHOUT the lock: a slow compile must not serialize
        // every transaction that uses this rule.
        let r = Regex::with_limits(pat, DYN_PROG_LIMIT, 256 << 10)
            .map(Arc::new)
            .map_err(|e| e.to_string());
        let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(i) = g.iter().position(|(p, _)| p.as_slice() == pat) {
            return g[i].1.clone();
        }
        g.push((pat.to_vec(), r.clone()));
        while g.len() > DYN_CACHE || g.iter().map(|(p, _)| p.len()).sum::<usize>() > DYN_CACHE_BYTES {
            let _ = g.remove(0);
        }
        r
    }
}

pub enum OpKind {
    Rx(Arc<Regex>),
    RxDyn(Macro, DynCache),
    Pm(Arc<AhoCorasick>),
    Str(StrOp, Macro),
    StrMatch(Vec<u8>),
    Num(NumOp, Macro),
    IpMatch(Arc<IpSet>),
    DetectSqli,
    DetectXss,
    ValidateByteRange(ByteSet),
    ValidateUrlEncoding,
    ValidateUtf8Encoding,
    VerifyCc(Arc<Regex>),
    VerifyCpf(Arc<Regex>),
    VerifySsn(Arc<Regex>),
    Unconditional,
    NoMatch,
}

pub struct Operator {
    pub kind: OpKind,
    pub negated: bool,
    pub name: String,
    pub arg: String,
}

/// Matched data returned for `capture` (TX.0..TX.9).
pub type Capture = Vec<Vec<u8>>;

fn read_list_file(base: Option<&Path>, file: &str) -> Result<Vec<String>, String> {
    let p = Path::new(file);
    let full = if p.is_absolute() {
        p.to_path_buf()
    } else {
        base.map(|b| b.join(p)).unwrap_or_else(|| p.to_path_buf())
    };
    let data = std::fs::read_to_string(&full).map_err(|e| format!("cannot read {}: {e}", full.display()))?;
    Ok(data
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(String::from)
        .collect())
}

/// ModSecurity-compatible integer parsing (atoi): leading spaces, sign, digits; junk => 0.
pub fn atoi(s: &[u8]) -> i64 {
    let mut i = 0;
    while i < s.len() && (s[i] as char).is_ascii_whitespace() {
        i += 1;
    }
    let mut neg = false;
    if i < s.len() && (s[i] == b'-' || s[i] == b'+') {
        neg = s[i] == b'-';
        i += 1;
    }
    let mut v: i64 = 0;
    while i < s.len() && s[i].is_ascii_digit() {
        v = v.saturating_mul(10).saturating_add((s[i] - b'0') as i64);
        i += 1;
    }
    if neg {
        -v
    } else {
        v
    }
}

/// KMP substring search: linear in haystack + needle even for an
/// attacker-sized needle from a macro (`@contains %{ARGS.n}`), where the
/// naive first-byte scan is quadratic. Ticker-checked every 8 KiB.
fn kmp_table(n: &[u8]) -> Result<Vec<u32>, Inconclusive> {
    // u32 entries: the table is 4x the needle, not 8x, for macro needles
    let mut table = vec![0u32; n.len()];
    let mut ticker = crate::budget::Ticker::new(8192);
    let mut k = 0usize;
    for i in 1..n.len() {
        ticker.tick().map_err(|_| Inconclusive::Timeout)?;
        while k > 0 && n[i] != n[k] {
            k = table[k - 1] as usize;
        }
        if n[i] == n[k] {
            k += 1;
        }
        table[i] = k as u32;
    }
    Ok(table)
}

fn find_checked(h: &[u8], n: &[u8]) -> Result<Option<usize>, Inconclusive> {
    if n.is_empty() {
        return Ok(Some(0));
    }
    if n.len() > h.len() {
        return Ok(None);
    }
    if n.len() <= 16 {
        // Short (rule-literal) needle: first-byte scan with slice
        // compare, no KMP table allocation. Work is bounded by
        // 16 comparisons per haystack byte in the worst case, and
        // the budget is checked at the same 8 KiB cadence (the scan
        // window is capped so a candidate-free haystack still
        // reaches a check).
        let mut base = 0usize;
        let mut checked_at = 0usize;
        // First index where the old per-byte KMP ticker checked the
        // budget (before byte 8191, then every 8192): a result that
        // crosses it is never returned without a check first.
        let mut next_check = 8191usize;
        while base + n.len() <= h.len() {
            let limit = h.len() + 1 - n.len();
            let window_end = limit.min(base + 8192);
            let Some(p) = h[base..window_end].iter().position(|&b| b == n[0]) else {
                if window_end >= limit {
                    if h.len() > next_check {
                        crate::budget::check().map_err(|_| Inconclusive::Timeout)?;
                    }
                    return Ok(None);
                }
                base = window_end;
                checked_at = base;
                crate::budget::check().map_err(|_| Inconclusive::Timeout)?;
                continue;
            };
            let at = base + p;
            if at - checked_at >= 8192 {
                checked_at = at;
                crate::budget::check().map_err(|_| Inconclusive::Timeout)?;
            }
            if at + n.len() > next_check {
                crate::budget::check().map_err(|_| Inconclusive::Timeout)?;
                while next_check < at + n.len() {
                    next_check += 8192;
                }
            }
            if h[at..at + n.len()] == *n {
                return Ok(Some(at));
            }
            base = at + 1;
        }
        if h.len() > next_check {
            crate::budget::check().map_err(|_| Inconclusive::Timeout)?;
        }
        return Ok(None);
    }
    let table = kmp_table(n)?;
    let mut ticker = crate::budget::Ticker::new(8192);
    let mut k = 0usize;
    for (i, &b) in h.iter().enumerate() {
        ticker.tick().map_err(|_| Inconclusive::Timeout)?;
        while k > 0 && b != n[k] {
            k = table[k - 1] as usize;
        }
        if b == n[k] {
            k += 1;
        }
        if k == n.len() {
            return Ok(Some(i + 1 - n.len()));
        }
    }
    Ok(None)
}

/// @containsWord: streams every (overlapping) occurrence through the KMP
/// automaton instead of restarting the search after each non-word match.
fn find_word_checked(h: &[u8], n: &[u8]) -> Result<bool, Inconclusive> {
    if n.is_empty() || n.len() > h.len() {
        return Ok(false);
    }
    if n.len() <= 16 {
        // Same short-needle scan as find_checked, checking every
        // (overlapping) occurrence's word boundaries.
        let mut base = 0usize;
        let mut checked_at = 0usize;
        // First index where the old per-byte KMP ticker checked the
        // budget (before byte 8191, then every 8192): a result that
        // crosses it is never returned without a check first.
        let mut next_check = 8191usize;
        while base + n.len() <= h.len() {
            let limit = h.len() + 1 - n.len();
            let window_end = limit.min(base + 8192);
            let Some(p) = h[base..window_end].iter().position(|&b| b == n[0]) else {
                if window_end >= limit {
                    if h.len() > next_check {
                        crate::budget::check().map_err(|_| Inconclusive::Timeout)?;
                    }
                    return Ok(false);
                }
                base = window_end;
                checked_at = base;
                crate::budget::check().map_err(|_| Inconclusive::Timeout)?;
                continue;
            };
            let at = base + p;
            if at - checked_at >= 8192 {
                checked_at = at;
                crate::budget::check().map_err(|_| Inconclusive::Timeout)?;
            }
            if at + n.len() > next_check {
                crate::budget::check().map_err(|_| Inconclusive::Timeout)?;
                while next_check < at + n.len() {
                    next_check += 8192;
                }
            }
            if h[at..at + n.len()] == *n {
                let before = at == 0 || !is_word_byte(h[at - 1]);
                let after = at + n.len() >= h.len() || !is_word_byte(h[at + n.len()]);
                if before && after {
                    return Ok(true);
                }
            }
            base = at + 1;
        }
        if h.len() > next_check {
            crate::budget::check().map_err(|_| Inconclusive::Timeout)?;
        }
        return Ok(false);
    }
    let table = kmp_table(n)?;
    let mut ticker = crate::budget::Ticker::new(8192);
    let mut k = 0usize;
    for (i, &b) in h.iter().enumerate() {
        ticker.tick().map_err(|_| Inconclusive::Timeout)?;
        while k > 0 && b != n[k] {
            k = table[k - 1] as usize;
        }
        if b == n[k] {
            k += 1;
        }
        if k == n.len() {
            let at = i + 1 - n.len();
            let before = at == 0 || !is_word_byte(h[at - 1]);
            let after = i + 1 >= h.len() || !is_word_byte(h[i + 1]);
            if before && after {
                return Ok(true);
            }
            k = table[k - 1] as usize;
        }
    }
    Ok(false)
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn luhn(digits: &[u8]) -> bool {
    let ds: Vec<u32> = digits
        .iter()
        .filter(|b| b.is_ascii_digit())
        .map(|b| (b - b'0') as u32)
        .collect();
    if ds.len() < 12 {
        return false;
    }
    let mut sum = 0;
    for (i, d) in ds.iter().rev().enumerate() {
        let mut v = *d;
        if i % 2 == 1 {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    sum % 10 == 0
}

/// Shared `@verifyCC`/`@verifyCPF`/`@verifySSN` scan: every regex match is
/// a candidate; the checksum/structure check decides. Scanning resumes one
/// byte past a rejected candidate's start, so an overlapping valid number
/// is still found (and a match at the very end cannot loop: `s + 1` always
/// advances, cf. libModSecurity CVE-2026-42268 in these operators).
fn verify_scan(
    re: &Regex,
    input: &[u8],
    capture: bool,
    check: fn(&[u8]) -> bool,
) -> Result<(bool, Option<Capture>), Inconclusive> {
    let mut start = 0;
    let mut work = 0usize;
    let mut iters = 0u32;
    while start < input.len() {
        iters += 1;
        if iters % 1024 == 0 && crate::budget::expired() {
            return Err(Inconclusive::Timeout);
        }
        // Overlapping candidates advance one byte at a time; bound total
        // candidate bytes so a pathological pattern/input pair cannot
        // rescan quadratically.
        if work > input.len().saturating_mul(8).saturating_add(65_536) {
            return Err(Inconclusive::Limit("verify work limit".into()));
        }
        let found = re
            .try_captures(&input[start..])
            .map_err(|_| Inconclusive::Timeout)?
            .and_then(|c| c.first().copied().flatten());
        match found {
            Some((s, e)) => {
                work += e - s;
                if check(&input[start + s..start + e]) {
                    return Ok((true, capture.then(|| vec![input[start + s..start + e].to_vec()])));
                }
                start += s + 1;
            }
            None => break,
        }
    }
    Ok((false, None))
}

fn digits_of(input: &[u8]) -> Vec<u32> {
    input
        .iter()
        .filter(|b| b.is_ascii_digit())
        .map(|b| (b - b'0') as u32)
        .collect()
}

/// Brazilian CPF: 11 digits, not all equal, both mod-11 check digits.
fn cpf(input: &[u8]) -> bool {
    let d = digits_of(input);
    if d.len() != 11 || d.iter().all(|&x| x == d[0]) {
        return false;
    }
    let check = |n: usize| -> u32 {
        let sum: u32 = (0..n).map(|i| d[i] * (n as u32 + 1 - i as u32)).sum();
        let r = (sum * 10) % 11;
        if r == 10 {
            0
        } else {
            r
        }
    };
    check(9) == d[9] && check(10) == d[10]
}

/// US SSN structural rules as ModSecurity documents them: 9 digits, no
/// zeroed area/group/serial, area < 740 and != 666, not a repeated-digit
/// or ascending sequence.
fn ssn(input: &[u8]) -> bool {
    let d = digits_of(input);
    if d.len() != 9 || d.iter().all(|&x| x == d[0]) {
        return false;
    }
    if d.windows(2).all(|w| w[1] == w[0] + 1) {
        return false; // 012345678 / 123456789 style sequence
    }
    let area = d[0] * 100 + d[1] * 10 + d[2];
    let group = d[3] * 10 + d[4];
    let serial = d[5] * 1000 + d[6] * 100 + d[7] * 10 + d[8];
    area != 0 && area != 666 && area < 740 && group != 0 && serial != 0
}

impl Operator {
    /// Parses the operator string of a SecRule, e.g. `!@rx ^a`, `@pmFromFile x.data`, `foo` (implicit @rx).
    pub fn parse(spec: &str, base: Option<&Path>) -> Result<Operator, String> {
        let s = spec.trim_start();
        let (negated, s) = match s.strip_prefix('!') {
            Some(r) => (true, r.trim_start()),
            None => (false, s),
        };
        let (name, arg) = if let Some(r) = s.strip_prefix('@') {
            match r.find(|c: char| c.is_whitespace()) {
                Some(p) => (r[..p].to_string(), r[p..].trim_start().to_string()),
                None => (r.to_string(), String::new()),
            }
        } else {
            ("rx".to_string(), s.to_string())
        };
        let lname = name.to_ascii_lowercase();
        // An empty argument makes several operators never/always match,
        // and a stray argument to a no-argument operator was silently
        // ignored: both are config typos, fail at load.
        const NEEDS_ARG: &[&str] = &[
            "pm",
            "pmf",
            "pmfromfile",
            "contains",
            "containsword",
            "beginswith",
            "endswith",
            "streq",
            "within",
            "strmatch",
            "eq",
            "ge",
            "gt",
            "le",
            "lt",
            "ipmatch",
            "ipmatchf",
            "ipmatchfromfile",
            "validatebyterange",
            "verifycc",
        ];
        const NO_ARG: &[&str] = &[
            "detectsqli",
            "detectxss",
            "validateurlencoding",
            "validateutf8encoding",
            "unconditionalmatch",
            "nomatch",
        ];
        if NEEDS_ARG.contains(&lname.as_str()) && arg.trim().is_empty() {
            return Err(format!("operator @{lname} requires an argument"));
        }
        if NO_ARG.contains(&lname.as_str()) && !arg.trim().is_empty() {
            return Err(format!("operator @{lname} takes no argument"));
        }
        let m = || Macro::parse(&arg);
        let kind = match lname.as_str() {
            "rx" => {
                let mac = m();
                if mac.is_literal() {
                    OpKind::Rx(Arc::new(Regex::new(&arg).map_err(|e| format!("@rx {arg:?}: {e}"))?))
                } else {
                    OpKind::RxDyn(mac, DynCache::default())
                }
            }
            "pm" => {
                let words: Vec<&str> = arg.split_whitespace().collect();
                if words.is_empty() {
                    return Err("@pm requires at least one word".into());
                }
                OpKind::Pm(Arc::new(AhoCorasick::new(&words)))
            }
            "pmf" | "pmfromfile" => {
                let mut words = Vec::new();
                for f in arg.split_whitespace() {
                    words.extend(read_list_file(base, f)?);
                }
                if words.is_empty() {
                    return Err("@pmFromFile file has no words".into());
                }
                OpKind::Pm(Arc::new(AhoCorasick::new(&words)))
            }
            "contains" => OpKind::Str(StrOp::Contains, m()),
            "containsword" => OpKind::Str(StrOp::ContainsWord, m()),
            "beginswith" => OpKind::Str(StrOp::BeginsWith, m()),
            "endswith" => OpKind::Str(StrOp::EndsWith, m()),
            "streq" => OpKind::Str(StrOp::Streq, m()),
            "within" => OpKind::Str(StrOp::Within, m()),
            "strmatch" => OpKind::StrMatch(arg.as_bytes().to_vec()),
            "eq" => OpKind::Num(NumOp::Eq, m()),
            "ge" => OpKind::Num(NumOp::Ge, m()),
            "gt" => OpKind::Num(NumOp::Gt, m()),
            "le" => OpKind::Num(NumOp::Le, m()),
            "lt" => OpKind::Num(NumOp::Lt, m()),
            "ipmatch" => OpKind::IpMatch(Arc::new(IpSet::parse(&arg)?)),
            "ipmatchf" | "ipmatchfromfile" => {
                let mut all = Vec::new();
                for f in arg.split_whitespace() {
                    all.extend(read_list_file(base, f)?);
                }
                OpKind::IpMatch(Arc::new(IpSet::parse(&all.join(","))?))
            }
            "detectsqli" => OpKind::DetectSqli,
            "detectxss" => OpKind::DetectXss,
            "validatebyterange" => {
                let mut set = ByteSet::new();
                let mut any = false;
                for part in arg.split(',').map(str::trim).filter(|p| !p.is_empty()) {
                    let (a, b) = match part.split_once('-') {
                        Some((a, b)) => (a.trim(), b.trim()),
                        None => (part, part),
                    };
                    let a: u8 = a.parse().map_err(|_| format!("bad byte range {part}"))?;
                    let b: u8 = b.parse().map_err(|_| format!("bad byte range {part}"))?;
                    if a > b {
                        return Err(format!("bad byte range {part}"));
                    }
                    set.insert_range(a, b);
                    any = true;
                }
                if !any {
                    return Err("@validateByteRange requires a range".into());
                }
                OpKind::ValidateByteRange(set)
            }
            "validateurlencoding" => OpKind::ValidateUrlEncoding,
            "validateutf8encoding" => OpKind::ValidateUtf8Encoding,
            "verifycc" => OpKind::VerifyCc(Arc::new(Regex::new(&arg).map_err(|e| e.to_string())?)),
            "verifycpf" => OpKind::VerifyCpf(Arc::new(Regex::new(&arg).map_err(|e| e.to_string())?)),
            "verifyssn" => OpKind::VerifySsn(Arc::new(Regex::new(&arg).map_err(|e| e.to_string())?)),
            "unconditionalmatch" => OpKind::Unconditional,
            "nomatch" => OpKind::NoMatch,
            other => {
                return Err(format!(
                    "operator @{other} is not supported (CORUS refuses to load rules it cannot enforce)"
                ))
            }
        };
        Ok(Operator {
            kind,
            negated,
            name,
            arg,
        })
    }

    pub fn unconditional() -> Operator {
        Operator {
            kind: OpKind::Unconditional,
            negated: false,
            name: "unconditionalMatch".into(),
            arg: String::new(),
        }
    }

    /// Evaluates the operator. `expand` resolves macros in the argument.
    /// Returns (matched, captured data).
    pub fn eval(&self, input: &[u8], expand: &dyn Fn(&Macro) -> Vec<u8>, capture: bool) -> (bool, Option<Capture>) {
        self.eval_checked(input, expand, capture).unwrap_or((false, None))
    }

    /// Like [`Operator::eval`] but reports when no exact decision was possible
    /// (time budget exhausted, invalid dynamic pattern) instead of guessing.
    pub fn eval_checked(
        &self,
        input: &[u8],
        expand: &dyn Fn(&Macro) -> Vec<u8>,
        capture: bool,
    ) -> Result<(bool, Option<Capture>), Inconclusive> {
        // Large inputs: never start (or silently finish) an operator past
        // the deadline. A no-match decided after expiry is inconclusive,
        // not a pass; an exact match stands and the phase-end check in
        // the evaluator still enforces the budget.
        if input.len() > 8192 && crate::budget::expired() {
            return Err(Inconclusive::Timeout);
        }
        let (m, cap) = self.eval_raw(input, expand, capture)?;
        if !m && input.len() > 8192 && crate::budget::expired() {
            return Err(Inconclusive::Timeout);
        }
        if self.negated {
            Ok((!m, None))
        } else {
            Ok((m, cap))
        }
    }

    fn eval_raw(
        &self,
        input: &[u8],
        expand: &dyn Fn(&Macro) -> Vec<u8>,
        capture: bool,
    ) -> Result<(bool, Option<Capture>), Inconclusive> {
        Ok(match &self.kind {
            OpKind::Rx(re) => rx(re, input, capture)?,
            OpKind::RxDyn(mac, cache) => {
                let pat = expand(mac);
                match cache.get(&pat) {
                    Ok(re) => rx(&re, input, capture)?,
                    Err(e) => return Err(Inconclusive::DynamicRegex(e)),
                }
            }
            OpKind::Pm(ac) => match ac.find_checked(input).map_err(|_| Inconclusive::Timeout)? {
                Some((idx, _)) => (true, capture.then(|| vec![ac.pattern(idx).to_vec()])),
                None => (false, None),
            },
            OpKind::Str(op, mac) => {
                let lit;
                let arg: &[u8] = match mac.literal() {
                    Some(l) => l,
                    None => {
                        lit = expand(mac);
                        &lit
                    }
                };
                let m = match op {
                    StrOp::Contains => find_checked(input, arg)?.is_some(),
                    StrOp::ContainsWord => find_word_checked(input, arg)?,
                    StrOp::BeginsWith => input.starts_with(arg),
                    StrOp::EndsWith => input.ends_with(arg),
                    StrOp::Streq => input == arg,
                    StrOp::Within => !input.is_empty() && find_checked(arg, input)?.is_some(),
                };
                (
                    m,
                    (m && capture).then(|| {
                        vec![if *op == StrOp::Within {
                            input.to_vec()
                        } else {
                            arg.to_vec()
                        }]
                    }),
                )
            }
            OpKind::StrMatch(needle) => {
                let m = find_checked(input, needle)?.is_some();
                (m, (m && capture).then(|| vec![needle.clone()]))
            }
            OpKind::Num(op, mac) => {
                let lit;
                let arg: &[u8] = match mac.literal() {
                    Some(l) => l,
                    None => {
                        lit = expand(mac);
                        &lit
                    }
                };
                let (a, b) = (atoi(input), atoi(arg));
                let m = match op {
                    NumOp::Eq => a == b,
                    NumOp::Ge => a >= b,
                    NumOp::Gt => a > b,
                    NumOp::Le => a <= b,
                    NumOp::Lt => a < b,
                };
                (m, (m && capture).then(|| vec![input.to_vec()]))
            }
            OpKind::IpMatch(set) => {
                let m = set.contains(input);
                (m, (m && capture).then(|| vec![input.to_vec()]))
            }
            OpKind::DetectSqli => match crate::sqli::try_detect(input).map_err(|_| Inconclusive::Timeout)? {
                Some(sig) => (true, capture.then(|| vec![sig.as_bytes().to_vec()])),
                None => (false, None),
            },
            OpKind::DetectXss => match crate::xss::try_detect(input).map_err(|_| Inconclusive::Timeout)? {
                Some(sig) => (true, capture.then(|| vec![sig.as_bytes().to_vec()])),
                None => (false, None),
            },
            OpKind::ValidateByteRange(set) => match input.iter().find(|b| !set.contains(**b)) {
                Some(b) => (true, capture.then(|| vec![vec![*b]])),
                None => (false, None),
            },
            OpKind::ValidateUrlEncoding => {
                let mut i = 0;
                let mut bad = false;
                while i < input.len() {
                    if input[i] == b'%' {
                        let ok =
                            input.len() > i + 2 && input[i + 1].is_ascii_hexdigit() && input[i + 2].is_ascii_hexdigit();
                        if !ok {
                            bad = true;
                            break;
                        }
                        i += 3;
                    } else {
                        i += 1;
                    }
                }
                (bad, (bad && capture).then(|| vec![input.to_vec()]))
            }
            OpKind::ValidateUtf8Encoding => {
                let bad = std::str::from_utf8(input).is_err();
                (bad, (bad && capture).then(|| vec![input.to_vec()]))
            }
            OpKind::VerifyCc(re) => verify_scan(re, input, capture, luhn)?,
            OpKind::VerifyCpf(re) => verify_scan(re, input, capture, cpf)?,
            OpKind::VerifySsn(re) => verify_scan(re, input, capture, ssn)?,
            OpKind::Unconditional => (true, None),
            OpKind::NoMatch => (false, None),
        })
    }
}

fn rx(re: &Regex, input: &[u8], capture: bool) -> Result<(bool, Option<Capture>), Inconclusive> {
    if !capture {
        return Ok((re.try_is_match(input).map_err(|_| Inconclusive::Timeout)?, None));
    }
    Ok(match re.try_captures(input).map_err(|_| Inconclusive::Timeout)? {
        Some(c) => (
            true,
            Some(
                c.iter()
                    .map(|g| g.map_or_else(Vec::new, |(s, e)| input[s..e].to_vec()))
                    .collect(),
            ),
        ),
        None => (false, None),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn ev(op: &str, input: &str) -> bool {
        Operator::parse(op, None)
            .unwrap()
            .eval(input.as_bytes(), &|m: &Macro| m.raw.clone().into_bytes(), false)
            .0
    }
    #[test]
    fn operators() {
        assert!(ev("@rx ^a+$", "aaa"));
        assert!(ev("!@rx ^b", "aaa"));
        assert!(ev("@pm foo bar", "xxBARxx"));
        assert!(ev("@contains bc", "abcd"));
        assert!(ev("@containsWord cat", "a cat!"));
        assert!(!ev("@containsWord cat", "concatenate"));
        assert!(ev("@beginsWith ab", "abc"));
        assert!(ev("@endsWith bc", "abc"));
        assert!(ev("@streq abc", "abc"));
        assert!(ev("@within GET POST", "GET"));
        assert!(!ev("@within GET POST", ""));
        assert!(ev("@eq 5", "5"));
        assert!(ev("@gt 4", "5"));
        assert!(ev("@lt 4", "x"));
        assert!(ev("@ipMatch 10.0.0.0/8,192.168.1.1,::1", "10.2.3.4"));
        assert!(ev("@ipMatch 10.0.0.0/8,192.168.1.1,::1", "::1"));
        assert!(!ev("@ipMatch 10.0.0.0/8", "11.0.0.1"));
        assert!(ev("@ipMatch 2001:db8::/32", "2001:db8::5"));
        assert!(ev("@detectSQLi", "1' or '1'='1"));
        assert!(ev("@detectXSS", "<script>alert(1)</script>"));
        assert!(ev("@validateByteRange 32-126", "abc\x01"));
        assert!(!ev("@validateByteRange 32-126", "abc"));
        assert!(ev("@validateUrlEncoding", "a%zz"));
        assert!(!ev("@validateUrlEncoding", "a%20"));
        assert!(!ev("@validateUtf8Encoding", "\u{0}a"));
        assert!(ev("@verifyCC \\d{13,16}", "card 4111111111111111"));
        assert!(ev("@unconditionalMatch", ""));
        assert!(Operator::parse("@rbl x", None).is_err());
    }
    #[test]
    fn kmp_overlaps_and_budget() {
        assert_eq!(find_checked(b"aaaaab", b"aaab").unwrap(), Some(2));
        assert_eq!(find_checked(b"abc", b"").unwrap(), Some(0));
        assert!(find_word_checked(b"aaaa aa", b"aa").unwrap());
        assert!(!find_word_checked(b"aaaa", b"aa").unwrap());
        let _g = crate::budget::enter(Some(std::time::Instant::now() - std::time::Duration::from_millis(1)));
        let big = vec![b'a'; 100_000];
        assert_eq!(find_checked(&big, b"aaab"), Err(Inconclusive::Timeout));
        assert!(Operator::parse("@detectSQLi", None)
            .unwrap()
            .eval_checked(b"hello world", &|m: &Macro| m.raw.clone().into_bytes(), false)
            .is_err());
    }
}
