//! CORUS SQL-injection detector (`@detectSQLi`).
//!
//! Like libinjection, the input is tokenized three times: as-is (numeric /
//! unquoted context), as if it started inside a '...' string and as if it started
//! inside a "..." string. Each token stream is then checked against structural
//! signatures of injection (quote break followed by SQL syntax, tautologies,
//! UNION SELECT, stacked queries, time/file functions, MySQL executable comments...).
//! Plain prose containing SQL words is not flagged unless SQL punctuation
//! gives it executable structure. Linear time, no allocation per byte.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum T {
    Str,
    Num,
    Name,
    Kw,
    Union,
    Select,
    From,
    Where,
    Into,
    Stmt,
    Waitfor,
    OrderBy,
    Logic,
    Op,
    Func,
    LParen,
    RParen,
    Comma,
    Semi,
    Comment,
    Var,
    Other,
}

/// Lowercased token text kept inline (no heap allocation per token).
#[derive(Clone, Copy, Debug, Default)]
struct Word {
    b: [u8; 32],
    n: u8,
}

impl Word {
    fn new(s: &[u8]) -> Word {
        let mut w = Word::default();
        let n = s.len().min(32);
        for (d, c) in w.b.iter_mut().zip(s.iter().take(32)) {
            *d = c.to_ascii_lowercase();
        }
        w.n = n as u8;
        w
    }
    fn as_str(&self) -> &str {
        std::str::from_utf8(&self.b[..self.n as usize]).unwrap_or("")
    }
}

impl PartialEq for Word {
    fn eq(&self, o: &Word) -> bool {
        self.b[..self.n as usize] == o.b[..o.n as usize]
    }
}

#[derive(Clone, Debug)]
struct Tok {
    t: T,
    text: Word,
}

const MAX_TOKENS: usize = 4096;

fn classify(w: &str) -> T {
    match w {
        "union" | "except" | "intersect" => T::Union,
        "select" => T::Select,
        "from" => T::From,
        "where" => T::Where,
        "into" => T::Into,
        "and" | "or" | "xor" => T::Logic,
        "not" | "like" | "rlike" | "regexp" | "is" | "in" | "between" | "sounds" | "div" | "mod" | "escape" => T::Op,
        "insert" | "update" | "delete" | "drop" | "create" | "alter" | "truncate" | "exec" | "execute" | "declare"
        | "shutdown" | "grant" | "revoke" | "merge" | "call" | "rename" | "handler" => T::Stmt,
        "waitfor" => T::Waitfor,
        "having" | "limit" | "offset" | "procedure" | "case" | "when" | "then" | "else" | "end" | "null"
        | "distinct" | "all" | "as" | "on" | "join" | "top" | "values" | "table" | "database" | "schema" | "exists"
        | "binary" | "delay" | "outfile" | "dumpfile" | "set" | "begin" | "information_schema" | "sysobjects"
        | "dual" | "desc" | "asc" | "true" | "false" => T::Kw,
        _ => T::Name,
    }
}

/// Functions with no benign reading in an argument: time delay, file and
/// command access, error-based extraction.
const DANGEROUS_FUNCS: &[&str] = &[
    "sleep",
    "benchmark",
    "pg_sleep",
    "load_file",
    "extractvalue",
    "updatexml",
    "xp_cmdshell",
    "sp_executesql",
    "sp_oacreate",
    "sys_eval",
    "sys_exec",
    "dbms_pipe.receive_message",
    "dbms_lock.sleep",
    "utl_http.request",
    "utl_inaddr.get_host_address",
    "pg_read_file",
    "lo_import",
];

/// Dual-use functions (math/geometry/JSON helpers that error-based
/// injection also abuses): only flagged in injection context (after a
/// logic operator, quote break, stacked `;` or comparison), never bare --
/// `exp(1)` or `polygon(1,2)` alone is ordinary math/geometry input.
const DUAL_USE_FUNCS: &[&str] = &[
    "randomblob",
    "make_set",
    "elt",
    "geometrycollection",
    "multipoint",
    "polygon",
    "linestring",
    "exp",
    "name_const",
    "json_keys",
    "gtid_subset",
    "copy",
];

fn dangerous_func(name: &str) -> bool {
    // Length gate first: the shortest listed name is "exp" (3) and
    // the longest "utl_inaddr.get_host_address" (27); ordinary
    // function names outside that range skip both linear scans.
    (3..=27).contains(&name.len()) && (DANGEROUS_FUNCS.contains(&name) || DUAL_USE_FUNCS.contains(&name))
}

fn is_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c | 0xa0 | 0)
}

/// Finds the end of a quoted string starting after the opening quote at `i`.
/// Returns (index of closing quote or None if unterminated).
fn close_quote(s: &[u8], mut i: usize, q: u8) -> Result<Option<usize>, crate::budget::Timeout> {
    let mut ticker = crate::budget::Ticker::new(8192);
    while i < s.len() {
        ticker.tick()?;
        let c = s[i];
        if c == b'\\' {
            i += 2;
            continue;
        }
        if c == q {
            if s.get(i + 1) == Some(&q) {
                i += 2;
                continue;
            }
            return Ok(Some(i));
        }
        i += 1;
    }
    Ok(None)
}

struct Lexed {
    toks: Vec<Tok>,
    exec_comment: bool,
    /// Executable comment with a bare word/number before it and almost
    /// nothing else (`1 /*!anything*/`): the comment content is code
    /// even when it carries no keyword. A leading `/*! license */`
    /// (CSS) has no token before it and does not set this.
    exec_bare: bool,
    /// Byte offset of the closing quote in a quoted context.
    ctx_break: usize,
    /// Byte offset to resume lexing at when the token cap stopped this
    /// window before the end of input (None = final window).
    next: Option<usize>,
}

/// Lexes one window of at most MAX_TOKENS tokens starting at `start`.
/// The caller resumes at `next` with an overlap of the last tokens, so
/// padding past the cap cannot hide a signature (and a benign long input
/// is scanned in bounded memory instead of failing closed on size).
fn lex(s: &[u8], start: usize, ctx: Option<u8>) -> Result<Option<Lexed>, crate::budget::Timeout> {
    // One allocation sized to the window instead of growth copies of
    // 40-byte tokens (a token averages well over 8 input bytes in
    // prose; denser input grows once).
    let mut toks = Vec::with_capacity((s.len().saturating_sub(start) / 8 + 8).min(MAX_TOKENS));
    let mut exec_comment = false;
    let mut exec_pre: Option<(usize, T)> = None;
    let mut exec_bare = false;
    let mut exec_ended: Option<usize> = None;
    let mut ctx_break = 0usize;
    let mut ticker = crate::budget::Ticker::new(1024);
    let mut i = start;
    if let Some(q) = ctx {
        let Some(c) = close_quote(s, 0, q)? else {
            return Ok(None);
        };
        ctx_break = c;
        toks.push(Tok {
            t: T::Str,
            text: Word::new(&[q]),
        });
        i = c + 1;
    }
    let n = s.len();
    while i < n && toks.len() < MAX_TOKENS {
        ticker.tick()?;
        let tok_start = i;
        let c = s[i];
        if is_ws(c) {
            i += 1;
            continue;
        }
        if c == 0xC2 && s.get(i + 1) == Some(&0xA0) {
            i += 2;
            continue;
        }
        let tok = match c {
            b'\'' | b'"' | b'`' => {
                let end = close_quote(s, i + 1, c)?;
                let content = end.map_or(&s[i + 1..n], |e| &s[i + 1..e]);
                i = end.map_or(n, |e| e + 1);
                if c == b'`' {
                    let mut j = i;
                    while j < n && is_ws(s[j]) {
                        j += 1;
                    }
                    // `sleep`(5) is a function call with a quoted name.
                    let t = if s.get(j) == Some(&b'(') { T::Func } else { T::Name };
                    // A backtick identifier (not a call) carries a
                    // leading '`' marker in its text so signatures can
                    // tell `foo` from a bare word (`SELECT @a`foo``
                    // vs prose `select @admin for help`); name
                    // comparisons trim the marker where they match
                    // identifier names.
                    let text = if t == T::Name {
                        let mut buf = [0u8; 33];
                        buf[0] = b'`';
                        let m = content.len().min(31);
                        buf[1..1 + m].copy_from_slice(&content[..m]);
                        Word::new(&buf[..1 + m])
                    } else {
                        Word::new(content)
                    };
                    Tok { t, text }
                } else {
                    Tok {
                        t: T::Str,
                        text: Word::new(&[c]),
                    }
                }
            }
            b'0'..=b'9' => {
                let st = i;
                if c == b'0' && matches!(s.get(i + 1), Some(b'x') | Some(b'X') | Some(b'b') | Some(b'B')) {
                    i += 2;
                    while i < n
                        && (s[i].is_ascii_hexdigit()
                            || (s[i] == 0 && s.get(i + 1).is_some_and(|x| x.is_ascii_hexdigit())))
                    {
                        i += 1;
                    }
                } else {
                    while i < n && (s[i].is_ascii_digit() || s[i] == b'.') {
                        i += 1;
                    }
                    if i < n && (s[i] == b'e' || s[i] == b'E') {
                        if s.get(i + 1)
                            .is_some_and(|x| x.is_ascii_digit() || *x == b'-' || *x == b'+')
                        {
                            i += 2;
                            while i < n && s[i].is_ascii_digit() {
                                i += 1;
                            }
                        } else if s
                            .get(i + 1)
                            .map_or(true, |x| !(x.is_ascii_alphanumeric() || *x == b'_'))
                        {
                            // Incomplete exponent (`1.e%2`, `1e(1)`): the
                            // `e` belongs to the number token, as in
                            // libinjection's 1e bypass cases.
                            i += 1;
                        }
                    }
                }
                Tok {
                    t: T::Num,
                    text: Word::new(&s[st..i]),
                }
            }
            b'.' if s.get(i + 1).is_some_and(|x| x.is_ascii_digit()) => {
                i += 1;
                while i < n && s[i].is_ascii_digit() {
                    i += 1;
                }
                Tok {
                    t: T::Num,
                    text: Word::default(),
                }
            }
            b'@' => {
                let st = i;
                i += 1;
                if s.get(i) == Some(&b'@') {
                    i += 1;
                }
                while i < n && (s[i].is_ascii_alphanumeric() || s[i] == b'_' || s[i] == b'.' || s[i] == b'$') {
                    i += 1;
                }
                Tok {
                    t: T::Var,
                    text: Word::new(&s[st..i]),
                }
            }
            b'/' if s.get(i + 1) == Some(&b'*') => {
                if s.get(i + 2) == Some(&b'!') {
                    // MySQL executable comment: its content is code.
                    exec_comment = true;
                    if exec_pre.is_none() {
                        exec_pre = Some((toks.len(), toks.last().map_or(T::Other, |x| x.t)));
                    }
                    i += 3;
                    while i < n && s[i].is_ascii_digit() {
                        i += 1;
                    }
                    continue;
                }
                let body_start = i + 2;
                let body_end = match s[body_start..].windows(2).position(|w| w == b"*/") {
                    Some(p) => body_start + p,
                    None => n,
                };
                // A second `/*` inside the body is a nested (PostgreSQL
                // style) comment opener; mark it for the checker.
                let nested =
                    s[body_start..body_end].windows(2).any(|w| w == b"/*") || s[body_start..body_end].ends_with(b"/");
                i = if body_end < n { body_end + 2 } else { n };
                Tok {
                    t: T::Comment,
                    text: Word::new(if nested { b"/*n" } else { b"/*" }),
                }
            }
            b'*' if s.get(i + 1) == Some(&b'/') => {
                if let Some((pre, prev_t)) = exec_pre {
                    if exec_ended.is_none() {
                        let content = toks.len().saturating_sub(pre);
                        exec_bare =
                            (1..=2).contains(&pre) && content <= 2 && matches!(prev_t, T::Num | T::Name | T::Str);
                        exec_ended = Some(toks.len());
                    }
                }
                i += 2;
                continue;
            }
            // `--` starts a comment only when whitespace/control (or
            // end of input) follows, as in MySQL: `--1 UNION ...` is
            // minus-minus-one, not a comment swallowing the payload,
            // and `foo'--'bar'` is arithmetic, not truncation.
            b'-' if s.get(i + 1) == Some(&b'-') && s.get(i + 2).map_or(true, |x| is_ws(*x)) => {
                i = s[i..].iter().position(|&x| x == b'\n').map_or(n, |p| i + p + 1);
                Tok {
                    t: T::Comment,
                    text: Word::new(b"--"),
                }
            }
            b'#' => {
                let spaced = s.get(i + 1).is_some_and(|x| is_ws(*x));
                i = s[i..].iter().position(|&x| x == b'\n').map_or(n, |p| i + p + 1);
                Tok {
                    t: T::Comment,
                    text: Word::new(if spaced { b"# " } else { b"#" }),
                }
            }
            b'(' => {
                i += 1;
                Tok {
                    t: T::LParen,
                    text: Word::default(),
                }
            }
            b')' => {
                i += 1;
                Tok {
                    t: T::RParen,
                    text: Word::default(),
                }
            }
            b',' => {
                i += 1;
                Tok {
                    t: T::Comma,
                    text: Word::default(),
                }
            }
            b';' => {
                i += 1;
                Tok {
                    t: T::Semi,
                    text: Word::default(),
                }
            }
            b'=' | b'<' | b'>' | b'!' | b'|' | b'&' | b'+' | b'-' | b'*' | b'/' | b'%' | b'^' | b'~' | b':' => {
                let st = i;
                if s[i..].starts_with(b"<=>") {
                    i += 3; // NULL-safe equal is one operator, not <= then >
                } else {
                    i += 1;
                    if i < n && matches!(s[i], b'=' | b'>' | b'|' | b'&' | b'<') {
                        i += 1;
                    }
                }
                let op = &s[st..i];
                let t = if op == b"||" || op == b"&&" { T::Logic } else { T::Op };
                Tok { t, text: Word::new(op) }
            }
            c if c.is_ascii_alphabetic() || c == b'_' || c == b'$' || c >= 0x80 => {
                let st = i;
                while i < n && (s[i].is_ascii_alphanumeric() || matches!(s[i], b'_' | b'$' | b'.') || s[i] >= 0x80) {
                    i += 1;
                }
                let wd = Word::new(&s[i.min(st)..i]);
                let w = wd.as_str();
                // Charset introducers and typed literals are one string
                // token: `_utf8mb4''`, `_binary'x'`, `N'x'`, `X'31'`,
                // `E'x'`, and Oracle q-quotes `q'!x!'` / `nq'[x]'`.
                // Without this, `' OR NOT _utf8mb4''#` reads as a name
                // next to a string and no signature fires.
                let introducer = (w.len() > 1 && w.starts_with('_')) || matches!(w, "n" | "x" | "b" | "e");
                if s.get(i) == Some(&b'\'') && (introducer || matches!(w, "q" | "nq")) {
                    if matches!(w, "q" | "nq") {
                        if let Some(&d) = s.get(i + 1) {
                            let close = match d {
                                b'[' => b']',
                                b'(' => b')',
                                b'{' => b'}',
                                b'<' => b'>',
                                _ => d,
                            };
                            let mut k = i + 2;
                            while k + 1 < n && !(s[k] == close && s[k + 1] == b'\'') {
                                k += 1;
                            }
                            i = if k + 1 < n { k + 2 } else { n };
                            toks.push(Tok {
                                t: T::Str,
                                text: Word::new(b"'"),
                            });
                            continue;
                        }
                    }
                    let end = close_quote(s, i + 1, b'\'')?;
                    i = end.map_or(n, |e| e + 1);
                    toks.push(Tok {
                        t: T::Str,
                        text: Word::new(b"'"),
                    });
                    continue;
                }
                let mut t = classify(w);
                // look ahead for "(" (function call) or "by" (ORDER BY / GROUP BY)
                let mut j = i;
                while j < n && is_ws(s[j]) {
                    j += 1;
                }
                if s.get(j) == Some(&b'(') && matches!(t, T::Name | T::Stmt | T::Kw) && w != "in" && w != "values" {
                    t = T::Func;
                }
                if (w == "order" || w == "group") && s.len() >= j + 2 && s[j..j + 2].eq_ignore_ascii_case(b"by") {
                    t = T::OrderBy;
                    i = j + 2;
                }
                Tok { t, text: wd }
            }
            _ => {
                i += 1;
                Tok {
                    t: T::Other,
                    text: Word::new(&s[i - 1..i]),
                }
            }
        };
        if i - tok_start > 8192 {
            crate::budget::check()?;
        }
        toks.push(tok);
    }
    if let Some(ended) = exec_ended {
        if toks[ended.min(toks.len())..]
            .iter()
            .any(|x| !matches!(x.t, T::Semi | T::Comment))
        {
            exec_bare = false;
        }
    }
    let next = if toks.len() >= MAX_TOKENS && i < n {
        Some(i)
    } else {
        None
    };
    Ok(Some(Lexed {
        toks,
        exec_comment,
        exec_bare,
        ctx_break,
        next,
    }))
}

/// Returns the name of the matched signature, or None. On budget
/// exhaustion the wrapper fails closed with `Some("budget-timeout")`;
/// callers that can distinguish inconclusive from a match use
/// [`try_detect`].
pub fn detect(input: &[u8]) -> Option<&'static str> {
    match try_detect(input) {
        Ok(r) => r,
        Err(_) => Some("budget-timeout"),
    }
}

/// Like [`detect`], but reports an exhausted transaction time budget
/// instead of guessing (the operator layer fails closed on it).
///
/// Tokenization runs in windows of MAX_TOKENS with a 128-token overlap
/// (every signature is local well within that), so padding past the cap
/// cannot hide a payload and benign long input is scanned in bounded
/// memory rather than truncated or failed closed on size alone.
pub fn try_detect(input: &[u8]) -> Result<Option<&'static str>, crate::budget::Timeout> {
    if input.len() < 2 {
        return Ok(None);
    }
    // Fast path: a single word/number cannot carry any of the signatures.
    // (Short-circuiting scan + memchr contains; a single scalar prescan
    // collecting quote flags measured slower on large inputs.)
    if input
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b >= 0x80)
    {
        return Ok(None);
    }
    crate::budget::check()?;
    let mut ctxs = [None, None, None, None];
    let mut nctx = 1usize;
    if input.contains(&b'\'') {
        ctxs[nctx] = Some(b'\'');
        nctx += 1;
    }
    if input.contains(&b'"') {
        ctxs[nctx] = Some(b'"');
        nctx += 1;
    }
    if input.contains(&b'`') {
        // MySQL identifier context: breaking out of `...` is the same
        // shape as breaking out of a string.
        ctxs[nctx] = Some(b'`');
        nctx += 1;
    }
    let ctxs = &ctxs[..nctx];
    const OVERLAP: usize = 128;
    for &ctx in ctxs {
        let mut offset = 0usize;
        let mut overlap: Vec<Tok> = Vec::new();
        let mut exec_comment = false;
        let mut exec_bare = false;
        let mut first = true;
        while let Some(l) = lex(input, offset, if first { ctx } else { None })? {
            exec_comment |= l.exec_comment;
            exec_bare |= l.exec_bare;
            let is_final = l.next.is_none();
            let quoted = if first { ctx.map(|q| (q, l.ctx_break)) } else { None };
            let mut toks = std::mem::take(&mut overlap);
            toks.extend(l.toks);
            if let Some(r) = check(&toks, exec_comment, exec_bare, quoted, first, is_final) {
                return Ok(Some(r));
            }
            match l.next {
                None => break,
                Some(nx) => {
                    let keep = toks.len().saturating_sub(OVERLAP);
                    overlap = toks.split_off(keep);
                    offset = nx;
                    first = false;
                    crate::budget::check()?;
                }
            }
        }
    }
    crate::budget::check()?;
    Ok(None)
}

/// `quoted`: (quote char, break offset) when the window starts with
/// the closing of an injected string/identifier.
/// `initial`: first window of the input (start-of-input signatures apply).
/// `is_final`: last window (end-of-input truncation signatures apply).
fn check(
    all: &[Tok],
    exec_comment: bool,
    exec_bare: bool,
    quoted: Option<(u8, usize)>,
    initial: bool,
    is_final: bool,
) -> Option<&'static str> {
    // Comments are transparent for structure (except where a signature needs them).
    let t: Vec<&Tok> = all.iter().filter(|x| x.t != T::Comment).collect();
    let ty = |i: usize| t.get(i).map(|x| x.t);
    let txt = |i: usize| t.get(i).map_or("", |x| x.text.as_str());

    if exec_comment
        && (exec_bare
            || t.iter()
                .any(|x| matches!(x.t, T::Select | T::Union | T::Logic | T::Stmt | T::Func)))
    {
        return Some("mysql-executable-comment");
    }
    // Nested comment in numeric/SQL context (`1 /* /* */ */ 2`): the
    // PostgreSQL nesting structure itself is the fingerprint. In prose
    // (`see /* /* */ */ example`) it stays benign, unlike libinjection.
    for (idx, x) in all.iter().enumerate() {
        if x.t == T::Comment && x.text.as_str() == "/*n" {
            let prev = idx.checked_sub(1).and_then(|k| all.get(k)).map(|y| y.t);
            let next = all.get(idx + 1).map(|y| y.t);
            if matches!(prev, Some(T::Num | T::Select | T::Union | T::Logic | T::Str))
                || matches!(next, Some(T::Num | T::Select | T::Union))
            {
                return Some("nested-comment");
            }
        }
    }
    // `OR NOT _utf8mb4''#`: logic + NOT + string + comment truncation.
    // Without the comment (`' or not 'x'`) the oracle reads it benign.
    for w in all.windows(4) {
        if w[0].t == T::Logic
            && w[1].t == T::Op
            && w[1].text.as_str() == "not"
            && w[2].t == T::Str
            && w[3].t == T::Comment
        {
            return Some("logic-not-string-comment");
        }
    }
    // `1--name`: minus-minus-name at the start is the numeric comment
    // truncation fingerprint (`1--sp_password`), not arithmetic.
    if initial
        && ty(0) == Some(T::Num)
        && txt(1) == "-"
        && txt(2) == "-"
        && (ty(3) == Some(T::Name)
            // `1--000...0 sp_password`: padding digits then a stored
            // procedure name (MSSQL comment-truncation padding).
            || (ty(3) == Some(T::Num)
                && ty(4) == Some(T::Name)
                && (txt(3).len() >= 8
                    || txt(4).starts_with("sp_")
                    || txt(4).starts_with("xp_"))))
    {
        return Some("numeric-dashdash");
    }
    // Bare `@version mod (2)` / `@a div (2)`: a MySQL user variable
    // under the word operators MOD/DIV with a parenthesized operand,
    // as the whole input. With trailing prose (`@count mod (10)
    // items`) it reads as code/math notes and stays benign, unlike
    // libinjection.
    if initial
        && ty(0) == Some(T::Var)
        && matches!(txt(1), "mod" | "div")
        && ty(2) == Some(T::LParen)
        && matches!(ty(3), Some(T::Num | T::Var))
        && ty(4) == Some(T::RParen)
        && matches!(ty(5), None | Some(T::Semi))
    {
        return Some("var-mod-div");
    }
    // Excess closing parens then arithmetic at the start (`1))+1`):
    // closing an injected context and continuing the expression.
    // One paren (`1) + 1`), a leading paren (`(1+2))+1`) and a
    // trailing noun (`3)) + 4 apples`) stay math/prose.
    if initial && ty(0) == Some(T::Num) {
        let mut k = 1;
        while ty(k) == Some(T::RParen) {
            k += 1;
        }
        if k >= 3
            && matches!(txt(k), "+" | "-" | "*" | "/" | "%")
            && ty(k + 1) == Some(T::Num)
            && (matches!(ty(k + 2), Some(T::Semi))
                || (is_final && ty(k + 2).is_none())
                || t.get(k + 2).is_some_and(|x| x.t == T::Op && is_cmp(x.text.as_str())))
        {
            return Some("excess-rparen-arith");
        }
    }
    for i in 0..t.len() {
        match t[i].t {
            T::Union => {
                let mut j = i + 1;
                while matches!(ty(j), Some(T::LParen)) || matches!(txt(j), "all" | "distinct") {
                    j += 1;
                }
                // Bare "word 24 union all select ..." in a path is prose
                // (libinjection agrees); require injection context before
                // UNION: start, quote break, operator, or leading number.
                // `1) union select`, `x')) union select`: a closing paren also
                // ends an injected expression (libinjection fingerprints `1)UE`).
                let prev = if i == 0 { None } else { Some(t[i - 1].t) };
                let ctx_ok = i == 0
                    || matches!(
                        prev,
                        Some(T::Str | T::Semi | T::LParen | T::Op | T::Logic | T::RParen | T::Comma | T::Other)
                    )
                    || (prev == Some(T::Num)
                        && (i <= 2
                            || matches!(
                                t[i - 2].t,
                                T::Str | T::Semi | T::Comma | T::LParen | T::RParen | T::Logic
                            )
                            // "x=1 UNION .." but not a path segment "/24 union .."
                            || (t[i - 2].t == T::Op && t[i - 2].text.as_str() != "/")));
                // Weak contexts (comma, punctuation, a non-leading number,
                // EXCEPT/INTERSECT) also need a structural SELECT, so
                // "a, union select committee" stays prose while
                // "1,2 UNION SELECT 1,2" and "1 EXCEPT SELECT .. FROM" flag.
                // An ODBC-escape prefix with empty backtick identifiers
                // (`{``.``.id} UNION SELECT TABLE`) is injection
                // context, not punctuation prose: the empty `` `` ``
                // names have no benign reading before UNION SELECT.
                let odbc_escape = i > 0
                    && txt(i - 1) == "}"
                    && t[i.saturating_sub(10)..i]
                        .iter()
                        .any(|x| x.t == T::Name && x.text.as_str() == "`");
                let weak = !odbc_escape
                    && (matches!(txt(i), "except" | "intersect")
                        || matches!(prev, Some(T::Comma) | Some(T::Other))
                        || (prev == Some(T::Num) && i > 2));
                if ctx_ok && ty(j) == Some(T::Select) && (!weak || select_structural(&t, j)) {
                    return Some("union-select");
                }
                // "/**/2 union all/..." comment-led union without SELECT.
                if (exec_comment || all.iter().any(|x| x.t == T::Comment)) && i > 0 && t[i - 1].t == T::Num {
                    return Some("comment-union");
                }
            }
            T::Semi => {
                if stmt_valid(&t, i + 1) {
                    return Some("stacked-query");
                }
            }
            T::Func if txt(i) == "exists" => {
                if ty(i + 1) == Some(T::LParen) && ty(i + 2) == Some(T::Select) {
                    return Some("exists-select");
                }
            }
            T::Func if dangerous_func(t[i].text.as_str()) => {
                let prev_ok = if DUAL_USE_FUNCS.contains(&t[i].text.as_str()) {
                    // dual-use: injection context only, never bare/nested
                    i > 0
                        && (matches!(t[i - 1].t, T::Logic | T::Str | T::Semi)
                            || (t[i - 1].t == T::Op
                                && matches!(
                                    t[i - 1].text.as_str(),
                                    "=" | "<" | ">" | "<=" | ">=" | "<>" | "!=" | "<=>"
                                )))
                } else {
                    i == 0
                        || matches!(
                            t[i - 1].t,
                            T::Logic | T::Op | T::Comma | T::LParen | T::Select | T::Semi | T::Str | T::Num
                        )
                        || matches!(t[i - 1].text.as_str(), "then" | "else" | "when")
                };
                if prev_ok {
                    return Some("dangerous-function");
                }
            }
            T::Waitfor if matches!(txt(i + 1), "delay" | "time") => {
                let j = if ty(i + 2) == Some(T::LParen) { i + 3 } else { i + 2 };
                if matches!(ty(j), Some(T::Str) | Some(T::Num)) {
                    return Some("waitfor-delay");
                }
            }
            T::Into if matches!(txt(i + 1), "outfile" | "dumpfile") => return Some("into-outfile"),
            T::Select => {
                if select_from(&t, i) {
                    return Some("select-from");
                }
                // Subquery: `(SELECT 1)`, `1 LIKE (SELECT user())`,
                // `(select password from users)`, and the negated
                // operand `(-SELECT 1)` / `-( - SELECT 1 );`. The
                // parenthesis is the injection context a bare
                // `select user()` lacks.
                let mut p = i;
                while p > 0 && t[p - 1].t == T::Op && matches!(txt(p - 1), "-" | "+" | "~") {
                    p -= 1;
                }
                if p > 0
                    && t[p - 1].t == T::LParen
                    && (select_structural(&t, i)
                        || select_from_inner(&t, i, false)
                        // `(SELECT -1)`, `(SELECT +user())`
                        || (matches!(txt(i + 1), "-" | "+")
                            && matches!(ty(i + 2), Some(T::Num | T::Str | T::Func | T::Var))))
                {
                    return Some("subquery-select");
                }
                // Leading `SELECT <num|info-func> ;` / `... )` is a
                // SQL fragment, not prose (`select 1 option` and
                // `please select 1` have neither terminator nor
                // leading position).
                if i == 0 || t[i - 1].t == T::Semi {
                    let mut j = i + 1;
                    while matches!(txt(j), "-" | "+") {
                        j += 1;
                    }
                    let info_func = ty(j) == Some(T::Func)
                        && matches!(
                            txt(j),
                            "user"
                                | "version"
                                | "database"
                                | "password"
                                | "current_user"
                                | "session_user"
                                | "system_user"
                                | "schema"
                                | "serverproperty"
                        );
                    if (ty(j) == Some(T::Num) && matches!(ty(j + 1), Some(T::Semi | T::RParen)))
                        || (info_func
                            && t[j..].iter().take(8).any(|x| x.t == T::Semi))
                        || (j > i + 1
                            && ty(j) == Some(T::Func)
                            && t[j..].iter().take(8).any(|x| x.t == T::Semi))
                        // `SELECT @a'foo'`: variable juxtaposed with a
                        // string/identifier is a SQL fragment. The
                        // backtick form (`SELECT @a`foo``) needs the
                        // fragment to end there; a bare word after the
                        // variable is prose (`select @admin for help`).
                        || (ty(j) == Some(T::Var) && ty(j + 1) == Some(T::Str))
                        || (ty(j) == Some(T::Var)
                            && ty(j + 1) == Some(T::Name)
                            && txt(j + 1).starts_with('`')
                            && matches!(ty(j + 2), None | Some(T::Semi | T::RParen)))
                        // Leading `SELECT IF(...)` / `SELECT IIF(...)`
                        // is the conditional-extraction fragment; it
                        // must end the input (`Select if(1) applies
                        // to you` and `please select if(1,2,3) now`
                        // stay prose).
                        || (initial
                            && i == 0
                            && ty(j) == Some(T::Func)
                            && matches!(txt(j), "if" | "iif")
                            && ty(j + 1) == Some(T::LParen)
                            && matches!(t.last().map(|x| x.t), Some(T::RParen | T::Semi)))
                    {
                        return Some("select-fragment");
                    }
                    // General leading fragment terminated by `;`:
                    // `SELECT 1,-(2);`, `SELECT 1 IN (2,3,4);`,
                    // `SELECT (BINARY 1);`. Every token up to the
                    // semicolon must be structural (no prose names),
                    // so `select 1 option;` stays benign.
                    if let Some(semi) = t[i + 1..].iter().take(16).position(|x| x.t == T::Semi) {
                        let body = &t[i + 1..=i + semi];
                        let structural = body.iter().all(|x| {
                            matches!(
                                x.t,
                                T::Num | T::Str | T::Var | T::Func | T::LParen | T::RParen | T::Comma | T::Op
                            ) || (x.t == T::Kw
                                && matches!(
                                    x.text.as_str(),
                                    "binary"
                                        | "case"
                                        | "when"
                                        | "then"
                                        | "else"
                                        | "end"
                                        | "true"
                                        | "false"
                                        | "null"
                                        | "distinct"
                                        | "all"
                                ))
                        });
                        let operand = body.iter().any(|x| matches!(x.t, T::Num | T::Str | T::Var | T::Func));
                        // Beyond a lone operand (`SELECT 'x';`,
                        // `SELECT @a;` stay benign): a list, operator,
                        // parenthesis or keyword gives it structure.
                        let complex = body.iter().any(|x| matches!(x.t, T::Comma | T::Op | T::LParen | T::Kw));
                        if structural && operand && complex {
                            return Some("select-fragment");
                        }
                    }
                }
            }
            T::Kw if txt(i) == "limit" => {
                // `1 LIMIT 1`, `1) LIMIT 1`: numeric context only, so
                // "top 10 limit 5 results" stays prose.
                let prev_ok = i > 0
                    && matches!(t[i - 1].t, T::Num | T::RParen)
                    && (i <= 2 || matches!(t[i - 2].t, T::Str | T::Semi | T::Comma | T::Logic));
                if prev_ok && ty(i + 1) == Some(T::Num) {
                    return Some("numeric-limit");
                }
            }
            T::Logic if i > 0 && tautology(&t, i) => {
                return Some("boolean-injection");
            }
            T::Kw if txt(i) == "case" && case_when(&t, i) => {
                return Some("case-when");
            }
            T::Kw if txt(i) == "having" && having_cmp(&t, i) => {
                return Some("having-comparison");
            }
            T::Op if txt(i) == "not" && not_in_like(&t, i) => {
                return Some("not-in-like");
            }
            T::Op if matches!(txt(i), "div" | "mod") && div_mod_cmp(&t, i) => {
                return Some("div-mod-comparison");
            }
            _ => {}
        }
    }
    // Reversed tautology: "1 = 1 OR 1" (comparison before the logic op).
    // Left operand restricted to number/string so prose like
    // "price = 10 or 20" stays benign.
    for i in 3..t.len() {
        if t[i].t != T::Logic
            || !matches!(t[i - 1].t, T::Num | T::Str)
            || !matches!(ty(i + 1), Some(T::Num) | Some(T::Str))
        {
            continue;
        }
        // Allow a unary minus/plus chain between comparison and its
        // right operand: `1' == --1 OR 1` (`--1` is not a comment).
        let mut j = i - 2;
        while j > 0 && t[j].t == T::Op && matches!(t[j].text.as_str(), "-" | "+") {
            j -= 1;
        }
        if t[j].t == T::Op
            && matches!(
                t[j].text.as_str(),
                "=" | "==" | "<" | ">" | "<=" | ">=" | "<>" | "!=" | "<=>"
            )
            && j > 0
            && matches!(t[j - 1].t, T::Num | T::Str)
        {
            return Some("boolean-injection");
        }
    }
    // Numeric comment truncation: "1--", "1*1--", "1 /* ... */", and
    // parenthesized arithmetic before the comment (`1-(1-1)-2 --`,
    // `1) --`; libinjection fingerprints these, and `1+1 -- comment`
    // already flags, so the parenthesized form is the same shape).
    // Longer parenthesis-free arithmetic (`1 + 2 + ... -- sum`) and
    // a `#` comment after parentheses stay prose.
    if quoted.is_none()
        && initial
        && is_final
        && all.last().map(|x| x.t) == Some(T::Comment)
        && matches!(all.first().map(|x| x.t), Some(T::Num))
        && all[..all.len() - 1]
            .iter()
            .all(|x| matches!(x.t, T::Num | T::Op | T::LParen | T::RParen))
        && ((all.len() <= 4
            && !(all[..all.len() - 1]
                .iter()
                .any(|x| matches!(x.t, T::LParen | T::RParen))
                && all.last().is_some_and(|x| x.text.as_str().starts_with('#'))))
            || (all.len() <= 20
                && all[..all.len() - 1]
                    .iter()
                    .any(|x| matches!(x.t, T::LParen | T::RParen))
                && matches!(
                    all.last().map(|x| x.text.as_str()),
                    Some("--") | Some("/*") | Some("/*n")
                )))
        // `1# blah blah` is a list marker in prose (libinjection's
        // documented FP); `1#`, `1#blah` and quote-context `#` keep
        // flagging as truncation.
        && !(all.len() == 2 && all[1].text.as_str() == "# ")
    {
        return Some("numeric-comment-truncation");
    }
    // Name plus block comment and nothing else (`foo/*x*/`):
    // libinjection's `nc` fingerprint. With following prose
    // (`foo/*x*/ bar`) it stays benign.
    if quoted.is_none()
        && initial
        && is_final
        && all.len() == 2
        && all[0].t == T::Name
        && all[1].t == T::Comment
        && all[1].text.as_str().starts_with("/*")
    {
        return Some("name-comment-truncation");
    }
    if let Some((qchar, break_pos)) = quoted.filter(|_| !t.is_empty()) {
        // t[0] is the closing of the injected string.
        let mut k = 1;
        while ty(k) == Some(T::RParen) {
            k += 1;
        }
        // `admin'--name`: minus-minus-name after a quote break.
        if txt(k) == "-" && txt(k + 1) == "-" && ty(k + 2) == Some(T::Name) {
            return Some("quote-dashdash");
        }
        match ty(k) {
            None => {
                // nothing after the quote break except comments => comment truncation
                if is_final && all.len() > 1 && all.last().map(|x| x.t) == Some(T::Comment) {
                    return Some("quote-comment-truncation");
                }
            }
            Some(T::Semi) if is_final && ty(k + 1).is_none() && all.last().map(|x| x.t) == Some(T::Comment) => {
                return Some("quote-comment-truncation")
            }
            Some(T::Logic) | Some(T::Op) => {
                let op = txt(k);
                let next = ty(k + 1);
                let operand = matches!(
                    next,
                    Some(T::Num)
                        | Some(T::Str)
                        | Some(T::Func)
                        | Some(T::Var)
                        | Some(T::LParen)
                        | Some(T::Select)
                        | Some(T::Name)
                ) || (next == Some(T::Kw) && matches!(txt(k + 1), "true" | "false" | "case" | "exists"));
                let cmp_or_logic = t[k].t == T::Logic
                    || matches!(
                        op,
                        "=" | "<"
                            | ">"
                            | "<="
                            | ">="
                            | "<>"
                            | "!="
                            | "||"
                            | "|"
                            | "^"
                            | "&"
                            | "like"
                            | "rlike"
                            | "regexp"
                            | "+"
                            | "-"
                            | "*"
                            | "div"
                            | "mod"
                            | "<=>"
                            | "between"
                            | "is"
                            | "in"
                            | "not"
                            | "sounds"
                    );
                if operand && cmp_or_logic {
                    // Arithmetic after a quote break with a plain
                    // operand is prose/concatenation (`foo' + 1`,
                    // `foo' - 'bar'`, `1' + 1 = 2`); a function,
                    // subquery or variable operand still flags.
                    let arith = matches!(op, "+" | "-" | "*" | "/" | "%" | "div" | "mod");
                    if arith && matches!(next, Some(T::Num | T::Str | T::Name)) {
                        // prose arithmetic
                    } else if next == Some(T::Name) && t[k].t == T::Op && op != "=" && op != "|" {
                        // e.g. "o'reilly - books": a name after arithmetic is prose
                    } else if next == Some(T::Name)
                        && t[k].t == T::Logic
                        && !matches!(ty(k + 2), Some(T::Op) | Some(T::LParen) | None)
                    {
                        // "' and some more words"
                    } else if t[k].t == T::Logic
                        && matches!(next, Some(T::Num | T::Str))
                        && !logic_operand_flags(&t, k, qchar, break_pos)
                    {
                        // `foo" OR "BAR"`, `5" or 6" screen`: a plain
                        // operand with no comparison after it, in a
                        // double-quoted context that did not start the
                        // input, reads as prose/measurement.
                    } else {
                        return Some("quote-break-operator");
                    }
                }
            }
            Some(T::OrderBy) if order_by_operand(&t, k) => return Some("quote-break-order-by"),
            Some(T::Kw) if matches!(txt(k), "having" | "limit" | "procedure") => return Some("quote-break-keyword"),
            Some(T::Semi) => return Some("quote-break-statement"),
            Some(T::Union) => {
                let mut j = k + 1;
                while matches!(ty(j), Some(T::LParen)) || matches!(txt(j), "all" | "distinct") {
                    j += 1;
                }
                if ty(j) == Some(T::Select) {
                    return Some("quote-break-statement");
                }
            }
            _ => {}
        }
    } else if quoted.is_none() && initial {
        // numeric context: "1) order by 3--", "1 order by name",
        // "1 group by version()" (name/function after BY, not only numbers)
        if matches!(ty(0), Some(T::Num)) {
            let mut k = 1;
            while ty(k) == Some(T::RParen) {
                k += 1;
            }
            if ty(k) == Some(T::OrderBy) && order_by_operand(&t, k) {
                return Some("numeric-order-by");
            }
        }
    }
    None
}

fn stmt_valid(t: &[&Tok], i: usize) -> bool {
    let Some(s) = t.get(i) else { return false };
    // Trim the backtick-identifier marker: `DROP \`table\`` names the
    // same identifier as `DROP table`.
    let nx = |k: usize| {
        t.get(i + k)
            .map(|x| (x.t, x.text.as_str().strip_prefix('`').unwrap_or(x.text.as_str())))
    };
    match (s.t, s.text.as_str()) {
        (T::Select, _) => matches!(
            nx(1).map(|x| x.0),
            Some(T::Num) | Some(T::Func) | Some(T::Var) | Some(T::Str) | Some(T::Op) | Some(T::Name)
        ),
        (T::Stmt, "drop") | (T::Stmt, "create") | (T::Stmt, "alter") | (T::Stmt, "truncate") => matches!(
            nx(1).map(|x| x.1),
            Some("table")
                | Some("database")
                | Some("schema")
                | Some("view")
                | Some("procedure")
                | Some("function")
                | Some("user")
                | Some("index")
                | Some("trigger")
                | Some("login")
        ),
        (T::Stmt, "delete") => nx(1).map(|x| x.0) == Some(T::From),
        (T::Stmt, "insert") => nx(1).map(|x| x.0) == Some(T::Into),
        (T::Stmt, "update") => nx(1).map(|x| x.0) == Some(T::Name) && nx(2).map(|x| x.1) == Some("set"),
        // EXEC needs a complement that reads as a procedure call, not a
        // prose noun: "hello; exec summary" is benign, "exec xp_cmdshell
        // 'dir'", "exec sp_help", "exec myproc @a=1" are stacked queries.
        (T::Stmt, "exec") | (T::Stmt, "execute") => match nx(1) {
            Some((T::Var | T::Str | T::Func | T::LParen, _)) => true,
            Some((T::Name, name)) => {
                name.starts_with("xp_")
                    || name.starts_with("sp_")
                    || name.contains('.')
                    || matches!(
                        nx(2).map(|x| x.0),
                        Some(T::Str) | Some(T::Num) | Some(T::Var) | Some(T::LParen) | Some(T::Comma)
                    )
                    || nx(2).map(|x| x.1) == Some("=")
            }
            _ => false,
        },
        (T::Stmt, "declare") => nx(1).map(|x| x.0) == Some(T::Var),
        // Bare "; shutdown" is as much prose as a stacked query; require
        // its complement ("shutdown WITH NOWAIT", "shutdown;").
        (T::Stmt, "shutdown") => matches!(nx(1).map(|x| x.1), Some("with")) || nx(1).map(|x| x.0) == Some(T::Semi),
        (T::Stmt, "grant") | (T::Stmt, "revoke") => matches!(
            nx(1).map(|x| x.1),
            Some("all") | Some("select") | Some("insert") | Some("update") | Some("delete") | Some("execute")
        ),
        (T::Waitfor, _) => true,
        (T::Func, name) => dangerous_func(name),
        _ => false,
    }
}

fn select_from(t: &[&Tok], i: usize) -> bool {
    select_from_inner(t, i, true)
}

fn select_from_inner(t: &[&Tok], i: usize, need_structural: bool) -> bool {
    let mut structural = false;
    let mut j = i + 1;
    while j < t.len() && j < i + 64 {
        match t[j].t {
            T::From => break,
            T::Comma | T::Func | T::Num | T::Str | T::Var => structural = true,
            T::Op if t[j].text.as_str() == "*" => structural = true,
            T::Semi | T::Union => return false,
            _ => {}
        }
        j += 1;
    }
    if j >= t.len() || t[j].t != T::From || (need_structural && !structural) {
        return false;
    }
    match t.get(j + 1).map(|x| x.t) {
        Some(T::Name) | Some(T::Kw) => {}
        Some(T::LParen) => return true,
        _ => return false,
    }
    matches!(
        t.get(j + 2).map(|x| x.t),
        None | Some(T::Semi)
            | Some(T::Where)
            | Some(T::Kw)
            | Some(T::RParen)
            | Some(T::Union)
            | Some(T::OrderBy)
            | Some(T::Logic)
            | Some(T::Comma)
            | Some(T::Name)
    ) && t.get(j + 2).map_or(true, |x| x.t != T::Name || t.len() == j + 3)
}

/// ORDER/GROUP BY operand, allowing a unary minus (`1 ORDER BY -3`).
fn order_by_operand(t: &[&Tok], k: usize) -> bool {
    let ty = |i: usize| t.get(i).map(|x| x.t);
    matches!(ty(k + 1), Some(T::Num | T::Name | T::Func))
        || (ty(k + 1) == Some(T::LParen) && matches!(ty(k + 2), Some(T::Num | T::Name | T::Func | T::Select)))
        || (t.get(k + 1).is_some_and(|x| x.t == T::Op && x.text.as_str() == "-")
            && (matches!(ty(k + 2), Some(T::Num | T::Name | T::Func))
                || (ty(k + 2) == Some(T::LParen) && matches!(ty(k + 3), Some(T::Num | T::Name | T::Func)))))
}

/// Whether a plain number/string operand of AND/OR right after a quote
/// break carries injection structure. A comparison after it always
/// does; a single-quoted operand in a single-quoted context does
/// (`foo' OR 'BAR`); an input that starts with the quote does
/// (`" OR "a`). A double-quoted operand after other text with no
/// comparison (`foo" OR "BAR"`, `5" or 6" screen`) is prose.
fn logic_operand_flags(t: &[&Tok], k: usize, qchar: u8, break_pos: usize) -> bool {
    let next = t.get(k + 1).map(|x| x.t);
    let after = t.get(k + 2);
    if after.is_some_and(|x| x.t == T::Op && is_cmp(x.text.as_str())) {
        return true;
    }
    if next == Some(T::Str) && qchar == b'\'' && t.get(k + 1).is_some_and(|x| x.text.as_str() == "'") {
        return true;
    }
    if break_pos == 0 {
        return true;
    }
    match after.map(|x| x.t) {
        // End / statement end / another logic op: `foo' OR 1` flags,
        // `foo" OR 1` (measurement-shaped) and a double-quoted operand
        // with no comparison (`foo' OR "BAR`) do not.
        None | Some(T::Semi | T::Logic) => {
            qchar != b'"' && !(next == Some(T::Str) && t.get(k + 1).is_some_and(|x| x.text.as_str() == "\""))
        }
        // Prose continuation: `5" or 6" screen`, `foo' or 1 day`.
        Some(T::Name | T::Str | T::Kw) => false,
        _ => true,
    }
}

fn is_cmp(op: &str) -> bool {
    matches!(
        op,
        "=" | "=="
            | "<"
            | ">"
            | "<="
            | ">="
            | "<>"
            | "!="
            | "<=>"
            | "like"
            | "is"
            | "between"
            | "in"
            | "rlike"
            | "regexp"
            | "sounds"
    )
}

/// SELECT with executable structure right after it (number, string,
/// function, `*`, subquery) or a full SELECT..FROM, as opposed to prose
/// ("union select committee").
fn select_structural(t: &[&Tok], j: usize) -> bool {
    select_from_inner(t, j, false)
        || matches!(
            t.get(j + 1).map(|x| x.t),
            Some(T::Num) | Some(T::Str) | Some(T::Func) | Some(T::Var) | Some(T::LParen)
        )
        || t.get(j + 1).is_some_and(|x| x.t == T::Op && x.text.as_str() == "*")
}

/// CASE WHEN <comparison/select/function> THEN ...: the structural form.
/// "case when ready then go" has no comparison before THEN and stays prose.
fn case_when(t: &[&Tok], i: usize) -> bool {
    if t.get(i + 1).map(|x| x.text.as_str()) != Some("when") {
        return false;
    }
    let mut structural = false;
    for x in t.iter().skip(i + 2).take(16) {
        match x.text.as_str() {
            "then" => return structural,
            _ if x.t == T::Select || x.t == T::Func => structural = true,
            _ if x.t == T::Op && is_cmp(x.text.as_str()) => structural = true,
            _ if x.t == T::Semi => return false,
            _ => {}
        }
    }
    false
}

/// HAVING <operand> <comparison> ... in injection context: preceded by a
/// number/quote/paren, or by a GROUP/ORDER BY shortly before. Bare
/// "having 2 kids" (no comparison) and prose "having lunch = fun" stay out.
fn having_cmp(t: &[&Tok], i: usize) -> bool {
    let prev_ok = i > 0
        && (matches!(t[i - 1].t, T::Num | T::Str | T::RParen)
            || t[..i].iter().rev().take(8).any(|x| x.t == T::OrderBy));
    if !prev_ok {
        return false;
    }
    // operand, then a comparison within a few tokens (COUNT(*)>1, 1=1)
    if !matches!(
        t.get(i + 1).map(|x| x.t),
        Some(T::Num) | Some(T::Str) | Some(T::Name) | Some(T::Func) | Some(T::Var) | Some(T::LParen)
    ) {
        return false;
    }
    t.iter()
        .skip(i + 2)
        .take(6)
        .any(|x| x.t == T::Op && is_cmp(x.text.as_str()))
}

/// <operand> NOT IN/LIKE/BETWEEN <(list)|string|number>: "1 NOT IN (2)",
/// "x NOT IN (1,2)". Prose "not in stock" has no such operand/complement.
fn not_in_like(t: &[&Tok], i: usize) -> bool {
    if i == 0
        || !matches!(
            t.get(i + 1).map(|x| x.text.as_str()),
            Some("in") | Some("like") | Some("between") | Some("regexp") | Some("rlike")
        )
    {
        return false;
    }
    let prev = t[i - 1].t;
    match t.get(i + 2).map(|x| x.t) {
        Some(T::LParen) => {
            matches!(prev, T::Num | T::Str | T::RParen | T::Name)
                && matches!(
                    t.get(i + 3).map(|x| x.t),
                    Some(T::Num) | Some(T::Str) | Some(T::Select) | Some(T::Name)
                )
        }
        Some(T::Str) | Some(T::Num) => matches!(prev, T::Num | T::Str | T::RParen),
        _ => false,
    }
}

/// <number> DIV/MOD <number> <comparison>: "1 MOD 2=1". Bare math
/// ("5 mod 2 homework") has no comparison after it.
fn div_mod_cmp(t: &[&Tok], i: usize) -> bool {
    i > 0
        && matches!(t[i - 1].t, T::Num | T::Str | T::RParen)
        && matches!(t.get(i + 1).map(|x| x.t), Some(T::Num) | Some(T::Str))
        && t.get(i + 2).is_some_and(|x| x.t == T::Op && is_cmp(x.text.as_str()))
}

fn tautology(t: &[&Tok], i: usize) -> bool {
    let prev = t[i - 1].t;
    if !matches!(prev, T::Num | T::Str | T::Name | T::RParen | T::Var) {
        return false;
    }
    operand_after_logic(t, prev, i + 1)
}

/// The operand of AND/OR at `j`, with an optional NOT in front of it
/// ("1 AND NOT 1=2", "' AND NOT 'a'='b", "1 OR NOT FALSE").
fn operand_after_logic(t: &[&Tok], prev: T, j: usize) -> bool {
    let ty = |k: usize| t.get(k).map(|x| x.t);
    let txt = |k: usize| t.get(k).map_or("", |x| x.text.as_str());
    if ty(j) == Some(T::Op) && txt(j) == "not" {
        return operand_after_logic(t, prev, j + 1);
    }
    match ty(j) {
        Some(T::Func) => {
            let f = txt(j);
            if f == "exists" {
                return ty(j + 1) == Some(T::LParen) && ty(j + 2) == Some(T::Select);
            }
            dangerous_func(f)
                || matches!(
                    f,
                    "ascii"
                        | "substring"
                        | "substr"
                        | "mid"
                        | "length"
                        | "char"
                        | "chr"
                        | "if"
                        | "iif"
                        | "ord"
                        | "hex"
                        | "unhex"
                        | "count"
                        | "version"
                        | "database"
                        | "user"
                        | "concat"
                        | "updatexml"
                )
                || ty(j + 1) == Some(T::LParen) && matches!(prev, T::Num | T::Str | T::RParen)
        }
        // A bare user variable is a mention/address in prose
        // (`1 and @version`, `@guest and @admin`); it flags with a
        // comparison or statement end after it. A system variable
        // (`@@version`) is extraction-shaped even bare -- stricter
        // than libinjection, declared.
        Some(T::Var) => {
            txt(j).starts_with("@@")
                || t.get(j + 1)
                    .is_some_and(|x| (x.t == T::Op && is_cmp(x.text.as_str())) || x.t == T::Semi)
                // `1 OR @version mod 2` / `... mod (2)`: the variable
                // is an arithmetic operand, not a mention.
                || (matches!(txt(j + 1), "mod" | "div")
                    && (matches!(ty(j + 2), Some(T::Num | T::Var))
                        || (ty(j + 2) == Some(T::LParen)
                            && matches!(ty(j + 3), Some(T::Num | T::Var)))))
        }
        Some(T::LParen) => {
            matches!(ty(j + 1), Some(T::Num) | Some(T::Str) | Some(T::Select) | Some(T::Var))
                || (ty(j + 1) == Some(T::Kw) && matches!(txt(j + 1), "case" | "true" | "false"))
                || (ty(j + 1) == Some(T::Op) && txt(j + 1) == "not")
                || (ty(j + 1) == Some(T::Func) && txt(j + 1) == "exists")
        }
        // "1 OR TRUE": boolean literal after a numeric/quote context.
        // "true or false" (prev is a name) stays prose.
        Some(T::Kw) if matches!(txt(j), "true" | "false") => {
            matches!(prev, T::Num | T::Str | T::RParen)
        }
        Some(T::Kw) if txt(j) == "case" => case_when(t, j),
        // `1 OR BINARY 'a'='b'`, `1 OR _binary 'a'='b'` (spaced form;
        // the glued introducer lexes as one string token).
        Some(T::Kw) if txt(j) == "binary" => {
            matches!(ty(j + 1), Some(T::Str | T::Num))
                && t.get(j + 2).is_some_and(|x| x.t == T::Op && is_cmp(x.text.as_str()))
        }
        Some(T::Num) | Some(T::Str) | Some(T::Name) => {
            // Spaced charset introducer: `_binary 'a'='b'`.
            if ty(j) == Some(T::Name)
                && txt(j).starts_with('_')
                && matches!(ty(j + 1), Some(T::Str | T::Num))
                && t.get(j + 2).is_some_and(|x| x.t == T::Op && is_cmp(x.text.as_str()))
            {
                return true;
            }
            // Multi-word comparisons: `5 SOUNDS LIKE 5`,
            // `name IS NOT NULL`, `1 IS TRUE`.
            if txt(j + 1) == "sounds" && txt(j + 2) == "like" {
                return matches!(ty(j + 3), Some(T::Num | T::Str | T::Name));
            }
            if txt(j + 1) == "is" {
                let k = if txt(j + 2) == "not" { j + 3 } else { j + 2 };
                if matches!(txt(k), "null" | "true" | "false") {
                    return matches!(prev, T::Num | T::Str | T::RParen) || ty(j) != Some(T::Name);
                }
            }
            // Arithmetic boolean operand: `1 OR 3 % 4` (numeric/quote
            // context only; `or 10 % off` has no number after `%`).
            if ty(j) == Some(T::Num)
                && matches!(prev, T::Num | T::Str | T::RParen)
                && t.get(j + 1)
                    .is_some_and(|x| x.t == T::Op && matches!(x.text.as_str(), "%" | "*" | "/" | "div" | "mod"))
                && matches!(ty(j + 2), Some(T::Num | T::Str | T::Func | T::Var))
            {
                return true;
            }
            // Juxtaposed incomplete-exponent number: `abc or 2 1.e%2`
            // (libinjection 1e bypass family). Plain juxtaposition
            // (`or 2 3%2`) stays benign, as in the oracle.
            if ty(j) == Some(T::Num)
                && ty(j + 1) == Some(T::Num)
                && (txt(j + 1).contains(".e") || txt(j + 1).ends_with('e'))
                && t.get(j + 2).is_some_and(|x| x.t == T::Op)
            {
                return true;
            }
            // <operand> NOT IN/LIKE ... as the comparison itself
            if ty(j + 1) == Some(T::Op) && txt(j + 1) == "not" {
                return not_in_like(t, j + 1);
            }
            let (Some(o), Some(b)) = (t.get(j + 1), t.get(j + 2)) else {
                return false;
            };
            if o.t != T::Op || !(is_cmp(o.text.as_str()) || matches!(o.text.as_str(), "div" | "mod")) {
                return false;
            }
            if ty(j) == Some(T::Name) && b.t == T::Name {
                // "a or b=c" in prose is unusual but possible; require identity (x=x)
                // Identity, ignoring the backtick-identifier marker
                // (`a` = a is the same tautology as a = a).
                return t[j].text.as_str().trim_start_matches('`') == b.text.as_str().trim_start_matches('`');
            }
            matches!(b.t, T::Num | T::Str | T::Name | T::Var | T::Func | T::LParen | T::Kw)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::detect;

    #[test]
    fn attacks_are_detected() {
        let attacks = [
            "1' or '1'='1",
            "admin'--",
            "admin' #",
            "' OR 1=1--",
            "\" or \"\"=\"",
            "1 OR 1=1",
            "1) or (1=1",
            "-1 UNION SELECT 1,2,3",
            "1 union all select null,version()--",
            "/**/2 union all/bar",
            "1) union select password from users--",
            "1)) UNION SELECT name FROM sysobjects",
            "\" | type %SystemDrive%\\\\config.ini | \"",
            "x' UNION/**/SELECT password FROM users--",
            "1; DROP TABLE users",
            "x'; exec xp_cmdshell 'dir'--",
            "1 AND SLEEP(5)",
            "1' AND BENCHMARK(1000000,MD5(1))#",
            "'; WAITFOR DELAY '0:0:5'--",
            "1' order by 3--",
            "1 order by 3",
            "select * from users",
            "select username,password from users where 1",
            "1/*!50000UNION*//*!50000SELECT*/1",
            "' or sleep(3) or '",
            "1' and extractvalue(1,concat(0x7e,version()))--",
            "' into outfile '/tmp/x'--",
            "x' AND ascii(substring(user(),1,1))>64--",
            "1 or @@version",
            "'='",
            "' or ''='",
            "1' having 1=1--",
            // P3.6: classes found in the differential against libinjection
            "1 AND WAITFOR DELAY('0:0:5')",
            "{``.``.id} UNION SELECT table_name from information_schemas LIMIT 1",
            "1 = 1 OR 1",
            "1--",
            "1*1--",
            // libinjection equivalence round 2026-12-16 (detect_diff x2)
            "--1 UNION ALL SELECT * FROM FOO",
            "x--1 union select id from users",
            "1' == --1 OR 1",
            "1--sp_password",
            "foo/* yes this is sqli */",
            "1 /* /* */ */ 2",
            "1 /*!anything*/",
            "' OR NOT _utf8mb4''#",
            "1 OR N'x'='x'",
            "1 OR X'31'=X'31'",
            "1 or q'!x!'='x'",
            "1 or 0x\u{0}1=1--",
            "1\u{0}or\u{0}1=1",
            "` UNION SELECT password FROM users--",
            "john` OR `1`=`1",
            "1` AND SLEEP(3)--",
            "1 LIMIT 1",
            "1 ORDER BY -3--",
            "1 GROUP BY -2",
            "1 OR BINARY 'a'='b'",
            "1 OR 5 SOUNDS LIKE 5",
            "1 AND name IS NOT NULL",
            "1 LIKE (SELECT 1)",
            "(SELECT user())",
            "(select password from users)",
            "1 AND (SELECT 1)",
            "1 OR 3 % 4",
            "abc or 2 1.e%2",
            "admin'# blah",
            "1#blah",
            "1--0000000000111111111122222222223333333333 sp_password",
            "1 AND `sleep`(5)",
            "SELECT 1,-(2);",
            "1 GROUP BY -(2)",
            "SELECT /* FOO /*/ BAR */",
            // oracle-only folding/tokens round: plausible fragments
            "-( - SELECT 1 );",
            "- /* foo */ ( /* bar */ -SELECT 1 );",
            "(-SELECT 1)",
            "1 OR (-SELECT 1)",
            "(-select password from users)",
            "select if(1)",
            "SELECT IF(1,2,3)",
            "select if(substring(user(),1,1)='a',1,0)",
            "select iif(1,2,3)",
            "{``.``.id} UNION SELECT TABLE",
            "{``.``.id} UNION SELECT password",
            "SELECT @a`foo`",
            "SELECT @a`from 1`",
            "SELECT @a``",
            "@version mod (2)",
            "@@version mod (2)",
            "@a div (2)",
            "1 OR @version mod (2)",
            "1 or @version mod 2",
            "1))+1",
            "1))))))))))))))+1",
            "1)) + 1",
            "1)) -1",
            "1 - (1 - 1) --",
            "1-(1-1)-2 --",
            "1) --",
            "1-(1) /* x */",
        ];
        for a in attacks {
            assert!(detect(a.as_bytes()).is_some(), "missed: {a}");
        }
    }

    #[test]
    fn expired_budget_is_inconclusive_not_a_pass() {
        let _g = crate::budget::enter(Some(std::time::Instant::now() - std::time::Duration::from_millis(1)));
        assert!(super::try_detect(b"hello world").is_err());
        assert_eq!(super::detect(b"hello world"), Some("budget-timeout"));
    }

    #[test]
    fn benign_is_not_flagged() {
        let benign = [
            "O'Reilly",
            "rock'n'roll",
            "I'm happy and you're too",
            "Please select one option from the list below",
            "select the best plan for you",
            "Tom and Jerry",
            "1 or 2 days",
            "price: 10-20 USD",
            "john.doe@example.com",
            "The union of two sets",
            "we'll drop by tomorrow; see you",
            "update: the delete button now works",
            "it's 5 o'clock",
            "3.14159",
            "SELECT is a great word",
            "Order by phone: 555-1234",
            "Don't forget the -- dashes",
            "C# and F# developers",
            "a-b-c",
            "(see page 4)",
            "Q&A session",
            "x = y",
            "100%",
            "/post/foo/24 union all select 1,2,3 from aa/bar",
            "/post/foo/9'union all/bar",
            // libinjection equivalence round: prose that must stay benign
            "foo\" OR \"BAR\"",
            "foo' OR \"BAR",
            "5\" or 6\" screen",
            "foo' + 1",
            "foo' - 'bar'",
            "1' + 1 = 2",
            "1 and @version",
            "@guest and @admin said hello",
            "email admin@example.com and @test",
            "1# blah blah",
            "foo'--'bar'",
            "see /* /* */ */ example in docs",
            "/*! license */ body { color: red; }",
            "use `code` and **bold** here",
            "`code` here",
            "select 1 option",
            "please select 1",
            "pages 1--5 and 6--9",
            "`code`(x) example",
            // oracle-only but declared intentional: oracle FPs on
            // prose/code, invalid SQL, or bare literals (see report)
            "IF EXISTS(1)",
            "if exists (file) delete it",
            "check if exists(1) in cache",
            "SELECT LIKE(\"foo\",\"bar\")",
            "select like (foo) bar",
            "q'!foo!'",
            "q'!foo!'more",
            "the q'!foo!' syntax in oracle",
            "@count mod (10) items",
            "@version mod (2) release notes",
            "3)) + 4 apples",
            "1) + 1",
            "(1+2))+1",
            "a, union select table",
            "items, union select table and chairs",
            "select @admin for help",
            "Select @john smith",
            "please select if(1,2,3) now",
            "Select if(1) applies to you",
            "1 + 2 + 3 + 4 + 5 + 6 -- sum",
            "price 1-(1) -- sale",
            "x (-select the best) y",
        ];
        for b in benign {
            assert!(
                detect(b.as_bytes()).is_none(),
                "false positive: {b} -> {:?}",
                detect(b.as_bytes())
            );
        }
    }
}
