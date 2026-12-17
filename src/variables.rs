//! SecLang variables and target specifications (`ARGS|!ARGS:foo|&REQUEST_HEADERS:Host|TX:/^x/`).

use crate::regex::Regex;
use std::sync::Arc;

macro_rules! vars {
    ($( $id:ident = $name:expr, $multi:expr; )*) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        #[repr(u8)]
        pub enum VarKind { $($id),* }
        pub const ALL_VARS: &[VarKind] = &[$(VarKind::$id),*];
        impl VarKind {
            pub fn name(self) -> &'static str { match self { $(VarKind::$id => $name),* } }
            pub fn is_collection(self) -> bool { match self { $(VarKind::$id => $multi),* } }
            pub fn from_name(s: &str) -> Option<VarKind> {
                let u = s.to_ascii_uppercase();
                match u.as_str() { $($name => Some(VarKind::$id),)* _ => None }
            }
        }
    }
}

vars! {
    ArgsCombinedSize = "ARGS_COMBINED_SIZE", false;
    AuthType = "AUTH_TYPE", false;
    Duration = "DURATION", false;
    FilesCombinedSize = "FILES_COMBINED_SIZE", false;
    FullRequest = "FULL_REQUEST", false;
    FullRequestLength = "FULL_REQUEST_LENGTH", false;
    HighestSeverity = "HIGHEST_SEVERITY", false;
    InboundDataError = "INBOUND_DATA_ERROR", false;
    MatchedVar = "MATCHED_VAR", false;
    MatchedVarName = "MATCHED_VAR_NAME", false;
    MultipartBoundaryQuoted = "MULTIPART_BOUNDARY_QUOTED", false;
    MultipartBoundaryWhitespace = "MULTIPART_BOUNDARY_WHITESPACE", false;
    MultipartCrlfLfLines = "MULTIPART_CRLF_LF_LINES", false;
    MultipartDataAfter = "MULTIPART_DATA_AFTER", false;
    MultipartDataBefore = "MULTIPART_DATA_BEFORE", false;
    MultipartFileLimitExceeded = "MULTIPART_FILE_LIMIT_EXCEEDED", false;
    MultipartHeaderFolding = "MULTIPART_HEADER_FOLDING", false;
    MultipartInvalidHeaderFolding = "MULTIPART_INVALID_HEADER_FOLDING", false;
    MultipartInvalidPart = "MULTIPART_INVALID_PART", false;
    MultipartInvalidQuoting = "MULTIPART_INVALID_QUOTING", false;
    MultipartLfLine = "MULTIPART_LF_LINE", false;
    MultipartMissingSemicolon = "MULTIPART_MISSING_SEMICOLON", false;
    MultipartStrictError = "MULTIPART_STRICT_ERROR", false;
    MultipartUnmatchedBoundary = "MULTIPART_UNMATCHED_BOUNDARY", false;
    OutboundDataError = "OUTBOUND_DATA_ERROR", false;
    PathInfo = "PATH_INFO", false;
    QueryString = "QUERY_STRING", false;
    RemoteAddr = "REMOTE_ADDR", false;
    RemoteHost = "REMOTE_HOST", false;
    RemotePort = "REMOTE_PORT", false;
    RemoteUser = "REMOTE_USER", false;
    ReqbodyError = "REQBODY_ERROR", false;
    ReqbodyErrorMsg = "REQBODY_ERROR_MSG", false;
    ReqbodyProcessor = "REQBODY_PROCESSOR", false;
    ReqbodyProcessorError = "REQBODY_PROCESSOR_ERROR", false;
    ReqbodyProcessorErrorMsg = "REQBODY_PROCESSOR_ERROR_MSG", false;
    RequestBasename = "REQUEST_BASENAME", false;
    RequestBody = "REQUEST_BODY", false;
    RequestBodyLength = "REQUEST_BODY_LENGTH", false;
    RequestFilename = "REQUEST_FILENAME", false;
    RequestLine = "REQUEST_LINE", false;
    RequestMethod = "REQUEST_METHOD", false;
    RequestProtocol = "REQUEST_PROTOCOL", false;
    RequestUri = "REQUEST_URI", false;
    RequestUriRaw = "REQUEST_URI_RAW", false;
    ResponseBody = "RESPONSE_BODY", false;
    ResponseContentLength = "RESPONSE_CONTENT_LENGTH", false;
    ResponseContentType = "RESPONSE_CONTENT_TYPE", false;
    ResponseProtocol = "RESPONSE_PROTOCOL", false;
    ResponseStatus = "RESPONSE_STATUS", false;
    ServerAddr = "SERVER_ADDR", false;
    ServerName = "SERVER_NAME", false;
    ServerPort = "SERVER_PORT", false;
    SessionId = "SESSIONID", false;
    StatusLine = "STATUS_LINE", false;
    Time = "TIME", false;
    TimeDay = "TIME_DAY", false;
    TimeEpoch = "TIME_EPOCH", false;
    TimeHour = "TIME_HOUR", false;
    TimeMin = "TIME_MIN", false;
    TimeMon = "TIME_MON", false;
    TimeSec = "TIME_SEC", false;
    TimeWday = "TIME_WDAY", false;
    TimeYear = "TIME_YEAR", false;
    UniqueId = "UNIQUE_ID", false;
    UrlencodedError = "URLENCODED_ERROR", false;
    UriParseError = "URI_PARSE_ERROR", false;
    ArgumentsLimitReached = "ARGUMENTS_LIMIT_REACHED", false;
    UserId = "USERID", false;
    WebAppId = "WEBAPPID", false;
    // ---- collections ----
    Args = "ARGS", true;
    ArgsGet = "ARGS_GET", true;
    ArgsPost = "ARGS_POST", true;
    ArgsPath = "ARGS_PATH", true;
    ArgsNames = "ARGS_NAMES", true;
    ArgsGetNames = "ARGS_GET_NAMES", true;
    ArgsPostNames = "ARGS_POST_NAMES", true;
    RequestHeaders = "REQUEST_HEADERS", true;
    RequestHeadersNames = "REQUEST_HEADERS_NAMES", true;
    RequestCookies = "REQUEST_COOKIES", true;
    RequestCookiesNames = "REQUEST_COOKIES_NAMES", true;
    ResponseHeaders = "RESPONSE_HEADERS", true;
    ResponseHeadersNames = "RESPONSE_HEADERS_NAMES", true;
    Files = "FILES", true;
    FilesNames = "FILES_NAMES", true;
    FilesSizes = "FILES_SIZES", true;
    FilesTmpNames = "FILES_TMPNAMES", true;
    FilesTmpContent = "FILES_TMP_CONTENT", true;
    MultipartPartHeaders = "MULTIPART_PART_HEADERS", true;
    MultipartFilename = "MULTIPART_FILENAME", true;
    MultipartName = "MULTIPART_NAME", true;
    MatchedVars = "MATCHED_VARS", true;
    MatchedVarsNames = "MATCHED_VARS_NAMES", true;
    ParserAnomalies = "PARSER_ANOMALIES", true;
    Tx = "TX", true;
    Ip = "IP", true;
    Session = "SESSION", true;
    User = "USER", true;
    Global = "GLOBAL", true;
    Resource = "RESOURCE", true;
    Rule = "RULE", true;
    Xml = "XML", true;
}

pub const NUM_VARS: usize = ALL_VARS.len();

impl VarKind {
    pub fn is_persistent(self) -> bool {
        matches!(
            self,
            VarKind::Ip | VarKind::Session | VarKind::User | VarKind::Global | VarKind::Resource
        )
    }
    /// Collections whose keys are case-insensitive: header names (stored
    /// lowercase), TX and persistent-collection variable names (setvar
    /// lowercases them) and RULE fields. Everything else -- ARGS, cookies,
    /// file/field names -- is case-sensitive, as in ModSecurity: an
    /// exclusion `!ARGS:password` must not also exclude `Password`.
    pub fn key_case_insensitive(self) -> bool {
        matches!(
            self,
            VarKind::RequestHeaders
                | VarKind::RequestHeadersNames
                | VarKind::ResponseHeaders
                | VarKind::ResponseHeadersNames
                | VarKind::Tx
                | VarKind::Rule
                | VarKind::Xml
        ) || self.is_persistent()
    }
    /// Collections whose content never changes after it is populated (safe to cache transformations).
    pub fn is_request_data(self) -> bool {
        !matches!(
            self,
            VarKind::Tx
                | VarKind::MatchedVar
                | VarKind::MatchedVarName
                | VarKind::MatchedVars
                | VarKind::MatchedVarsNames
                | VarKind::Duration
                | VarKind::HighestSeverity
                | VarKind::Rule
                | VarKind::UniqueId
        ) && !self.is_persistent()
    }
}

#[derive(Clone, Debug)]
pub enum Selector {
    /// Exact key bytes, compared case-sensitively (ARGS, cookies, ...).
    Key(Vec<u8>),
    /// Lowercase key, compared ASCII case-insensitively (headers, TX, ...).
    KeyCi(Vec<u8>),
    Regex(Arc<Regex>),
}

impl Selector {
    /// Exact (case-sensitive) selector, unless `/regex/`.
    pub fn parse(s: &str) -> Result<Selector, String> {
        Self::parse_for(VarKind::Args, s)
    }

    /// Selector with the case rules of collection `kind`.
    pub fn parse_for(kind: VarKind, s: &str) -> Result<Selector, String> {
        let s = s.trim();
        let s = s.strip_prefix('\'').and_then(|x| x.strip_suffix('\'')).unwrap_or(s);
        if s.len() >= 2 && s.starts_with('/') && s.ends_with('/') {
            // Header/TX/persistent keys are stored lowercase; a regex
            // selector for them is case-insensitive like a key selector.
            let pat = if kind.key_case_insensitive() {
                format!("(?i){}", &s[1..s.len() - 1])
            } else {
                s[1..s.len() - 1].to_string()
            };
            let re = Regex::new(&pat).map_err(|e| format!("invalid selector regex {s}: {e}"))?;
            Ok(Selector::Regex(Arc::new(re)))
        } else if kind.key_case_insensitive() {
            Ok(Selector::KeyCi(s.as_bytes().to_ascii_lowercase()))
        } else {
            Ok(Selector::Key(s.as_bytes().to_vec()))
        }
    }
    #[inline]
    pub fn matches(&self, key: &[u8]) -> bool {
        match self {
            Selector::Key(k) => k.as_slice() == key,
            Selector::KeyCi(k) => k.eq_ignore_ascii_case(key),
            Selector::Regex(r) => r.is_match(key),
        }
    }
    /// Structural equality for target deduplication (regex by pattern text).
    pub fn same(&self, other: &Selector) -> bool {
        match (self, other) {
            (Selector::Key(a), Selector::Key(b)) | (Selector::KeyCi(a), Selector::KeyCi(b)) => a == b,
            (Selector::Regex(a), Selector::Regex(b)) => a.as_str() == b.as_str(),
            _ => false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct VarSpec {
    pub kind: VarKind,
    pub sel: Option<Selector>,
    pub count: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Target {
    pub specs: Vec<VarSpec>,
    pub exclusions: Vec<(VarKind, Selector)>,
}

/// Splits on '|' but not inside a /regex/ selector or quotes.
/// Char-safe: a UTF-8 key such as `ARGS:café` survives intact (the old
/// byte-wise split mojibake'd every multibyte key so it never matched).
fn split_targets(s: &str) -> Vec<String> {
    let b: Vec<char> = s.chars().collect();
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut i = 0;
    let mut in_re = false;
    let mut in_q = false;
    while i < b.len() {
        let c = b[i];
        if in_re {
            cur.push(c);
            if c == '\\' && i + 1 < b.len() {
                cur.push(b[i + 1]);
                i += 2;
                continue;
            }
            if c == '/' && (i + 1 == b.len() || b[i + 1] == '|') {
                in_re = false;
            }
        } else if in_q {
            cur.push(c);
            if c == '\'' {
                in_q = false;
            }
        } else if c == '|' {
            out.push(std::mem::take(&mut cur));
        } else {
            // XML:/* and XML://@* are XPath selectors, not /regex/ ones:
            // entering regex mode there would swallow the '|' separator
            // and merge both specs into one bogus selector (CRS idiom).
            if c == '/' && cur.ends_with(':') && !cur.to_ascii_uppercase().ends_with("XML:") {
                in_re = true;
            }
            if c == '\'' && cur.ends_with(':') {
                in_q = true;
            }
            cur.push(c);
        }
        i += 1;
    }
    out.push(cur);
    out.into_iter()
        .map(|x| x.trim().to_string())
        .filter(|x| !x.is_empty())
        .collect()
}

impl Target {
    pub fn parse(s: &str) -> Result<Target, String> {
        let mut t = Target::default();
        for part in split_targets(s) {
            let (neg, rest) = match part.strip_prefix('!') {
                Some(r) => (true, r),
                None => (false, part.as_str()),
            };
            let (count, rest) = match rest.strip_prefix('&') {
                Some(r) => (true, r),
                None => (false, rest),
            };
            let (name, sel) = match rest.find([':', '.']) {
                Some(p) if rest[..p].chars().all(|c| c.is_ascii_alphanumeric() || c == '_') => {
                    (&rest[..p], Some(&rest[p + 1..]))
                }
                _ => (rest, None),
            };
            let kind = VarKind::from_name(name).ok_or_else(|| format!("unknown variable {name}"))?;
            let sel = match sel {
                Some("") => {
                    return Err(format!("variable {name} has an empty selector"));
                }
                Some(x) if kind == VarKind::Xml => {
                    // Only these XPath forms are implemented; any other
                    // XPath used to load and silently never match.
                    // Comment / processing-instruction content lives
                    // under its own selector, never inside /*.
                    if !matches!(x, "/*" | "//@*" | "//comment()" | "//processing-instruction()") {
                        return Err(format!(
                            "XML selector {x} is not supported (only XML:/*, XML://@*, \
                             XML://comment() and XML://processing-instruction())"
                        ));
                    }
                    Some(Selector::KeyCi(x.as_bytes().to_ascii_lowercase()))
                }
                Some(x) => Some(Selector::parse_for(kind, x)?),
                None => None,
            };
            if neg {
                match sel {
                    Some(s) => {
                        if !kind.is_collection() {
                            // !REQUEST_METHOD:x could never exclude
                            // anything: a silent no-op exclusion.
                            return Err(format!("exclusion !{name}:... is invalid: {name} is not a collection"));
                        }
                        t.exclusions.push((kind, s))
                    }
                    None => return Err(format!("exclusion !{name} needs a key")),
                }
            } else {
                if sel.is_some() && !kind.is_collection() {
                    return Err(format!("variable {name} does not take a key"));
                }
                t.specs.push(VarSpec { kind, sel, count });
            }
        }
        if t.specs.is_empty() && t.exclusions.is_empty() {
            // An empty target used to match unconditionally (dummy item):
            // a typo'd rule fired on every request. Fail at load instead.
            // (Exclusions-only stays valid for SecRuleUpdateTargetBy*;
            // SecRule itself additionally requires a real spec.)
            return Err("empty target".into());
        }
        t.dedup();
        Ok(t)
    }

    /// Drops duplicate specs/exclusions (`ARGS|ARGS`): each duplicate used
    /// to re-run the rule's actions once per copy.
    pub fn dedup(&mut self) {
        let mut specs: Vec<VarSpec> = Vec::with_capacity(self.specs.len());
        for sp in self.specs.drain(..) {
            let dup = specs.iter().any(|o: &VarSpec| {
                o.kind == sp.kind
                    && o.count == sp.count
                    && match (&o.sel, &sp.sel) {
                        (None, None) => true,
                        (Some(a), Some(b)) => a.same(b),
                        _ => false,
                    }
            });
            if !dup {
                specs.push(sp);
            }
        }
        self.specs = specs;
        let mut ex: Vec<(VarKind, Selector)> = Vec::with_capacity(self.exclusions.len());
        for e in self.exclusions.drain(..) {
            if !ex.iter().any(|o| o.0 == e.0 && o.1.same(&e.1)) {
                ex.push(e);
            }
        }
        self.exclusions = ex;
    }

    pub fn is_excluded(&self, kind: VarKind, key: &[u8]) -> bool {
        self.exclusions.iter().any(|(k, s)| *k == kind && s.matches(key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parse_targets() {
        let t = Target::parse(
            "REQUEST_COOKIES|!REQUEST_COOKIES:/__utm/|REQUEST_COOKIES_NAMES|ARGS_NAMES|ARGS:/^(a|b)$/|&TX:x|XML:/*",
        )
        .unwrap();
        assert_eq!(t.specs.len(), 6);
        assert_eq!(t.exclusions.len(), 1);
        assert!(t.is_excluded(VarKind::RequestCookies, b"__utmz"));
        assert!(t.specs[3].sel.as_ref().unwrap().matches(b"b"));
        assert!(!t.specs[3].sel.as_ref().unwrap().matches(b"ab"));
        assert!(t.specs[4].count);
        assert!(Target::parse("NOPE").is_err());
        assert!(Target::parse("").is_err());
        assert_eq!(Target::parse("ARGS|ARGS|ARGS:a|ARGS:a").unwrap().specs.len(), 2);
        let t = Target::parse("ARGS|!ARGS:password|ARGS:café|REQUEST_HEADERS:X-Foo|TX:Bar").unwrap();
        assert!(t.is_excluded(VarKind::Args, b"password"));
        assert!(!t.is_excluded(VarKind::Args, b"Password"));
        assert!(t.specs[1].sel.as_ref().unwrap().matches("café".as_bytes()));
        assert!(!t.specs[1].sel.as_ref().unwrap().matches(b"cafe"));
        assert!(t.specs[2].sel.as_ref().unwrap().matches(b"x-foo"));
        assert!(t.specs[3].sel.as_ref().unwrap().matches(b"BAR"));
    }
}
