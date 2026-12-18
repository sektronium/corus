//! SecLang directive parser (ModSecurity configuration language).
//! Unknown directives, operators, actions or transformations are load errors:
//! CORUS never silently ignores a rule it cannot enforce.

use crate::operators::Operator;
use crate::regex::Regex;
use crate::rule::{
    parse_actions, parse_id_ranges, parse_phase, DefaultActions, Disruptive, EngineMode, Flow, Rule, RuleMeta,
    RuleSelector,
};
use crate::transforms::Transform;
use crate::variables::Target;
use crate::waf::{validate_audit_parts, AuditMode, Config, Error, LimitAction};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const MAX_INCLUDE_DEPTH: usize = 16;

/// Directives accepted for compatibility that have no effect in CORUS
/// and whose value cannot change enforcement (paths, signatures, PCRE
/// limits superseded by the time budget, ...). Directives whose value
/// *would* change behaviour CORUS does not implement (audit format,
/// upload retention, stream inspection, hash/geo/unicode databases,
/// XXE, ...) are handled explicitly below: the value matching actual
/// behaviour loads, any other value is a load error -- never a silent
/// divergence.
const NOOP_DIRECTIVES: &[&str] = &[
    "secdatadir",
    "sectmpdir",
    "secuploaddir",
    "secuploadfilemode",
    "secdebuglog",
    "secpcrematchlimit",
    "secpcrematchlimitrecursion",
    "sechashkey",
    "sechashparam",
    "sechashmethodrx",
    "sechashmethodpm",
    "secstatusengine",
    "seccookiev0separator",
    "secserversignature",
    "secrequestbodyinmemorylimit",
    "secauditlogstoragedir",
    "secauditlogdirmode",
    "secauditlogfilemode",
    "sechttpblkey",
    "secsensorid",
    "secruleperftime",
];

/// Configuration, rules grouped by phase, and interned transformation chains.
pub type Compiled = (Config, Vec<Vec<Arc<Rule>>>, Vec<Vec<Transform>>);

pub struct Parser {
    pub config: Config,
    rules: Vec<Rule>,
    pending: Vec<(Rule, bool)>,
    chain_ids: HashMap<Vec<Transform>, u32>,
    chains: Vec<Vec<Transform>>,
    ids: HashSet<i64>,
    depth: usize,
}

impl Default for Parser {
    fn default() -> Self {
        Self::new()
    }
}

/// Tokenizes a directive line like Apache/ModSecurity: whitespace separated,
/// double- or single-quoted tokens, where only `\<quote>` is unescaped.
fn tokenize(line: &str) -> Result<Vec<String>, String> {
    let b: Vec<char> = line.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        while i < b.len() && b[i].is_whitespace() {
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        let mut tok = String::new();
        if b[i] == '"' || b[i] == '\'' {
            let q = b[i];
            i += 1;
            let mut closed = false;
            while i < b.len() {
                if b[i] == '\\' && i + 1 < b.len() && b[i + 1] == q {
                    tok.push(q);
                    i += 2;
                    continue;
                }
                if b[i] == q {
                    closed = true;
                    i += 1;
                    break;
                }
                tok.push(b[i]);
                i += 1;
            }
            if !closed {
                return Err("unterminated quoted argument".into());
            }
        } else {
            while i < b.len() && !b[i].is_whitespace() {
                tok.push(b[i]);
                i += 1;
            }
        }
        out.push(tok);
    }
    Ok(out)
}

fn on_off(v: &str) -> Result<bool, String> {
    match v.to_ascii_lowercase().as_str() {
        "on" => Ok(true),
        "off" => Ok(false),
        _ => Err(format!("expected On or Off, got {v}")),
    }
}

fn expect_value(name: &str, v: &str, want: &str) -> Result<(), String> {
    if v.eq_ignore_ascii_case(want) {
        Ok(())
    } else {
        Err(format!(
            "{name} {v} is not supported (only {want}, the CORUS behaviour)"
        ))
    }
}

/// Validates an accepted-for-compatibility no-op directive. These used
/// to swallow any arity and any value (`SecDataDir` with no argument,
/// `SecPcreMatchLimit abc`, stray extra tokens), so a typo loaded in
/// silence. Exactly one argument, with the value shape the directive
/// actually takes; values that would change behaviour CORUS does not
/// implement (status engine on, a cookie separator other than `;`) are
/// load errors, matching the divergent-value policy elsewhere.
fn validate_noop(name: &str, lname: &str, args: &[String]) -> Result<(), String> {
    if args.len() != 1 {
        return Err(format!("{name}: expected exactly one argument, got {}", args.len()));
    }
    let v = args[0].trim();
    if v.is_empty() {
        return Err(format!("{name}: empty argument"));
    }
    match lname {
        "secpcrematchlimit" | "secpcrematchlimitrecursion" | "secrequestbodyinmemorylimit" => {
            size(v).map_err(|_| format!("{name}: invalid numeric value {v}"))?;
        }
        "secuploadfilemode" | "secauditlogdirmode" | "secauditlogfilemode" => {
            let ok =
                v.bytes().all(|b| (b'0'..=b'7').contains(&b)) && u32::from_str_radix(v, 8).is_ok_and(|m| m <= 0o7777);
            if !ok {
                return Err(format!("{name}: invalid octal mode {v}"));
            }
        }
        "secstatusengine" => {
            if on_off(v)? {
                return Err(format!(
                    "{name} On is not supported (CORUS refuses to silently diverge)"
                ));
            }
        }
        "seccookiev0separator" if v != ";" => {
            return Err(format!("{name} {v} is not supported (only ';', the CORUS behaviour)"));
        }
        _ => {}
    }
    Ok(())
}

fn limit_action(v: &str) -> Result<LimitAction, String> {
    match v.to_ascii_lowercase().as_str() {
        "reject" => Ok(LimitAction::Reject),
        "processpartial" => Ok(LimitAction::ProcessPartial),
        _ => Err(format!("invalid limit action {v}")),
    }
}

fn size(v: &str) -> Result<usize, String> {
    v.trim().parse::<usize>().map_err(|_| format!("invalid size {v}"))
}

fn wildcard(pat: &str, name: &str) -> bool {
    // '*' and '?' only
    let (p, n): (Vec<char>, Vec<char>) = (pat.chars().collect(), name.chars().collect());
    let (mut pi, mut ni, mut star, mut mark) = (0usize, 0usize, None::<usize>, 0usize);
    while ni < n.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) {
            pi += 1;
            ni += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ni;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ni = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

impl Parser {
    pub fn new() -> Parser {
        let mut chain_ids = HashMap::new();
        chain_ids.insert(Vec::new(), 0);
        Parser {
            config: Config::default(),
            rules: Vec::new(),
            pending: Vec::new(),
            chain_ids,
            chains: vec![Vec::new()],
            ids: HashSet::new(),
            depth: 0,
        }
    }

    pub fn parse_file(&mut self, path: &Path) -> Result<(), Error> {
        let text = std::fs::read_to_string(path).map_err(|e| Error {
            file: path.display().to_string(),
            line: 0,
            msg: format!("cannot read file: {e}"),
        })?;
        let dir = path.parent().map(Path::to_path_buf);
        self.parse_str(&text, &path.display().to_string(), dir.as_deref())
    }

    pub fn parse_str(&mut self, text: &str, file: &str, dir: Option<&Path>) -> Result<(), Error> {
        let mut buf = String::new();
        let mut start = 0;
        for (no, line) in text.lines().enumerate() {
            if buf.is_empty() {
                start = no + 1;
                let t = line.trim_start();
                if t.is_empty() || t.starts_with('#') {
                    continue;
                }
            }
            let tr = line.trim_end();
            if let Some(cont) = tr.strip_suffix('\\') {
                buf.push_str(cont);
                continue;
            }
            buf.push_str(line);
            let l = std::mem::take(&mut buf);
            self.directive(&l, file, start, dir).map_err(|msg| Error {
                file: file.to_string(),
                line: start,
                msg,
            })?;
        }
        if !buf.trim().is_empty() {
            self.directive(&buf, file, start, dir).map_err(|msg| Error {
                file: file.to_string(),
                line: start,
                msg,
            })?;
        }
        Ok(())
    }

    fn intern_chain(&mut self, t: &[Transform]) -> u32 {
        if let Some(&id) = self.chain_ids.get(t) {
            return id;
        }
        let id = self.chains.len() as u32;
        self.chains.push(t.to_vec());
        self.chain_ids.insert(t.to_vec(), id);
        id
    }

    fn include(&mut self, pattern: &str, dir: Option<&Path>) -> Result<(), String> {
        if self.depth >= MAX_INCLUDE_DEPTH {
            return Err("Include nesting too deep".into());
        }
        let p = Path::new(pattern);
        let full: PathBuf = if p.is_absolute() {
            p.to_path_buf()
        } else {
            dir.map(|d| d.join(p)).unwrap_or_else(|| p.to_path_buf())
        };
        let mut files = Vec::new();
        let name = full
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if name.contains('*') || name.contains('?') {
            let parent = full.parent().unwrap_or(Path::new("."));
            let rd = std::fs::read_dir(parent).map_err(|e| format!("Include {pattern}: {e}"))?;
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                if wildcard(&name, &n) && e.path().is_file() {
                    files.push(e.path());
                }
            }
            files.sort();
            if files.is_empty() {
                // A glob matching nothing used to load zero rules in
                // silence: a typo'd path disabled the whole ruleset.
                return Err(format!("Include {pattern}: no files match"));
            }
        } else {
            files.push(full);
        }
        self.depth += 1;
        for f in files {
            self.parse_file(&f).map_err(|e| e.to_string())?;
        }
        self.depth -= 1;
        Ok(())
    }

    fn directive(&mut self, line: &str, file: &str, lineno: usize, dir: Option<&Path>) -> Result<(), String> {
        let toks = tokenize(line)?;
        let Some(name) = toks.first() else { return Ok(()) };
        let args = &toks[1..];
        let arg = |i: usize| -> Result<&str, String> {
            args.get(i)
                .map(String::as_str)
                .ok_or_else(|| format!("{name}: missing argument"))
        };
        let lname = name.to_ascii_lowercase();
        // Arity: extra arguments used to be silently ignored, so a typo
        // like `SecRuleEngine Onn Extra` or a stray token after a rule
        // loaded as if nothing were wrong. Multi-argument directives
        // (SecResponseBodyMimeType, SecRuleRemoveById) and the accepted
        // no-op compatibility directives are exempt.
        const ONE_ARG: &[&str] = &[
            "secaction",
            "secmarker",
            "secdefaultaction",
            "secruleengine",
            "secrequestbodyaccess",
            "secresponsebodyaccess",
            "secrequestbodylimit",
            "secrequestbodynofileslimit",
            "secrequestbodylimitaction",
            "secresponsebodylimit",
            "secresponsebodylimitaction",
            "secargumentslimit",
            "secrequestbodyjsondepthlimit",
            "corusjsondepthlimit",
            "secuploadfilelimit",
            "corusuploadkeepbytes",
            "secargumentseparator",
            "corusstrictmode",
            "corustimebudget",
            "corusmaxheaders",
            "corusmaxcookies",
            "corusdfamemorylimit",
            "corusbacktrackmemorylimit",
            "secauditlogformat",
            "secauditlogtype",
            "secuploadkeepfiles",
            "secstreaminbodyinspection",
            "secstreamoutbodyinspection",
            "sechashengine",
            "secconnengine",
            "seccontentinjection",
            "secinterceptonerror",
            "secdisablebackendcompression",
            "secxmlexternalentity",
            "seccookieformat",
            "secdebugloglevel",
            "seccachetransformations",
            "secruleinheritance",
            "secreadstatelimit",
            "secwritestatelimit",
            "secconnreadstatelimit",
            "secconnwritestatelimit",
            "corusfailmode",
            "secauditengine",
            "secauditlog",
            "secerrorlog",
            "secauditlogparts",
            "secauditlogrelevantstatus",
            "seccollectiontimeout",
            "coruscollectionmaxrecords",
            "coruspersistnoidentity",
            "corustransformgrowthlimit",
            "corusxmlcommentsastext",
            "seccomponentsignature",
            "secwebappid",
            "secruleremovebytag",
            "secruleremovebymsg",
            "include",
            "secremoterules",
            "secremoterulesfailaction",
        ];
        const TWO_ARG: &[&str] = &[
            "secruleupdatetargetbyid",
            "secruleupdatetargetbytag",
            "secruleupdatetargetbymsg",
            "secruleupdateactionbyid",
        ];
        if ONE_ARG.contains(&lname.as_str()) && args.len() > 1 {
            return Err(format!("{name}: too many arguments"));
        }
        if TWO_ARG.contains(&lname.as_str()) && args.len() > 2 {
            return Err(format!("{name}: too many arguments"));
        }
        if lname == "secrule" && args.len() > 3 {
            return Err("SecRule: too many arguments".into());
        }
        if lname == "secresponsebodymimetypesclear" && !args.is_empty() {
            return Err("SecResponseBodyMimeTypesClear: takes no arguments".into());
        }
        if !self.pending.is_empty() && lname != "secrule" {
            return Err(format!("{name} inside an unfinished rule chain"));
        }
        let c = &mut self.config;
        match lname.as_str() {
            "secrule" => {
                let vars = arg(0)?;
                let op = arg(1)?;
                let actions = args.get(2).map(String::as_str).unwrap_or("");
                self.add_rule(Some(vars), op, actions, file, lineno, dir, line)?;
            }
            "secaction" => {
                let actions = arg(0)?;
                self.add_rule(None, "@unconditionalMatch", actions, file, lineno, dir, line)?;
            }
            "secmarker" => {
                let m = arg(0)?.to_string();
                if !m.is_empty() && m.bytes().all(|b| b.is_ascii_digit()) {
                    // A numeric marker is ambiguous with a rule-id
                    // skipAfter target.
                    return Err(format!("SecMarker {m}: marker names must not be numeric"));
                }
                if self.rules.iter().any(|r| r.marker.as_deref() == Some(m.as_str())) {
                    return Err(format!("duplicate SecMarker {m}"));
                }
                let rule = Rule {
                    meta: Arc::new(RuleMeta {
                        file: file.into(),
                        line: lineno,
                        ..Default::default()
                    }),
                    phase: 0,
                    target: Target::default(),
                    op: Operator::unconditional(),
                    transforms: Vec::new(),
                    chain_id: 0,
                    pf_slot: None,
                    disruptive: None,
                    status: None,
                    flow: None,
                    actions: Vec::new(),
                    sanitize: Vec::new(),
                    capture: false,
                    multimatch: false,
                    log: false,
                    auditlog: false,
                    chain: None,
                    marker: Some(m),
                    raw: line.to_string(),
                };
                self.rules.push(rule);
            }
            "secdefaultaction" => {
                let p = parse_actions(arg(0)?)?;
                let phase = p.phase.unwrap_or(2) as usize;
                if p.disruptive.is_none() {
                    return Err("SecDefaultAction must specify a disruptive action".into());
                }
                if phase == 5 && !matches!(p.disruptive, Some(Disruptive::Pass)) {
                    return Err("SecDefaultAction phase:5 must be pass (logging cannot interrupt)".into());
                }
                if p.id.is_some()
                    || p.chain
                    || p.flow.is_some()
                    || !p.actions.is_empty()
                    || !p.sanitize.is_empty()
                    || p.multimatch
                    || p.msg.is_some()
                    || p.logdata.is_some()
                    || !p.tags.is_empty()
                    || p.severity.is_some()
                {
                    return Err(
                        "SecDefaultAction may not contain id, chain, skip, sanitize, multimatch, msg, tag, severity or setvar/ctl actions".into(),
                    );
                }
                c.defaults[phase] = DefaultActions {
                    transforms: p.transforms,
                    log: p.log.unwrap_or(true),
                    auditlog: p.auditlog.unwrap_or(true),
                    disruptive: p.disruptive.unwrap_or(Disruptive::Pass),
                    status: p.status,
                    capture: p.capture,
                };
            }
            "secruleengine" => c.engine = EngineMode::parse(arg(0)?)?,
            "secrequestbodyaccess" => c.request_body_access = on_off(arg(0)?)?,
            "secresponsebodyaccess" => c.response_body_access = on_off(arg(0)?)?,
            "secrequestbodylimit" => c.request_body_limit = size(arg(0)?)?,
            "secrequestbodynofileslimit" => c.request_body_no_files_limit = size(arg(0)?)?,
            "secrequestbodylimitaction" => c.request_body_limit_action = limit_action(arg(0)?)?,
            "secresponsebodylimit" => c.response_body_limit = size(arg(0)?)?,
            "secresponsebodylimitaction" => c.response_body_limit_action = limit_action(arg(0)?)?,
            "secresponsebodymimetype" => {
                if args.is_empty() {
                    return Err("SecResponseBodyMimeType: missing argument".into());
                }
                for a in args {
                    // A malformed type (`textplain`, `text/`) could
                    // never match a response and silently left that
                    // body uninspected. `type/*` and `*/*` are real
                    // wildcards and are honoured at inspection time.
                    let v = a.to_ascii_lowercase();
                    let valid = match v.split_once('/') {
                        Some((t, s)) => {
                            !t.is_empty()
                                && !s.is_empty()
                                && !s.contains('/')
                                && [t, s].iter().all(|part| {
                                    *part == "*"
                                        || part.bytes().all(|b| {
                                            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'+' | b'_' | b'!')
                                        })
                                })
                        }
                        None => false,
                    };
                    if !valid {
                        return Err(format!("SecResponseBodyMimeType: invalid media type {a}"));
                    }
                    c.response_body_mime_types.push(v);
                }
            }
            "secresponsebodymimetypesclear" => c.response_body_mime_types.clear(),
            "secargumentslimit" => c.arguments_limit = size(arg(0)?)?.max(1),
            "secrequestbodyjsondepthlimit" | "corusjsondepthlimit" => c.json_depth_limit = size(arg(0)?)?.max(1),
            "secuploadfilelimit" => c.upload_file_limit = size(arg(0)?)?,
            "corusuploadkeepbytes" => c.upload_keep_bytes = size(arg(0)?)?,
            "secargumentseparator" => {
                if arg(0)? != "&" {
                    return Err("only '&' is supported as argument separator".into());
                }
            }
            "corusstrictmode" => c.strict = on_off(arg(0)?)?,
            "corustimebudget" => {
                // 0 = unlimited (documented); anything past a minute of CPU
                // per transaction is a typo, and a giant value overflowed
                // `Instant + budget` in the transaction guard.
                let ms = size(arg(0)?)?;
                if ms > 60_000 {
                    return Err(format!("CorusTimeBudget {ms} out of range (0=unlimited, max 60000 ms)"));
                }
                c.time_budget = std::time::Duration::from_millis(ms as u64)
            }
            "corusmaxheaders" => c.max_headers = size(arg(0)?)?.max(1),
            "corusmaxcookies" => c.max_cookies = size(arg(0)?)?.max(1),
            "corusdfamemorylimit" => c.dfa_memory_limit = size(arg(0)?)?,
            "corusbacktrackmemorylimit" => c.backtrack_memory_limit = size(arg(0)?)?,
            "corusfailmode" => {
                c.fail_closed = match arg(0)?.to_ascii_lowercase().as_str() {
                    "closed" => true,
                    "open" => false,
                    o => return Err(format!("CorusFailMode expects Closed or Open, got {o}")),
                }
            }
            "secauditengine" => c.audit_engine = AuditMode::parse(arg(0)?)?,
            "secauditlog" => c.audit_log = Some(PathBuf::from(arg(0)?)),
            "secerrorlog" => c.error_log = Some(PathBuf::from(arg(0)?)),
            "secauditlogparts" => c.audit_parts = validate_audit_parts(arg(0)?)?,
            "secauditlogrelevantstatus" => {
                c.audit_relevant_status = Some(Arc::new(Regex::new(arg(0)?).map_err(|e| e.to_string())?))
            }
            "seccollectiontimeout" => {
                let secs = size(arg(0)?)? as u64;
                if secs == 0 || secs > crate::persist::MAX_PERSIST_TTL_SECS {
                    return Err(format!(
                        "SecCollectionTimeout {secs} out of range (1..={})",
                        crate::persist::MAX_PERSIST_TTL_SECS
                    ));
                }
                c.collection_timeout = secs
            }
            "coruscollectionmaxrecords" => {
                let n = size(arg(0)?)?;
                if n == 0 || n > crate::persist::MAX_PERSIST_RECORDS {
                    return Err(format!(
                        "CorusCollectionMaxRecords {n} out of range (1..={})",
                        crate::persist::MAX_PERSIST_RECORDS
                    ));
                }
                c.collection_max_records = n
            }
            "corusxmlcommentsastext" => c.xml_comments_as_text = on_off(arg(0)?)?,
            "corustransformgrowthlimit" => {
                let n = size(arg(0)?)?;
                if n == 0 || n > crate::transforms::MAX_CHAIN_GROWTH_LIMIT {
                    return Err(format!(
                        "CorusTransformGrowthLimit {n} out of range (1..={})",
                        crate::transforms::MAX_CHAIN_GROWTH_LIMIT
                    ));
                }
                c.transform_growth_limit = n
            }
            "coruspersistnoidentity" => {
                c.persist_no_identity_block = match arg(0)?.to_ascii_lowercase().as_str() {
                    "transient" => false,
                    "block" => true,
                    o => return Err(format!("CorusPersistNoIdentity expects Transient or Block, got {o}")),
                }
            }
            "seccomponentsignature" => c.component_signatures.push(arg(0)?.to_string()),
            "secwebappid" => c.web_app_id = arg(0)?.to_string(),
            "secruleremovebyid" => {
                if args.is_empty() {
                    return Err("SecRuleRemoveById: missing argument".into());
                }
                let ranges = parse_id_ranges(&args.join(" "))?;
                if ranges.is_empty() {
                    return Err("SecRuleRemoveById: no ids".into());
                }
                let sel = RuleSelector::Ids(ranges);
                let before = self.rules.len();
                self.rules.retain(|r| r.marker.is_some() || !sel.matches(&r.meta));
                if self.rules.len() == before {
                    // Removing a rule that does not exist is a config typo
                    // (or the removal ran before the rules were included):
                    // fail loudly instead of pretending it worked. A range
                    // with at least one hit is fine.
                    return Err(format!("SecRuleRemoveById: no rule matches {}", args.join(" ")));
                }
            }
            "secruleremovebytag" | "secruleremovebymsg" => {
                let re = Arc::new(Regex::new(arg(0)?).map_err(|e| e.to_string())?);
                let sel = if lname.ends_with("tag") {
                    RuleSelector::Tag(re)
                } else {
                    RuleSelector::Msg(re)
                };
                let before = self.rules.len();
                self.rules.retain(|r| r.marker.is_some() || !sel.matches(&r.meta));
                if self.rules.len() == before {
                    return Err(format!("{name}: no rule matches {}", arg(0)?));
                }
            }
            "secruleupdatetargetbyid" | "secruleupdatetargetbytag" | "secruleupdatetargetbymsg" => {
                let which = arg(0)?;
                let sel = match lname.as_str() {
                    "secruleupdatetargetbyid" => RuleSelector::Ids(parse_id_ranges(which)?),
                    "secruleupdatetargetbytag" => {
                        RuleSelector::Tag(Arc::new(Regex::new(which).map_err(|e| e.to_string())?))
                    }
                    _ => RuleSelector::Msg(Arc::new(Regex::new(which).map_err(|e| e.to_string())?)),
                };
                let t = Target::parse(arg(1)?)?;
                let mut found = false;
                for r in self
                    .rules
                    .iter_mut()
                    .filter(|r| r.marker.is_none() && sel.matches(&r.meta))
                {
                    found = true;
                    let mut link = Some(r);
                    while let Some(l) = link {
                        l.target.specs.extend(t.specs.iter().cloned());
                        l.target.exclusions.extend(t.exclusions.iter().cloned());
                        l.target.dedup();
                        link = l.chain.as_deref_mut();
                    }
                }
                if !found {
                    return Err(format!("{name}: no rule matches {}", arg(0)?));
                }
            }
            "secruleupdateactionbyid" => {
                let ranges = parse_id_ranges(arg(0)?)?;
                let p = parse_actions(arg(1)?)?;
                // capture, multiMatch, skip/skipAfter and sanitize* are
                // applied below (ModSecurity semantics); id, phase and
                // chain define the rule's identity and stay immutable.
                if p.id.is_some() || p.phase.is_some() || p.chain {
                    return Err("SecRuleUpdateActionById cannot change id, phase or chain".into());
                }
                let sel = RuleSelector::Ids(ranges);
                let mut found = false;
                let new_chain = if !p.transforms.is_empty() || p.t_none {
                    Some(p.transforms.clone())
                } else {
                    None
                };
                let mut chain_id = None;
                if let Some(t) = &new_chain {
                    chain_id = Some(self.intern_chain(t));
                }
                for r in self
                    .rules
                    .iter_mut()
                    .filter(|r| r.marker.is_none() && sel.matches(&r.meta))
                {
                    found = true;
                    if let Some(d) = &p.disruptive {
                        r.disruptive = Some(d.clone());
                    }
                    if p.status.is_some() {
                        r.status = p.status;
                    }
                    if let (Some(t), Some(cid)) = (&new_chain, chain_id) {
                        r.transforms = t.clone();
                        r.chain_id = cid;
                    }
                    if let Some(l) = p.log {
                        r.log = l;
                    }
                    if let Some(l) = p.auditlog {
                        r.auditlog = l;
                    }
                    if p.capture {
                        r.capture = true;
                    }
                    if p.multimatch {
                        r.multimatch = true;
                    }
                    if p.flow.is_some() {
                        r.flow = p.flow.clone();
                    }
                    r.sanitize.extend(p.sanitize.iter().cloned());
                    let mut meta = RuleMeta {
                        id: r.meta.id,
                        msg: p.msg.clone().or_else(|| r.meta.msg.clone()),
                        logdata: p.logdata.clone().or_else(|| r.meta.logdata.clone()),
                        tags: r.meta.tags.clone(),
                        severity: p.severity.or(r.meta.severity),
                        rev: if p.rev.is_empty() {
                            r.meta.rev.clone()
                        } else {
                            p.rev.clone()
                        },
                        ver: if p.ver.is_empty() {
                            r.meta.ver.clone()
                        } else {
                            p.ver.clone()
                        },
                        maturity: p.maturity.or(r.meta.maturity),
                        accuracy: p.accuracy.or(r.meta.accuracy),
                        file: r.meta.file.clone(),
                        line: r.meta.line,
                    };
                    meta.tags.extend(p.tags.iter().cloned());
                    r.meta = Arc::new(meta);
                    r.actions.extend(p.actions.iter().cloned());
                }
                if !found {
                    return Err(format!("SecRuleUpdateActionById: no rule matches {}", arg(0)?));
                }
            }
            "include" => self.include(arg(0)?, dir)?,
            "secremoterules" | "secremoterulesfailaction" => {
                return Err("SecRemoteRules is not supported: rules must be local and reviewable".into())
            }
            // Values matching what CORUS actually does load; divergent
            // values are load errors (see NOOP_DIRECTIVES note).
            "secauditlogformat" => expect_value(name, arg(0)?, "JSON")?,
            "secauditlogtype" => expect_value(name, arg(0)?, "Serial")?,
            "seccookieformat" => expect_value(name, arg(0)?, "0")?,
            "secuploadkeepfiles"
            | "secstreaminbodyinspection"
            | "secstreamoutbodyinspection"
            | "sechashengine"
            | "secconnengine"
            | "seccontentinjection"
            | "secinterceptonerror"
            | "secdisablebackendcompression"
            | "secxmlexternalentity"
            | "secruleinheritance" => {
                if on_off(arg(0)?)? {
                    return Err(format!(
                        "{name} On is not supported (CORUS refuses to silently diverge)"
                    ));
                }
            }
            "secdebugloglevel"
            | "secreadstatelimit"
            | "secwritestatelimit"
            | "secconnreadstatelimit"
            | "secconnwritestatelimit" => {
                if size(arg(0)?)? != 0 {
                    return Err(format!(
                        "{name} {} is not supported (only 0, the CORUS behaviour)",
                        arg(0)?
                    ));
                }
            }
            "seccachetransformations" => {
                // Performance-only in ModSecurity; CORUS caches shared
                // transformation chains regardless. Either value is the
                // same enforcement.
                on_off(arg(0)?)?;
            }
            "secgeolookupdb" | "secgsblookupdb" | "secunicodemapfile" | "secunicodecodepage" | "secchrootdir" => {
                return Err(format!("{name} is not supported (CORUS refuses to silently diverge)"));
            }
            n if NOOP_DIRECTIVES.contains(&n) => validate_noop(name, n, args)?,
            _ => return Err(format!("unknown directive {name}")),
        }
        let _ = (file, lineno);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn add_rule(
        &mut self,
        vars: Option<&str>,
        op: &str,
        actions: &str,
        file: &str,
        line: usize,
        dir: Option<&Path>,
        raw: &str,
    ) -> Result<(), String> {
        let p = parse_actions(actions)?;
        let child = !self.pending.is_empty();
        let phase = if child {
            if p.id.is_some() || p.phase.is_some() || p.flow.is_some() {
                return Err("chained rules may not define id, phase, skip or skipAfter".into());
            }
            if matches!(p.disruptive, Some(ref d) if !matches!(d, Disruptive::Pass)) {
                return Err("disruptive actions are only allowed in the chain starter".into());
            }
            self.pending[0].0.phase
        } else {
            p.phase.unwrap_or(2)
        };
        if phase == 5 && matches!(p.disruptive, Some(ref d) if !matches!(d, Disruptive::Pass)) {
            // Phase 5 is logging: the response is already gone, so a
            // deny/allow/redirect there silently does nothing.
            return Err("disruptive actions other than pass are not allowed in phase 5 (logging)".into());
        }
        let id = if child {
            0
        } else {
            let id = p.id.ok_or("rule without id (every rule must have a unique id)")?;
            if id <= 0 {
                return Err(format!("invalid rule id {id}"));
            }
            if !self.ids.insert(id) {
                return Err(format!("duplicate rule id {id}"));
            }
            id
        };
        let defaults = self.config.defaults[phase as usize].clone();
        let transforms = if p.t_none {
            p.transforms.clone()
        } else {
            let mut t = defaults.transforms.clone();
            t.extend(p.transforms.iter().copied());
            t
        };
        let chain_id = self.intern_chain(&transforms);
        let target = match vars {
            Some(v) => {
                let t = Target::parse(v)?;
                if t.specs.is_empty() {
                    return Err("SecRule target has no variable to inspect (exclusions only)".into());
                }
                t
            }
            None => Target::default(),
        };
        let op = Operator::parse(op, dir)?;
        let meta = RuleMeta {
            id,
            msg: p.msg,
            logdata: p.logdata,
            tags: p.tags,
            severity: p.severity,
            rev: p.rev,
            ver: p.ver,
            maturity: p.maturity,
            accuracy: p.accuracy,
            file: file.to_string(),
            line,
        };
        let rule = Rule {
            meta: Arc::new(meta),
            phase,
            target,
            op,
            transforms,
            chain_id,
            pf_slot: None,
            disruptive: p.disruptive,
            status: p.status.or(defaults.status),
            flow: p.flow,
            actions: p.actions,
            sanitize: p.sanitize,
            capture: p.capture || defaults.capture,
            multimatch: p.multimatch,
            log: p.log.unwrap_or(defaults.log),
            auditlog: p.auditlog.unwrap_or(defaults.auditlog),
            chain: None,
            marker: None,
            raw: raw.to_string(),
        };
        if p.chain || child {
            self.pending.push((rule, p.chain));
            if !p.chain {
                // fold the chain
                let (mut node, _) = self.pending.pop().ok_or("internal: empty chain")?;
                while let Some((mut parent, _)) = self.pending.pop() {
                    parent.chain = Some(Box::new(node));
                    node = parent;
                }
                self.rules.push(node);
            }
        } else {
            self.rules.push(rule);
        }
        Ok(())
    }

    /// Returns the configuration, the rules grouped by phase (markers are copied
    /// into every phase so skipAfter works in all of them) and the transformation chains.
    pub fn finish(self) -> Result<Compiled, Error> {
        if !self.pending.is_empty() {
            return Err(Error {
                file: "<config>".into(),
                line: 0,
                msg: "unterminated rule chain at end of configuration".into(),
            });
        }
        // skipAfter to a marker/id that does not exist used to skip the
        // rest of the phase in silence. Validate once all rules are known
        // (the marker may be defined after the rule, as in CRS). The
        // target must also lie *after* the rule: skipAfter to itself, to
        // an earlier rule id, or to a marker defined before the rule can
        // never be reached again, so it silently swallows every later
        // rule in the phase -- including the deny it was meant to skip to.
        {
            for (idx, r) in self.rules.iter().enumerate() {
                if let Some(Flow::SkipAfter(m)) = &r.flow {
                    let forward = self.rules[idx + 1..].iter().any(|t| {
                        t.marker.as_deref() == Some(m.as_str())
                            || (t.marker.is_none() && t.phase == r.phase && t.meta.id.to_string() == *m)
                    });
                    if !forward {
                        return Err(Error {
                            file: r.meta.file.clone(),
                            line: r.meta.line,
                            msg: format!("skipAfter:{m} has no matching SecMarker or rule id after this rule"),
                        });
                    }
                }
            }
        }
        let mut phases: Vec<Vec<Arc<Rule>>> = vec![Vec::new(); 6];
        for r in self.rules {
            let r = Arc::new(r);
            if r.marker.is_some() {
                for ph in phases.iter_mut().skip(1) {
                    ph.push(r.clone());
                }
            } else {
                phases[r.phase as usize].push(r);
            }
        }
        Ok((self.config, phases, self.chains))
    }
}

pub fn phase_from_str(s: &str) -> Result<u8, String> {
    parse_phase(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tokenizer() {
        let t = tokenize(r#"SecRule ARGS "@rx \"a\\d" "id:1,msg:'x'""#).unwrap();
        assert_eq!(t, vec!["SecRule", "ARGS", "@rx \"a\\\\d", "id:1,msg:'x'"]);
    }
    #[test]
    fn parse_config() {
        let mut p = Parser::new();
        p.parse_str(
            "SecRuleEngine DetectionOnly\n\
             SecDefaultAction \"phase:2,log,auditlog,pass\"\n\
             SecRule ARGS \"@rx a\" \"id:1,phase:2,deny,chain\"\n\
                SecRule ARGS \"@rx b\" \\\n   \"t:lowercase\"\n\
             SecMarker END\n\
             SecAction \"id:2,phase:1,nolog,pass,setvar:tx.x=1\"\n",
            "t",
            None,
        )
        .unwrap();
        let (c, ph, _) = p.finish().unwrap();
        assert_eq!(c.engine, EngineMode::DetectionOnly);
        assert_eq!(ph[2].len(), 2);
        assert!(ph[2][0].chain.is_some());
        assert_eq!(ph[1].len(), 2);
        let mut p = Parser::new();
        assert!(p
            .parse_str(
                "SecRule ARGS \"@rx a\" \"id:1\"\nSecRule ARGS \"@rx a\" \"id:1\"",
                "t",
                None
            )
            .is_err());
        let mut p = Parser::new();
        assert!(p.parse_str("SecFoo bar", "t", None).is_err());
        assert!(wildcard("*.conf", "REQUEST-901.conf"));
    }
}
