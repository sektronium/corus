//! Compiled rules and SecLang action parsing.

use crate::macros::Macro;
use crate::operators::Operator;
use crate::transforms::Transform;
use crate::variables::{Selector, Target, VarKind};
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EngineMode {
    On,
    Off,
    DetectionOnly,
}

impl EngineMode {
    pub fn parse(s: &str) -> Result<EngineMode, String> {
        match s.to_ascii_lowercase().as_str() {
            "on" => Ok(EngineMode::On),
            "off" => Ok(EngineMode::Off),
            "detectiononly" => Ok(EngineMode::DetectionOnly),
            _ => Err(format!("invalid engine mode {s}")),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AllowScope {
    All,
    Phase,
    Request,
}

#[derive(Clone, Debug)]
pub enum Disruptive {
    Deny,
    Drop,
    Block,
    Pass,
    Allow(AllowScope),
    Redirect(Macro),
}

#[derive(Clone, Debug)]
pub enum Flow {
    Skip(u32),
    SkipAfter(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetOp {
    Set,
    Add,
    Sub,
    Delete,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BodyProcessor {
    UrlEncoded,
    Multipart,
    Json,
    Xml,
    Raw,
}

impl BodyProcessor {
    pub fn parse(s: &str) -> Result<BodyProcessor, String> {
        match s.to_ascii_uppercase().as_str() {
            "URLENCODED" => Ok(BodyProcessor::UrlEncoded),
            "MULTIPART" => Ok(BodyProcessor::Multipart),
            "JSON" => Ok(BodyProcessor::Json),
            "XML" => Ok(BodyProcessor::Xml),
            "RAW" | "NONE" => Ok(BodyProcessor::Raw),
            _ => Err(format!("unknown body processor {s}")),
        }
    }
    pub fn name(&self) -> &'static str {
        match self {
            BodyProcessor::UrlEncoded => "URLENCODED",
            BodyProcessor::Multipart => "MULTIPART",
            BodyProcessor::Json => "JSON",
            BodyProcessor::Xml => "XML",
            BodyProcessor::Raw => "RAW",
        }
    }
}

/// Matches rules by id ranges, tag or message (for removals).
#[derive(Clone, Debug)]
pub enum RuleSelector {
    Ids(Vec<(i64, i64)>),
    Tag(Arc<crate::regex::Regex>),
    Msg(Arc<crate::regex::Regex>),
}

pub fn parse_id_ranges(s: &str) -> Result<Vec<(i64, i64)>, String> {
    let mut v = Vec::new();
    for part in s
        .split(|c: char| c == ',' || c.is_whitespace())
        .map(str::trim)
        .filter(|x| !x.is_empty())
    {
        let part = part.trim_matches('"').trim_matches('\'');
        match part.split_once('-') {
            Some((a, b)) if !a.is_empty() => {
                let a: i64 = a.trim().parse().map_err(|_| format!("bad id range {part}"))?;
                let b: i64 = b.trim().parse().map_err(|_| format!("bad id range {part}"))?;
                v.push((a.min(b), a.max(b)));
            }
            _ => {
                let a: i64 = part.parse().map_err(|_| format!("bad rule id {part}"))?;
                v.push((a, a));
            }
        }
    }
    Ok(v)
}

impl RuleSelector {
    pub fn matches(&self, meta: &RuleMeta) -> bool {
        match self {
            RuleSelector::Ids(r) => r.iter().any(|&(a, b)| meta.id >= a && meta.id <= b),
            RuleSelector::Tag(re) => meta.tags.iter().any(|t| re.is_match(t.as_bytes())),
            RuleSelector::Msg(re) => meta.msg.as_ref().is_some_and(|m| re.is_match(m.raw.as_bytes())),
        }
    }
}

#[derive(Clone, Debug)]
pub enum Ctl {
    RuleEngine(EngineMode),
    RuleRemove(RuleSelector),
    RuleRemoveTarget(RuleSelector, VarKind, Option<Selector>),
    RequestBodyAccess(bool),
    RequestBodyLimit(usize),
    RequestBodyProcessor(BodyProcessor),
    ForceRequestBodyVariable(bool),
    ResponseBodyAccess(bool),
    ResponseBodyLimit(usize),
    AuditEngine(crate::waf::AuditMode),
    AuditLogParts(String),
    Ignored,
}

#[derive(Clone, Debug)]
pub enum NdAction {
    SetVar {
        coll: VarKind,
        name: Macro,
        op: SetOp,
        value: Macro,
    },
    ExpireVar {
        coll: VarKind,
        name: Macro,
        secs: Macro,
    },
    DeprecateVar {
        coll: VarKind,
        name: Macro,
        amount: Macro,
        period: Macro,
    },
    InitCol {
        coll: VarKind,
        key: Macro,
    },
    SetUid(Macro),
    SetSid(Macro),
    Ctl(Ctl),
}

#[derive(Debug, Default)]
pub struct RuleMeta {
    pub id: i64,
    pub msg: Option<Macro>,
    pub logdata: Option<Macro>,
    pub tags: Vec<String>,
    pub severity: Option<u8>,
    pub rev: String,
    pub ver: String,
    pub maturity: Option<u8>,
    pub accuracy: Option<u8>,
    pub file: String,
    pub line: usize,
}

/// A `sanitize*` action: collected when the rule matches and applied to
/// the audit JSON and error log (never silently ignored: CRS relies on
/// `sanitizeArg` to keep secrets out of logs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Sanitize {
    /// Argument name (matched case-insensitively for redaction: over-redact).
    Arg(String),
    RequestHeader(String),
    ResponseHeader(String),
    Matched,
    /// Keep at most this many leading bytes of the matched value in the
    /// matched-data field; `None` masks it entirely.
    MatchedBytes(Option<usize>),
}

pub struct Rule {
    pub meta: Arc<RuleMeta>,
    pub phase: u8,
    pub target: Target,
    pub op: Operator,
    pub transforms: Vec<Transform>,
    pub chain_id: u32,
    pub disruptive: Option<Disruptive>,
    pub status: Option<u16>,
    pub flow: Option<Flow>,
    pub actions: Vec<NdAction>,
    pub sanitize: Vec<Sanitize>,
    pub capture: bool,
    pub multimatch: bool,
    pub log: bool,
    pub auditlog: bool,
    pub chain: Option<Box<Rule>>,
    pub marker: Option<String>,
    pub raw: String,
}

/// Defaults from SecDefaultAction for one phase.
#[derive(Clone, Debug)]
pub struct DefaultActions {
    pub transforms: Vec<Transform>,
    pub log: bool,
    pub auditlog: bool,
    pub disruptive: Disruptive,
    pub status: Option<u16>,
    pub capture: bool,
}

impl Default for DefaultActions {
    fn default() -> Self {
        DefaultActions {
            transforms: Vec::new(),
            log: true,
            auditlog: true,
            disruptive: Disruptive::Pass,
            status: None,
            capture: false,
        }
    }
}

/// Splits `id:1,msg:'a, b',t:none` into (name, value) pairs.
pub fn split_actions(s: &str) -> Result<Vec<(String, String)>, String> {
    let b: Vec<char> = s.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        while i < b.len() && (b[i].is_whitespace() || b[i] == ',') {
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        let st = i;
        while i < b.len() && b[i] != ':' && b[i] != ',' {
            i += 1;
        }
        let name: String = b[st..i].iter().collect::<String>().trim().to_string();
        let mut value = String::new();
        if i < b.len() && b[i] == ':' {
            i += 1;
            while i < b.len() && b[i] == ' ' {
                i += 1;
            }
            if i < b.len() && b[i] == '\'' {
                i += 1;
                let mut closed = false;
                while i < b.len() {
                    if b[i] == '\\' && i + 1 < b.len() && b[i + 1] == '\'' {
                        value.push('\'');
                        i += 2;
                        continue;
                    }
                    if b[i] == '\'' {
                        closed = true;
                        i += 1;
                        break;
                    }
                    value.push(b[i]);
                    i += 1;
                }
                if !closed {
                    return Err(format!("unterminated quote in action {name}"));
                }
            } else {
                while i < b.len() && b[i] != ',' {
                    value.push(b[i]);
                    i += 1;
                }
                value = value.trim_end().to_string();
            }
        }
        out.push((name, value));
    }
    Ok(out)
}

fn severity(v: &str) -> Result<u8, String> {
    Ok(match v.to_ascii_uppercase().as_str() {
        "EMERGENCY" => 0,
        "ALERT" => 1,
        "CRITICAL" => 2,
        "ERROR" => 3,
        "WARNING" => 4,
        "NOTICE" => 5,
        "INFO" => 6,
        "DEBUG" => 7,
        n => n
            .parse::<u8>()
            .ok()
            .filter(|x| *x <= 7)
            .ok_or_else(|| format!("invalid severity {v}"))?,
    })
}

pub fn severity_name(s: u8) -> &'static str {
    [
        "EMERGENCY",
        "ALERT",
        "CRITICAL",
        "ERROR",
        "WARNING",
        "NOTICE",
        "INFO",
        "DEBUG",
    ]
    .get(s as usize)
    .copied()
    .unwrap_or("UNKNOWN")
}

pub fn parse_phase(v: &str) -> Result<u8, String> {
    match v.to_ascii_lowercase().as_str() {
        "request" => Ok(2),
        "response" => Ok(4),
        "logging" => Ok(5),
        n => n
            .parse::<u8>()
            .ok()
            .filter(|p| (1..=5).contains(p))
            .ok_or_else(|| format!("invalid phase {v}")),
    }
}

/// Lowercases a collection variable name template without touching macro
/// interiors: `tx.copy_%{ARGS.Password}` keeps the exact argument name
/// (macro parsing itself lowercases keys of case-insensitive collections).
fn lower_name_template(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut rest = name;
    while let Some(i) = rest.find("%{") {
        out.push_str(&rest[..i].to_ascii_lowercase());
        match rest[i..].find('}') {
            Some(j) => {
                out.push_str(&rest[i..=i + j]);
                rest = &rest[i + j + 1..];
            }
            None => {
                out.push_str(&rest[i..]);
                rest = "";
            }
        }
    }
    out.push_str(&rest.to_ascii_lowercase());
    out
}

fn parse_setvar(v: &str) -> Result<NdAction, String> {
    let v = v.trim();
    let (del, v) = match v.strip_prefix('!') {
        Some(r) => (true, r),
        None => (false, v),
    };
    let (name_part, value_part) = match v.split_once('=') {
        Some((n, val)) => (n.trim(), Some(val)),
        None => (v, None),
    };
    let (coll, name) = name_part
        .split_once('.')
        .ok_or_else(|| format!("setvar needs COLLECTION.name: {v}"))?;
    let coll = VarKind::from_name(coll).ok_or_else(|| format!("setvar: unknown collection {coll}"))?;
    if !(coll == VarKind::Tx || coll.is_persistent()) {
        return Err(format!("setvar: collection {} is read-only", coll.name()));
    }
    let (op, value) = if del {
        (SetOp::Delete, "")
    } else {
        match value_part {
            None => (SetOp::Set, "1"),
            Some(val) => {
                if let Some(r) = val.strip_prefix('+') {
                    (SetOp::Add, r)
                } else if let Some(r) = val.strip_prefix('-') {
                    (SetOp::Sub, r)
                } else {
                    (SetOp::Set, val)
                }
            }
        }
    };
    Ok(NdAction::SetVar {
        coll,
        name: Macro::parse(&lower_name_template(name)),
        op,
        value: Macro::parse(value),
    })
}

fn parse_ctl(v: &str) -> Result<Ctl, String> {
    let (name, val) = v.split_once('=').ok_or_else(|| format!("invalid ctl {v}"))?;
    let val = val.trim();
    let on = |x: &str| -> Result<bool, String> {
        match x.to_ascii_lowercase().as_str() {
            "on" | "true" | "1" => Ok(true),
            "off" | "false" | "0" => Ok(false),
            _ => Err(format!("invalid ctl value {x}")),
        }
    };
    let re = |x: &str| -> Result<Arc<crate::regex::Regex>, String> {
        crate::regex::Regex::new(x).map(Arc::new).map_err(|e| e.to_string())
    };
    let target = |x: &str| -> Result<(VarKind, Option<Selector>), String> {
        let t = Target::parse(x)?;
        let s = t.specs.into_iter().next().ok_or("ctl target missing")?;
        Ok((s.kind, s.sel))
    };
    Ok(match name.trim().to_ascii_lowercase().as_str() {
        "ruleengine" => Ctl::RuleEngine(EngineMode::parse(val)?),
        "ruleremovebyid" => Ctl::RuleRemove(RuleSelector::Ids(parse_id_ranges(val)?)),
        "ruleremovebytag" => Ctl::RuleRemove(RuleSelector::Tag(re(val)?)),
        "ruleremovebymsg" => Ctl::RuleRemove(RuleSelector::Msg(re(val)?)),
        n @ ("ruleremovetargetbyid" | "ruleremovetargetbytag" | "ruleremovetargetbymsg") => {
            let (which, tgt) = val.split_once(';').ok_or_else(|| format!("{n} needs ID;TARGET"))?;
            let (kind, sel) = target(tgt)?;
            let rs = match n {
                "ruleremovetargetbyid" => RuleSelector::Ids(parse_id_ranges(which)?),
                "ruleremovetargetbytag" => RuleSelector::Tag(re(which)?),
                _ => RuleSelector::Msg(re(which)?),
            };
            Ctl::RuleRemoveTarget(rs, kind, sel)
        }
        "requestbodyaccess" => Ctl::RequestBodyAccess(on(val)?),
        "requestbodylimit" => Ctl::RequestBodyLimit(val.parse().map_err(|_| "invalid requestBodyLimit")?),
        "requestbodyprocessor" => Ctl::RequestBodyProcessor(BodyProcessor::parse(val)?),
        "forcerequestbodyvariable" => Ctl::ForceRequestBodyVariable(on(val)?),
        "responsebodyaccess" => Ctl::ResponseBodyAccess(on(val)?),
        "responsebodylimit" => Ctl::ResponseBodyLimit(val.parse().map_err(|_| "invalid responseBodyLimit")?),
        "auditengine" => Ctl::AuditEngine(crate::waf::AuditMode::parse(val)?),
        "auditlogparts" => {
            // ModSecurity syntax: `+XYZ` adds parts, `-XYZ` removes them,
            // a plain list replaces the configured parts.
            let letters = val.strip_prefix(['+', '-']).unwrap_or(val);
            if letters.is_empty() || !letters.bytes().all(|b| matches!(b, b'A'..=b'K' | b'Z')) {
                return Err(format!("invalid ctl:auditLogParts value {val}"));
            }
            Ctl::AuditLogParts(val.to_string())
        }
        "debugloglevel" | "hashengine" | "hashenforcement" => Ctl::Ignored,
        other => return Err(format!("ctl:{other} is not supported")),
    })
}

/// Intermediate result of parsing an action list.
#[derive(Default)]
pub struct ParsedActions {
    pub id: Option<i64>,
    pub phase: Option<u8>,
    pub msg: Option<Macro>,
    pub logdata: Option<Macro>,
    pub tags: Vec<String>,
    pub severity: Option<u8>,
    pub rev: String,
    pub ver: String,
    pub maturity: Option<u8>,
    pub accuracy: Option<u8>,
    pub transforms: Vec<Transform>,
    pub t_none: bool,
    pub disruptive: Option<Disruptive>,
    pub status: Option<u16>,
    pub flow: Option<Flow>,
    pub actions: Vec<NdAction>,
    pub sanitize: Vec<Sanitize>,
    pub capture: bool,
    pub multimatch: bool,
    pub log: Option<bool>,
    pub auditlog: Option<bool>,
    pub chain: bool,
}

pub fn parse_actions(s: &str) -> Result<ParsedActions, String> {
    let mut p = ParsedActions::default();
    for (name, v) in split_actions(s)? {
        let lname = name.to_ascii_lowercase();
        // Cheap arity validation: flag actions take no value, the rest
        // (except allow/rev/ver) require one. Silently ignoring `deny:foo`
        // or `setvar:` hides config typos.
        const FLAG: &[&str] = &[
            "deny",
            "drop",
            "block",
            "pass",
            "chain",
            "capture",
            "multimatch",
            "log",
            "nolog",
            "auditlog",
            "noauditlog",
            "sanitisematched",
            "sanitizematched",
        ];
        const VALUED: &[&str] = &[
            "id",
            "phase",
            "msg",
            "logdata",
            "tag",
            "severity",
            "maturity",
            "accuracy",
            "t",
            "redirect",
            "status",
            "skip",
            "skipafter",
            "setvar",
            "expirevar",
            "initcol",
            "setuid",
            "setsid",
            "ctl",
            "sanitisearg",
            "sanitizearg",
            "sanitiserequestheader",
            "sanitizerequestheader",
            "sanitiseresponseheader",
            "sanitizeresponseheader",
            "deprecatevar",
            "xmlns",
        ];
        if FLAG.contains(&lname.as_str()) && !v.trim().is_empty() {
            return Err(format!("action {name} takes no value"));
        }
        if VALUED.contains(&lname.as_str()) && v.trim().is_empty() {
            return Err(format!("action {name} requires a value"));
        }
        match lname.as_str() {
            "id" => {
                if p.id.is_some() {
                    return Err("duplicate id action".into());
                }
                p.id = Some(v.trim().parse().map_err(|_| format!("invalid id {v}"))?)
            }
            "phase" => {
                if p.phase.is_some() {
                    return Err("duplicate phase action".into());
                }
                p.phase = Some(parse_phase(&v)?)
            }
            "msg" => p.msg = Some(Macro::parse(&v)),
            "logdata" => p.logdata = Some(Macro::parse(&v)),
            "tag" => p.tags.push(v),
            "severity" => p.severity = Some(severity(&v)?),
            "rev" => p.rev = v,
            "ver" => p.ver = v,
            "maturity" => p.maturity = Some(v.trim().parse().map_err(|_| format!("invalid maturity {v}"))?),
            "accuracy" => p.accuracy = Some(v.trim().parse().map_err(|_| format!("invalid accuracy {v}"))?),
            "t" => {
                if v.eq_ignore_ascii_case("none") {
                    p.transforms.clear();
                    p.t_none = true;
                } else {
                    p.transforms
                        .push(Transform::from_name(&v).ok_or_else(|| format!("unknown transformation t:{v}"))?);
                }
            }
            "deny" => p.disruptive = Some(Disruptive::Deny),
            "drop" => p.disruptive = Some(Disruptive::Drop),
            "block" => p.disruptive = Some(Disruptive::Block),
            "pass" => p.disruptive = Some(Disruptive::Pass),
            "allow" => {
                p.disruptive = Some(Disruptive::Allow(match v.to_ascii_lowercase().as_str() {
                    "" => AllowScope::All,
                    "phase" => AllowScope::Phase,
                    "request" => AllowScope::Request,
                    o => return Err(format!("invalid allow:{o}")),
                }))
            }
            "redirect" => p.disruptive = Some(Disruptive::Redirect(Macro::parse(&v))),
            "status" => {
                p.status = Some(
                    v.trim()
                        .parse()
                        .ok()
                        .filter(|s| (100..=999).contains(s))
                        .ok_or_else(|| format!("invalid status {v}"))?,
                )
            }
            "chain" => p.chain = true,
            "skip" => p.flow = Some(Flow::Skip(v.trim().parse().map_err(|_| format!("invalid skip {v}"))?)),
            "skipafter" => p.flow = Some(Flow::SkipAfter(v.trim().to_string())),
            "setvar" => p.actions.push(parse_setvar(&v)?),
            "expirevar" => {
                let (n, secs) = v.split_once('=').ok_or("expirevar needs COLLECTION.name=seconds")?;
                let (coll, name) = n.split_once('.').ok_or("expirevar needs COLLECTION.name")?;
                let coll = VarKind::from_name(coll)
                    .filter(|c| c.is_persistent())
                    .ok_or("expirevar: collection is not persistent")?;
                p.actions.push(NdAction::ExpireVar {
                    coll,
                    name: Macro::parse(&lower_name_template(name)),
                    secs: Macro::parse(secs),
                });
            }
            "deprecatevar" => {
                // deprecatevar:COLLECTION.var=decrement/period (CRS DOS
                // rules): decay the counter instead of ignoring the action
                // and letting it grow until the record TTL.
                let (n, spec) = v
                    .split_once('=')
                    .ok_or("deprecatevar needs COLLECTION.name=dec/period")?;
                let (coll, name) = n.split_once('.').ok_or("deprecatevar needs COLLECTION.name")?;
                let coll = VarKind::from_name(coll)
                    .filter(|c| c.is_persistent())
                    .ok_or("deprecatevar: collection is not persistent")?;
                let (amount, period) = spec.split_once('/').ok_or("deprecatevar needs amount/period")?;
                // Literals are validated at load (period >= 1, no negative
                // amount); macro amounts/periods are validated when the
                // action runs, fail-closed there.
                for (what, v) in [("amount", amount.trim()), ("period", period.trim())] {
                    if !v.contains("%{") {
                        let n: u64 = v.parse().map_err(|_| format!("bad deprecatevar {what}"))?;
                        if what == "period" && n == 0 {
                            return Err("deprecatevar period must be >= 1".into());
                        }
                    }
                }
                p.actions.push(NdAction::DeprecateVar {
                    coll,
                    name: Macro::parse(&lower_name_template(name)),
                    amount: Macro::parse(amount.trim()),
                    period: Macro::parse(period.trim()),
                });
            }
            "initcol" => {
                let (coll, key) = v.split_once('=').ok_or("initcol needs COLLECTION=key")?;
                let coll = VarKind::from_name(coll.trim())
                    .filter(|c| c.is_persistent())
                    .ok_or("initcol: invalid collection")?;
                p.actions.push(NdAction::InitCol {
                    coll,
                    key: Macro::parse(key),
                });
            }
            "setuid" => p.actions.push(NdAction::SetUid(Macro::parse(&v))),
            "setsid" => p.actions.push(NdAction::SetSid(Macro::parse(&v))),
            "ctl" => p.actions.push(NdAction::Ctl(parse_ctl(&v)?)),
            "capture" => p.capture = true,
            "multimatch" => p.multimatch = true,
            "log" => p.log = Some(true),
            "nolog" => {
                p.log = Some(false);
                if p.auditlog.is_none() {
                    p.auditlog = Some(false);
                }
            }
            "auditlog" => p.auditlog = Some(true),
            "noauditlog" => p.auditlog = Some(false),
            "sanitisearg" | "sanitizearg" => p.sanitize.push(Sanitize::Arg(v.trim().to_string())),
            "sanitiserequestheader" | "sanitizerequestheader" => {
                p.sanitize.push(Sanitize::RequestHeader(v.trim().to_string()))
            }
            "sanitiseresponseheader" | "sanitizeresponseheader" => {
                p.sanitize.push(Sanitize::ResponseHeader(v.trim().to_string()))
            }
            "sanitisematched" | "sanitizematched" => p.sanitize.push(Sanitize::Matched),
            "sanitisematchedbytes" | "sanitizematchedbytes" => {
                let n = if v.trim().is_empty() {
                    None
                } else {
                    Some(
                        v.trim()
                            .parse::<usize>()
                            .map_err(|_| format!("invalid sanitizeMatchedBytes value {v}"))?,
                    )
                };
                p.sanitize.push(Sanitize::MatchedBytes(n));
            }
            // xmlns registers an XPath prefix; CORUS XML targets are
            // only /* and //@*, so there is no prefix to register.
            "xmlns" => {}
            "exec" | "append" | "prepend" | "proxy" | "pause" | "setenv" | "setrsc" => {
                return Err(format!("action {name} is not supported (unsafe or not applicable)"))
            }
            other => return Err(format!("unknown action {other}")),
        }
    }
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn actions() {
        let p = parse_actions(
            "id:942100,phase:2,block,capture,t:none,t:utf8toUnicode,t:urlDecodeUni,msg:'SQL Injection, via libinjection',\
             logdata:'Matched Data: %{TX.0} found within %{MATCHED_VAR_NAME}: %{MATCHED_VAR}',tag:'attack-sqli',\
             severity:'CRITICAL',setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}',\
             ctl:ruleRemoveTargetById=942100;ARGS:password,ver:'OWASP_CRS/4.0',chain",
        )
        .unwrap();
        assert_eq!(p.id, Some(942100));
        assert_eq!(p.phase, Some(2));
        assert!(p.t_none);
        assert_eq!(p.transforms.len(), 2);
        assert_eq!(p.severity, Some(2));
        assert!(p.chain);
        assert_eq!(p.actions.len(), 2);
        assert_eq!(p.msg.unwrap().raw, "SQL Injection, via libinjection");
        assert!(parse_actions("id:1,exec:/bin/sh").is_err());
        assert!(parse_actions("id:1,t:bogus").is_err());
    }
}
