//! WAF configuration and the immutable, shareable rule engine.

use crate::audit::AuditWriter;
use crate::operators::OpKind;
use crate::persist::PersistStore;
use crate::regex::Regex;
use crate::rule::{DefaultActions, Disruptive, EngineMode, NdAction, Rule};
use crate::seclang::Parser;
use crate::transaction::Transaction;
use crate::transforms::Transform;
use crate::variables::VarKind;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitAction {
    Reject,
    ProcessPartial,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditMode {
    Off,
    On,
    RelevantOnly,
}

impl AuditMode {
    pub fn parse(s: &str) -> Result<AuditMode, String> {
        match s.to_ascii_lowercase().as_str() {
            "on" => Ok(AuditMode::On),
            "off" => Ok(AuditMode::Off),
            "relevantonly" => Ok(AuditMode::RelevantOnly),
            _ => Err(format!("invalid audit engine mode {s}")),
        }
    }
}

/// Validates and normalizes a `SecAuditLogParts` value: letters A-K and
/// Z only (anything else is a load error instead of a silently ignored
/// part selection); A (header) and Z (final boundary) are mandatory in
/// ModSecurity and are appended when missing, since the JSON frame is
/// always emitted. Duplicates are tolerated.
pub fn validate_audit_parts(s: &str) -> Result<String, String> {
    if s.is_empty() || !s.bytes().all(|b| matches!(b, b'A'..=b'K' | b'Z')) {
        return Err(format!("invalid audit log parts {s:?} (letters A-K and Z)"));
    }
    let mut out = s.to_string();
    if !out.contains('A') {
        out.insert(0, 'A');
    }
    if !out.contains('Z') {
        out.push('Z');
    }
    Ok(out)
}

#[derive(Clone)]
pub struct Config {
    pub engine: EngineMode,
    pub request_body_access: bool,
    pub request_body_limit: usize,
    pub request_body_no_files_limit: usize,
    pub request_body_limit_action: LimitAction,
    pub response_body_access: bool,
    pub response_body_limit: usize,
    pub response_body_limit_action: LimitAction,
    pub response_body_mime_types: Vec<String>,
    pub arguments_limit: usize,
    pub json_depth_limit: usize,
    pub upload_file_limit: usize,
    pub upload_keep_bytes: usize,
    /// CORUS strict mode: parser errors (body, multipart, URI, argument limit)
    /// interrupt the request with 400 even if the ruleset has no rule for them.
    pub strict: bool,
    /// On an internal error, block (true) instead of letting the request through.
    pub fail_closed: bool,
    /// Evaluation-time budget per transaction (CorusTimeBudget, ms; default
    /// 1000, 0 = unlimited), summed over all phases and measured inside the
    /// engine. When it runs out evaluation stops: 503 when blocking and
    /// fail-closed, `time_budget_exhausted` anomaly in DetectionOnly.
    pub time_budget: std::time::Duration,
    /// Maximum request headers / cookies before strict mode rejects (400).
    pub max_headers: usize,
    pub max_cookies: usize,
    /// Process-wide ceiling for lazy-DFA cache memory (CorusDfaMemoryLimit).
    pub dfa_memory_limit: usize,
    /// Process-wide ceiling for transient backtracker memory
    /// (CorusBacktrackMemoryLimit); beyond it a search falls back to
    /// the Pike VM instead of allocating.
    pub backtrack_memory_limit: usize,
    pub defaults: Vec<DefaultActions>,
    pub audit_engine: AuditMode,
    pub audit_log: Option<PathBuf>,
    /// SecErrorLog: ModSecurity-format error log (one line per matched
    /// rule with the `log` action), for go-ftw and log pipelines.
    pub error_log: Option<PathBuf>,
    pub audit_parts: String,
    pub audit_relevant_status: Option<Arc<Regex>>,
    pub collection_timeout: u64,
    pub collection_max_records: usize,
    /// SESSION/USER (or any persistent collection) used without an
    /// identity: false (default, `CorusPersistNoIdentity Transient`) =
    /// a per-transaction collection that is never persisted, with the
    /// `persist_not_initialized` anomaly; true (`Block`) = inconclusive,
    /// i.e. fail-closed (400 in strict mode).
    pub persist_no_identity_block: bool,
    /// CorusTransformGrowthLimit: how many times a transformation chain
    /// may grow a value (floor 1 MiB, ceiling 64 MiB) before it fails
    /// closed. Default 32.
    pub transform_growth_limit: usize,
    /// CorusXmlCommentsAsText: also expose XML comment and
    /// processing-instruction content under `XML:/*` (default off: exact
    /// XPath string-value; the content stays under `XML://comment()` and
    /// `XML://processing-instruction()` with an anomaly).
    pub xml_comments_as_text: bool,
    pub component_signatures: Vec<String>,
    pub web_app_id: String,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            engine: EngineMode::On,
            request_body_access: false,
            request_body_limit: 13_107_200,
            request_body_no_files_limit: 1_048_576,
            request_body_limit_action: LimitAction::Reject,
            response_body_access: false,
            response_body_limit: 524_288,
            response_body_limit_action: LimitAction::ProcessPartial,
            response_body_mime_types: vec!["text/plain".into(), "text/html".into()],
            arguments_limit: 1000,
            json_depth_limit: 512,
            upload_file_limit: 100,
            upload_keep_bytes: 1_048_576,
            strict: true,
            fail_closed: true,
            time_budget: std::time::Duration::from_millis(1000),
            max_headers: 256,
            max_cookies: 512,
            dfa_memory_limit: 256 << 20,
            backtrack_memory_limit: 64 << 20,
            defaults: vec![DefaultActions::default(); 6],
            audit_engine: AuditMode::Off,
            audit_log: None,
            error_log: None,
            audit_parts: "ABIJDEFHZ".into(),
            audit_relevant_status: None,
            collection_timeout: 3600,
            collection_max_records: 100_000,
            persist_no_identity_block: false,
            transform_growth_limit: crate::transforms::MAX_CHAIN_GROWTH,
            xml_comments_as_text: false,
            component_signatures: Vec::new(),
            web_app_id: "default".into(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Error {
    pub file: String,
    pub line: usize,
    pub msg: String,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line > 0 {
            write!(f, "{}:{}: {}", self.file, self.line, self.msg)
        } else {
            write!(f, "{}: {}", self.file, self.msg)
        }
    }
}

impl std::error::Error for Error {}

pub struct WafInner {
    pub config: Config,
    pub phases: Vec<Vec<Arc<Rule>>>,
    pub chains: Vec<Vec<Transform>>,
    /// Whether a transformation chain is shared by several rules (only then is caching worth it).
    pub chain_shared: Vec<bool>,
    pub persist: Arc<PersistStore>,
    pub audit: Option<Arc<AuditWriter>>,
    pub error_log: Option<Arc<AuditWriter>>,
    pub counter: AtomicU64,
    pub nonce: u64,
    pub rule_count: usize,
    /// Whether any rule (target, macro, operator argument) reads
    /// REQUEST_BODY / RESPONSE_BODY. When false the variable is never
    /// materialized: no copy of the body is made for it.
    pub uses_request_body: bool,
    pub uses_response_body: bool,
    /// Whether a rule after phase 2 (resp. phase 4) reads the body
    /// variable. The owned-body API must then keep its copy and return a
    /// clone for forwarding; otherwise the buffer itself is returned.
    pub request_body_late: bool,
    pub response_body_late: bool,
    /// Whether any rule reads FULL_REQUEST / FULL_REQUEST_LENGTH
    /// (only then is the raw request materialized).
    pub uses_full_request: bool,
    /// Per transformation chain: one automaton over the prefilter literals
    /// of every static @rx (and short @pm) read through that chain
    /// (`Rule::pf_slot` is the rule's set). `None` when fewer than two
    /// rules share the chain.
    pub pf_sets: Vec<Option<Arc<crate::ahocorasick::MultiSet>>>,
}

/// Does this rule link read variable `kind` anywhere (target, msg/logdata
/// macro, non-disruptive action macro, redirect macro, operator macro)?
fn rule_uses(rule: &Rule, kind: VarKind) -> bool {
    rule.target.specs.iter().any(|s| s.kind == kind)
        || rule.meta.msg.as_ref().is_some_and(|m| m.uses(kind))
        || rule.meta.logdata.as_ref().is_some_and(|m| m.uses(kind))
        || matches!(&rule.disruptive, Some(Disruptive::Redirect(m)) if m.uses(kind))
        || matches!(&rule.op.kind, OpKind::RxDyn(m, _) | OpKind::Str(_, m) | OpKind::Num(_, m) if m.uses(kind))
        || rule.actions.iter().any(|a| match a {
            NdAction::SetVar { name, value, .. } => name.uses(kind) || value.uses(kind),
            NdAction::ExpireVar { name, secs, .. } => name.uses(kind) || secs.uses(kind),
            NdAction::DeprecateVar {
                name, amount, period, ..
            } => name.uses(kind) || amount.uses(kind) || period.uses(kind),
            NdAction::InitCol { key, .. } => key.uses(kind),
            NdAction::SetUid(m) | NdAction::SetSid(m) => m.uses(kind),
            NdAction::Ctl(_) => false,
        })
}

/// A compiled WAF. Cheap to clone and safe to share across threads.
#[derive(Clone)]
pub struct Waf {
    pub(crate) inner: Arc<WafInner>,
}

impl fmt::Debug for Waf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Waf({} rules)", self.inner.rule_count)
    }
}

impl Waf {
    /// Builds a WAF from SecLang directives.
    pub fn new(directives: &str) -> Result<Waf, Error> {
        WafBuilder::new().directives(directives)?.build()
    }

    pub fn from_file(path: impl AsRef<Path>) -> Result<Waf, Error> {
        WafBuilder::new().file(path)?.build()
    }

    pub fn builder() -> WafBuilder {
        WafBuilder::new()
    }

    pub fn new_transaction(&self) -> Transaction {
        Transaction::new(self.inner.clone())
    }

    pub fn rule_count(&self) -> usize {
        self.inner.rule_count
    }

    /// Shared literal scans: (automata, prefilter sets covered, heap bytes).
    #[doc(hidden)]
    pub fn shared_scan_stats(&self) -> (usize, usize, usize) {
        let sets = self.inner.pf_sets.iter().flatten();
        (
            sets.clone().count(),
            sets.clone().map(|s| s.nsets()).sum(),
            sets.map(|s| s.heap_bytes()).sum(),
        )
    }

    pub fn config(&self) -> &Config {
        &self.inner.config
    }

    /// The persistent-collection store (shared across reloads).
    pub fn persist_store(&self) -> Arc<PersistStore> {
        self.inner.persist.clone()
    }

    /// Number of live persistent-collection records.
    pub fn collection_records(&self) -> usize {
        self.inner.persist.len()
    }

    /// Failed audit-log writes so far (0 when no audit log is configured).
    /// A growing count means the WAF is running without an audit trail.
    pub fn audit_error_count(&self) -> u64 {
        self.inner.audit.as_ref().map_or(0, |w| w.error_count())
    }

    /// Failed error-log writes so far.
    pub fn error_log_error_count(&self) -> u64 {
        self.inner.error_log.as_ref().map_or(0, |w| w.error_count())
    }

    /// Same rule set, different persistent-collection store. Used by
    /// hot reload so rate-limit counters survive a rules swap.
    fn with_persist(self, persist: Arc<PersistStore>) -> Waf {
        let i = &self.inner;
        Waf {
            inner: Arc::new(WafInner {
                config: i.config.clone(),
                phases: i.phases.clone(),
                chains: i.chains.clone(),
                chain_shared: i.chain_shared.clone(),
                persist,
                audit: i.audit.clone(),
                error_log: i.error_log.clone(),
                counter: AtomicU64::new(i.counter.load(std::sync::atomic::Ordering::Relaxed)),
                nonce: i.nonce,
                rule_count: i.rule_count,
                uses_request_body: i.uses_request_body,
                uses_response_body: i.uses_response_body,
                request_body_late: i.request_body_late,
                response_body_late: i.response_body_late,
                uses_full_request: i.uses_full_request,
                pf_sets: i.pf_sets.clone(),
            }),
        }
    }
}

/// Hot-reloadable WAF handle. Each transaction keeps the rule set it
/// started with; a reload that fails to compile keeps serving the previous
/// rules; an old rule set (and its regex/DFA caches) is freed as soon as its
/// last transaction ends -- no `Close()` to forget.
pub struct ReloadableWaf {
    current: std::sync::RwLock<Waf>,
    generation: AtomicU64,
}

impl ReloadableWaf {
    pub fn new(waf: Waf) -> ReloadableWaf {
        ReloadableWaf {
            current: std::sync::RwLock::new(waf),
            generation: AtomicU64::new(0),
        }
    }

    /// The current rule set (cheap: an `Arc` clone).
    pub fn waf(&self) -> Waf {
        self.current.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn new_transaction(&self) -> Transaction {
        self.waf().new_transaction()
    }

    /// Swaps in a compiled rule set; returns the new generation.
    /// Persistent collections (rate-limit counters, sessions) are carried
    /// over from the previous rule set: a reload must not reset them.
    /// The carried store keeps its original record cap/TTL; use
    /// [`ReloadableWaf::replace_fresh`] to reset collections explicitly.
    pub fn replace(&self, waf: Waf) -> u64 {
        let mut cur = self.current.write().unwrap_or_else(|e| e.into_inner());
        let persist = cur.inner.persist.clone();
        *cur = waf.with_persist(persist);
        self.generation.fetch_add(1, std::sync::atomic::Ordering::AcqRel) + 1
    }

    /// Swaps in a compiled rule set *without* carrying persistent
    /// collections over (counters reset). Explicit opt-in only.
    pub fn replace_fresh(&self, waf: Waf) -> u64 {
        *self.current.write().unwrap_or_else(|e| e.into_inner()) = waf;
        self.generation.fetch_add(1, std::sync::atomic::Ordering::AcqRel) + 1
    }

    /// Builds a new rule set and swaps it in only if it compiles.
    pub fn reload(&self, build: impl FnOnce() -> Result<Waf, Error>) -> Result<u64, Error> {
        let waf = build()?;
        Ok(self.replace(waf))
    }

    /// Number of successful reloads.
    pub fn generation(&self) -> u64 {
        self.generation.load(std::sync::atomic::Ordering::Acquire)
    }
}

pub struct WafBuilder {
    parser: Parser,
    persist: Option<Arc<PersistStore>>,
}

impl Default for WafBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl WafBuilder {
    pub fn new() -> WafBuilder {
        WafBuilder {
            parser: Parser::new(),
            persist: None,
        }
    }

    pub fn directives(mut self, text: &str) -> Result<WafBuilder, Error> {
        self.parser.parse_str(text, "<directives>", None)?;
        Ok(self)
    }

    pub fn file(mut self, path: impl AsRef<Path>) -> Result<WafBuilder, Error> {
        self.parser.parse_file(path.as_ref())?;
        Ok(self)
    }

    /// Injects an existing persistent-collection store instead of a fresh
    /// one (e.g. to share counters between rule sets).
    pub fn persist(mut self, store: Arc<PersistStore>) -> WafBuilder {
        self.persist = Some(store);
        self
    }

    pub fn build(self) -> Result<Waf, Error> {
        let (config, mut phases, chains) = self.parser.finish()?;
        crate::regex::set_dfa_memory_limit(config.dfa_memory_limit);
        crate::regex::set_backtrack_memory_limit(config.backtrack_memory_limit);
        let audit = match (&config.audit_log, config.audit_engine) {
            (Some(p), m) if m != AuditMode::Off => Some(Arc::new(AuditWriter::open(p).map_err(|e| Error {
                file: p.display().to_string(),
                line: 0,
                msg: format!("cannot open audit log: {e}"),
            })?)),
            _ => None,
        };
        let error_log = match &config.error_log {
            Some(p) => Some(Arc::new(AuditWriter::open(p).map_err(|e| Error {
                file: p.display().to_string(),
                line: 0,
                msg: format!("cannot open error log: {e}"),
            })?)),
            None => None,
        };
        let rule_count = phases
            .iter()
            .map(|p| p.iter().filter(|r| r.marker.is_none()).count())
            .sum();
        let mut uses = vec![0usize; chains.len()];
        for r in phases.iter().flatten().filter(|r| r.marker.is_none()) {
            let mut link = Some(r.as_ref());
            while let Some(l) = link {
                uses[l.chain_id as usize] += 1;
                link = l.chain.as_deref();
            }
        }
        let chain_shared = uses.iter().map(|&u| u > 1).collect();
        // Shared literal scans: group the prefilter literal sets of static
        // @rx operators (and the phrases of short @pm) by transformation
        // chain. Rules that read the same value through the same chain
        // then share one scan per value instead of one per rule.
        // Multimatch rules evaluate intermediate values and keep their
        // own scan.
        let mut groups: Vec<Vec<Vec<Vec<u8>>>> = vec![Vec::new(); chains.len()];
        for r in phases.iter_mut().flatten() {
            let Some(r) = Arc::get_mut(r) else { continue };
            if r.marker.is_some() {
                continue;
            }
            let mut link: Option<&mut Rule> = Some(r);
            while let Some(l) = link {
                let lits = match &l.op.kind {
                    OpKind::Rx(re) if !l.multimatch => re.prefilter_literals().map(|x| x.to_vec()),
                    // @pm with a short phrase list: "any phrase occurs" is
                    // the verdict itself; a hit still runs the operator for
                    // the phrase. Large @pmFromFile lists keep their own
                    // automaton: merging them costs more memory and load
                    // time than the scans they would share.
                    OpKind::Pm(ac) if !l.multimatch && ac.patterns().len() <= 64 => Some(ac.patterns().to_vec()),
                    _ => None,
                };
                if let Some(lits) = lits {
                    let g = &mut groups[l.chain_id as usize];
                    l.pf_slot = Some(g.len() as u32);
                    g.push(lits);
                }
                link = l.chain.as_deref_mut();
            }
        }
        let pf_sets = groups
            .iter()
            .map(|g| (g.len() >= 2).then(|| Arc::new(crate::ahocorasick::MultiSet::new(g))))
            .collect();
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0)
            ^ (std::process::id() as u64) << 32;
        let (mut uses_request_body, mut uses_response_body) = (false, false);
        let mut uses_full_request = false;
        let (mut request_body_late, mut response_body_late) = (false, false);
        for (phase, rules) in phases.iter().enumerate() {
            for r in rules.iter().filter(|r| r.marker.is_none()) {
                let mut link = Some(r.as_ref());
                while let Some(l) = link {
                    if rule_uses(l, VarKind::RequestBody) {
                        uses_request_body = true;
                        request_body_late |= phase > 2;
                    }
                    if rule_uses(l, VarKind::FullRequest) || rule_uses(l, VarKind::FullRequestLength) {
                        uses_full_request = true;
                    }
                    if rule_uses(l, VarKind::ResponseBody) {
                        uses_response_body = true;
                        response_body_late |= phase > 4;
                    }
                    link = l.chain.as_deref();
                }
            }
        }
        Ok(Waf {
            inner: Arc::new(WafInner {
                persist: self.persist.unwrap_or_else(|| {
                    Arc::new(PersistStore::new(
                        config.collection_max_records,
                        config.collection_timeout,
                    ))
                }),
                config,
                phases,
                chains,
                chain_shared,
                audit,
                error_log,
                counter: AtomicU64::new(0),
                nonce,
                rule_count,
                uses_request_body,
                uses_response_body,
                request_body_late,
                response_body_late,
                uses_full_request,
                pf_sets,
            }),
        })
    }
}
