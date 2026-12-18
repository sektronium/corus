//! A transaction: one HTTP request/response pair going through the 5 phases.

use crate::audit::{json_array, json_str, Obj};
use crate::body::{self, multipart, Pairs};
use crate::rule::{AllowScope, BodyProcessor, EngineMode, RuleSelector, Sanitize};
use crate::variables::{Selector, VarKind, NUM_VARS};
use crate::waf::{AuditMode, LimitAction, WafInner};
use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub type Coll = Vec<(Vec<u8>, Vec<u8>)>;

/// The decision to stop a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Interruption {
    /// Rule that triggered it (0 = CORUS built-in protection).
    pub rule_id: i64,
    /// "deny", "drop" or "redirect".
    pub action: &'static str,
    pub status: u16,
    /// Redirect URL or reason.
    pub data: String,
}

#[derive(Clone, Debug)]
pub struct MatchedRule {
    pub id: i64,
    pub phase: u8,
    pub msg: String,
    pub logdata: String,
    pub severity: Option<u8>,
    pub tags: Vec<String>,
    pub matched: Vec<(String, Vec<u8>)>,
    pub disruptive: bool,
    pub file: String,
    pub line: usize,
    pub log: bool,
}

pub(crate) type PColls = HashMap<VarKind, (Vec<u8>, BTreeMap<Vec<u8>, Vec<u8>>)>;

#[repr(align(64))]
struct GlobalTxSeq(AtomicU64);

static GLOBAL_TX_SEQ: GlobalTxSeq = GlobalTxSeq(AtomicU64::new(0));

#[inline]
fn next_tx_seq() -> u64 {
    const BATCH: u64 = 64;
    thread_local! {
        static LOCAL: Cell<(u64, u64)> = const { Cell::new((0, 0)) };
    }
    LOCAL
        .try_with(|c| {
            let (cur, end) = c.get();
            if cur < end {
                c.set((cur + 1, end));
                cur
            } else {
                let base = GLOBAL_TX_SEQ.0.fetch_add(BATCH, Ordering::Relaxed);
                c.set((base + 1, base + BATCH));
                base
            }
        })
        .unwrap_or_else(|_| GLOBAL_TX_SEQ.0.fetch_add(1, Ordering::Relaxed))
}

#[inline]
fn format_tx_id(hi: u64, lo: u32) -> [u8; 24] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 24];
    for (i, slot) in out[..16].iter_mut().enumerate() {
        *slot = HEX[((hi >> (60 - i * 4)) & 0xF) as usize];
    }
    for (i, slot) in out[16..24].iter_mut().enumerate() {
        *slot = HEX[((lo >> (28 - i * 4)) & 0xF) as usize];
    }
    out
}

#[derive(Clone, Copy)]
pub(crate) struct SmallPort {
    buf: [u8; 5],
    len: u8,
}

impl SmallPort {
    const EMPTY: SmallPort = SmallPort { buf: [0; 5], len: 0 };

    #[inline]
    fn from_u16(mut v: u16) -> SmallPort {
        let mut buf = [0u8; 5];
        let mut n = 0usize;
        if v == 0 {
            buf[0] = b'0';
            n = 1;
        } else {
            while v > 0 {
                buf[n] = b'0' + (v % 10) as u8;
                v /= 10;
                n += 1;
            }
            buf[..n].reverse();
        }
        SmallPort { buf, len: n as u8 }
    }

    #[inline]
    pub(crate) fn as_slice(&self) -> Option<&[u8]> {
        if self.len == 0 {
            None
        } else {
            Some(&self.buf[..self.len as usize])
        }
    }
}

pub(crate) struct TimeFields {
    epoch_buf: [u8; 20],
    epoch_len: u8,
    year_buf: [u8; 12],
    year_len: u8,
    mon: [u8; 2],
    day: [u8; 2],
    hour: [u8; 2],
    min: [u8; 2],
    sec: [u8; 2],
    wday: [u8; 1],
    time: [u8; 8],
}

fn fmt_u64_buf<const N: usize>(mut v: u64) -> ([u8; N], u8) {
    let mut buf = [0u8; N];
    let mut n = 0usize;
    if v == 0 {
        buf[0] = b'0';
        return (buf, 1);
    }
    while v > 0 && n < N {
        buf[n] = b'0' + (v % 10) as u8;
        v /= 10;
        n += 1;
    }
    buf[..n].reverse();
    (buf, n as u8)
}

fn fmt_i64_buf<const N: usize>(v: i64) -> ([u8; N], u8) {
    if v >= 0 {
        return fmt_u64_buf(v as u64);
    }
    let (digits, dlen) = fmt_u64_buf::<N>(v.unsigned_abs());
    let mut buf = [0u8; N];
    buf[0] = b'-';
    let copy = (dlen as usize).min(N - 1);
    buf[1..1 + copy].copy_from_slice(&digits[..copy]);
    (buf, (copy + 1) as u8)
}

#[inline]
fn two_digits(v: u32) -> [u8; 2] {
    [b'0' + ((v / 10) % 10) as u8, b'0' + (v % 10) as u8]
}

impl TimeFields {
    fn from_epoch(epoch: u64) -> TimeFields {
        let (y, mo, d, h, mi, s, wd) = civil(epoch);
        let (epoch_buf, epoch_len) = fmt_u64_buf(epoch);
        let (year_buf, year_len) = fmt_i64_buf(y);
        let mon = two_digits(mo);
        let day = two_digits(d);
        let hour = two_digits(h);
        let min = two_digits(mi);
        let sec = two_digits(s);
        let wday = [b'0' + (wd % 10) as u8];
        let time = [hour[0], hour[1], b':', min[0], min[1], b':', sec[0], sec[1]];
        TimeFields {
            epoch_buf,
            epoch_len,
            year_buf,
            year_len,
            mon,
            day,
            hour,
            min,
            sec,
            wday,
            time,
        }
    }

    fn field(&self, k: VarKind) -> Option<&[u8]> {
        Some(match k {
            VarKind::TimeEpoch => &self.epoch_buf[..self.epoch_len as usize],
            VarKind::TimeYear => &self.year_buf[..self.year_len as usize],
            VarKind::TimeMon => &self.mon,
            VarKind::TimeDay => &self.day,
            VarKind::TimeHour => &self.hour,
            VarKind::TimeMin => &self.min,
            VarKind::TimeSec => &self.sec,
            VarKind::TimeWday => &self.wday,
            VarKind::Time => &self.time,
            _ => return None,
        })
    }
}

struct RecycledTx {
    single: Vec<Option<Cow<'static, [u8]>>>,
    colls: Vec<Coll>,
    tcache: HashMap<(u8, u32, u32), crate::eval::Cached, crate::eval::FxBuild>,
    pfcache: HashMap<(u8, u32, u32), Arc<[u64]>, crate::eval::FxBuild>,
}

thread_local! {
    static TX_POOL: RefCell<Vec<RecycledTx>> = const { RefCell::new(Vec::new()) };
}

pub(crate) struct TxData {
    pub single: Vec<Option<Cow<'static, [u8]>>>,
    pub colls: Vec<Coll>,
    pub tx: BTreeMap<Vec<u8>, Vec<u8>>,
    pub pcolls: PColls,
    pub start: Instant,
    pub tx_id: [u8; 24],
    pub epoch: u64,
    pub time_fields: OnceLock<TimeFields>,
    pub remote_port: SmallPort,
    pub server_port: SmallPort,
    /// Buffered request body. `REQUEST_BODY` aliases
    /// `req_body[..req_body_inspect]` instead of cloning it; the flag says
    /// whether the variable is populated at all (processor semantics and
    /// whether any rule reads it).
    pub req_body: Vec<u8>,
    pub req_body_inspect: usize,
    pub request_body_var: bool,
    pub resp_body: Vec<u8>,
    pub resp_body_inspect: usize,
    pub response_body_var: bool,
}

impl TxData {
    #[inline]
    pub(crate) fn scalar_slice(&self, k: VarKind) -> Option<&[u8]> {
        match k {
            VarKind::UniqueId => Some(&self.tx_id),
            VarKind::RemotePort => self.remote_port.as_slice(),
            VarKind::ServerPort => self.server_port.as_slice(),
            VarKind::TimeEpoch
            | VarKind::TimeYear
            | VarKind::TimeMon
            | VarKind::TimeDay
            | VarKind::TimeHour
            | VarKind::TimeMin
            | VarKind::TimeSec
            | VarKind::TimeWday
            | VarKind::Time => self
                .time_fields
                .get_or_init(|| TimeFields::from_epoch(self.epoch))
                .field(k),
            _ => self.single[k as usize].as_deref(),
        }
    }
}

pub struct Transaction {
    pub(crate) waf: Arc<WafInner>,
    pub(crate) engine: EngineMode,
    pub(crate) req_body_access: bool,
    pub(crate) req_body_limit: usize,
    pub(crate) resp_body_access: bool,
    pub(crate) resp_body_limit: usize,
    pub(crate) forced_processor: Option<BodyProcessor>,
    pub(crate) force_body_var: bool,
    pub(crate) audit_engine: AuditMode,
    pub(crate) audit_parts: Option<String>,
    pub(crate) removed: Vec<RuleSelector>,
    pub(crate) removed_targets: Vec<(RuleSelector, VarKind, Option<Selector>)>,
    pub(crate) data: TxData,
    pub(crate) tcache: HashMap<(u8, u32, u32), crate::eval::Cached, crate::eval::FxBuild>,
    pub(crate) tcache_bytes: usize,
    /// Shared literal scan results: (source, index, chain) -> bitset of
    /// the chain's prefilter sets present in the transformed value.
    /// Cleared on recycle: a bitset must never answer another
    /// transaction.
    pub(crate) pfcache: HashMap<(u8, u32, u32), Arc<[u64]>, crate::eval::FxBuild>,
    /// CPU time spent inside CORUS for this transaction (CorusTimeBudget).
    pub(crate) cpu_used: std::time::Duration,
    guard_depth: u8,
    /// Set when an evaluation ran out of time inside a rule (checked by run_phase).
    pub(crate) budget_hit: bool,
    /// A transform chain hit the deterministic expansion cap. Unlike
    /// the time budget this is not transient, so it answers 403, not
    /// the 503 that invites a retry which would fail identically.
    pub(crate) transform_cap_hit: bool,
    /// Why some operator could not decide exactly (fails closed at end of phase).
    pub(crate) inconclusive: Option<String>,
    /// Approximate bytes held in TX (keys + values).
    pub(crate) tx_bytes: usize,
    header_count: usize,
    pending_strict: Option<&'static str>,
    pub(crate) req_body_overflow: bool,
    pub(crate) resp_body_overflow: bool,
    /// First 64 KiB of each body, kept for the audit log when the owned
    /// API returns the buffer itself to the connector.
    req_body_audit: Vec<u8>,
    resp_body_audit: Vec<u8>,
    pub(crate) interruption: Option<Interruption>,
    pub(crate) allow: Option<AllowScope>,
    pub(crate) matched_rules: Vec<MatchedRule>,
    /// sanitize* actions collected from matched rules, applied to the
    /// audit JSON and error log. Names stored ASCII-lowercase; redaction
    /// matching is case-insensitive on purpose (over-redact, never leak).
    pub(crate) sanitize_args: Vec<Vec<u8>>,
    pub(crate) sanitize_req_headers: Vec<Vec<u8>>,
    pub(crate) sanitize_resp_headers: Vec<Vec<u8>>,
    pub(crate) sanitize_matched: bool,
    pub(crate) sanitize_matched_bytes: Option<Option<usize>>,
    pub(crate) done: [bool; 6],
    content_types: usize,
    resp_content_types: Vec<Vec<u8>>,
    client: (String, u16),
    server: (String, u16),
    resp_status: u16,
}

pub(crate) fn civil(epoch: u64) -> (i64, u32, u32, u32, u32, u32, u32) {
    let days = (epoch / 86400) as i64;
    let secs = epoch % 86400;
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let wday = ((days % 7 + 11) % 7) as u32; // 0 = Sunday
    (
        if m <= 2 { y + 1 } else { y },
        m,
        d,
        (secs / 3600) as u32,
        ((secs % 3600) / 60) as u32,
        (secs % 60) as u32,
        wday,
    )
}

impl Transaction {
    pub(crate) fn new(waf: Arc<WafInner>) -> Transaction {
        let n = next_tx_seq();
        let mut z = waf.nonce ^ n.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        let tx_id = format_tx_id(z ^ (z >> 31), n as u32);
        let c = &waf.config;
        let (mut single, colls, tcache, pfcache) = TX_POOL
            .try_with(|p| p.borrow_mut().pop())
            .ok()
            .flatten()
            .map(|r| (r.single, r.colls, r.tcache, r.pfcache))
            .unwrap_or_else(|| {
                (
                    vec![None; NUM_VARS],
                    vec![Vec::new(); NUM_VARS],
                    HashMap::default(),
                    HashMap::default(),
                )
            });
        if c.web_app_id.is_empty() {
            single[VarKind::WebAppId as usize] = Some(Cow::Borrowed(b""));
        } else {
            single[VarKind::WebAppId as usize] = Some(Cow::Owned(c.web_app_id.as_bytes().to_vec()));
        }
        single[VarKind::ReqbodyError as usize] = Some(Cow::Borrowed(b"0"));
        single[VarKind::ReqbodyProcessorError as usize] = Some(Cow::Borrowed(b"0"));
        single[VarKind::UrlencodedError as usize] = Some(Cow::Borrowed(b"0"));
        single[VarKind::UriParseError as usize] = Some(Cow::Borrowed(b"0"));
        single[VarKind::InboundDataError as usize] = Some(Cow::Borrowed(b"0"));
        single[VarKind::OutboundDataError as usize] = Some(Cow::Borrowed(b"0"));
        single[VarKind::ArgumentsLimitReached as usize] = Some(Cow::Borrowed(b"0"));
        single[VarKind::ArgsCombinedSize as usize] = Some(Cow::Borrowed(b"0"));
        let epoch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let data = TxData {
            single,
            colls,
            tx: BTreeMap::new(),
            pcolls: HashMap::new(),
            start: Instant::now(),
            tx_id,
            epoch,
            time_fields: OnceLock::new(),
            remote_port: SmallPort::EMPTY,
            server_port: SmallPort::EMPTY,
            req_body: Vec::new(),
            req_body_inspect: 0,
            request_body_var: false,
            resp_body: Vec::new(),
            resp_body_inspect: 0,
            response_body_var: false,
        };
        Transaction {
            engine: c.engine,
            req_body_access: c.request_body_access,
            req_body_limit: c.request_body_limit,
            resp_body_access: c.response_body_access,
            resp_body_limit: c.response_body_limit,
            audit_engine: c.audit_engine,
            audit_parts: None,
            forced_processor: None,
            force_body_var: false,
            removed: Vec::new(),
            removed_targets: Vec::new(),
            data,
            tcache,
            tcache_bytes: 0,
            pfcache,
            req_body_overflow: false,
            resp_body_overflow: false,
            req_body_audit: Vec::new(),
            resp_body_audit: Vec::new(),
            interruption: None,
            allow: None,
            matched_rules: Vec::new(),
            sanitize_args: Vec::new(),
            sanitize_req_headers: Vec::new(),
            sanitize_resp_headers: Vec::new(),
            sanitize_matched: false,
            sanitize_matched_bytes: None,
            done: [false; 6],
            content_types: 0,
            resp_content_types: Vec::new(),
            cpu_used: std::time::Duration::ZERO,
            guard_depth: 0,
            budget_hit: false,
            transform_cap_hit: false,
            inconclusive: None,
            tx_bytes: 0,
            header_count: 0,
            pending_strict: None,
            client: (String::new(), 0),
            server: (String::new(), 0),
            resp_status: 0,
            waf,
        }
    }

    fn set(&mut self, k: VarKind, v: impl Into<Vec<u8>>) {
        self.data.single[k as usize] = Some(Cow::Owned(v.into()));
    }

    fn set_static(&mut self, k: VarKind, v: &'static [u8]) {
        self.data.single[k as usize] = Some(Cow::Borrowed(v));
    }

    #[inline]
    pub(crate) fn audit_parts_str(&self) -> &str {
        self.audit_parts.as_deref().unwrap_or(&self.waf.config.audit_parts)
    }

    fn recycle_buffers(&mut self) {
        let mut single = std::mem::take(&mut self.data.single);
        let mut colls = std::mem::take(&mut self.data.colls);
        let mut tcache = std::mem::take(&mut self.tcache);
        let mut pfcache = std::mem::take(&mut self.pfcache);
        if single.len() != NUM_VARS || colls.len() != NUM_VARS {
            return;
        }
        let _ = TX_POOL.try_with(|p| {
            let mut pool = p.borrow_mut();
            if pool.len() >= 4 {
                return;
            }
            single.fill(None);
            for c in &mut colls {
                c.clear();
                if c.capacity() > 32 {
                    c.shrink_to(32);
                }
            }
            tcache.clear();
            if tcache.capacity() > 256 {
                tcache.shrink_to(256);
            }
            pfcache.clear();
            if pfcache.capacity() > 256 {
                pfcache.shrink_to(256);
            }
            pool.push(RecycledTx {
                single,
                colls,
                tcache,
                pfcache,
            });
        });
    }

    pub(crate) fn anomaly(&mut self, name: &str) {
        let c = &mut self.data.colls[VarKind::ParserAnomalies as usize];
        if !c.iter().any(|(k, _)| k == name.as_bytes()) {
            c.push((name.as_bytes().to_vec(), b"1".to_vec()));
        }
    }

    pub fn id(&self) -> &str {
        std::str::from_utf8(&self.data.tx_id).unwrap_or("")
    }
    pub fn interruption(&self) -> Option<&Interruption> {
        self.interruption.as_ref()
    }
    /// Whether phase 4 will see the response body (access on, engine not
    /// Off, inspectable media type, not interrupted). Connectors use it to
    /// buffer only what is inspected and stream everything else.
    pub fn response_body_inspected(&self) -> bool {
        self.interruption.is_none()
            && self.resp_body_access
            && self.engine != EngineMode::Off
            && self.response_mime_ok()
    }
    /// Effective response body inspection limit (after `ctl` actions).
    pub fn response_body_limit(&self) -> usize {
        self.resp_body_limit
    }
    pub fn matched_rules(&self) -> &[MatchedRule] {
        &self.matched_rules
    }
    /// Value of a TX variable (useful for anomaly scores in tests and integrations).
    pub fn tx_var(&self, name: &str) -> Option<&[u8]> {
        self.data
            .tx
            .get(name.to_ascii_lowercase().as_bytes())
            .map(|v| v.as_slice())
    }
    /// Value of a single-valued variable such as REQUEST_FILENAME.
    /// REQUEST_BODY / RESPONSE_BODY alias the buffered body (no copy) and
    /// are `None` when no rule reads them (never materialized) or after
    /// the owned-body API returned the buffer to the connector.
    pub fn variable(&self, name: &str) -> Option<&[u8]> {
        match VarKind::from_name(name)? {
            VarKind::RequestBody if self.data.request_body_var => {
                Some(&self.data.req_body[..self.data.req_body_inspect])
            }
            VarKind::ResponseBody if self.data.response_body_var => {
                Some(&self.data.resp_body[..self.data.resp_body_inspect])
            }
            VarKind::RequestBody | VarKind::ResponseBody => None,
            k => self.data.scalar_slice(k),
        }
    }

    /// Copies of the request body the owned API may hold at once (1, or 2
    /// when a rule after phase 2 reads REQUEST_BODY and the buffer must
    /// be kept while a clone is returned for forwarding).
    pub(crate) fn request_body_copies(&self) -> usize {
        if self.waf.request_body_late && self.waf.uses_request_body {
            2
        } else {
            1
        }
    }
    pub(crate) fn response_body_copies(&self) -> usize {
        if self.waf.response_body_late && self.waf.uses_response_body {
            2
        } else {
            1
        }
    }
    /// Entries of a stored collection such as ARGS_POST or PARSER_ANOMALIES.
    pub fn collection(&self, name: &str) -> Vec<(&[u8], &[u8])> {
        let Some(k) = VarKind::from_name(name) else {
            return Vec::new();
        };
        let kinds: &[VarKind] = if k == VarKind::Args {
            &[VarKind::ArgsGet, VarKind::ArgsPost, VarKind::ArgsPath]
        } else {
            std::slice::from_ref(&k)
        };
        kinds
            .iter()
            .flat_map(|k| {
                self.data.colls[*k as usize]
                    .iter()
                    .map(|(a, b)| (a.as_slice(), b.as_slice()))
            })
            .collect()
    }

    /// Runs `f`, containing any internal panic: with `CorusFailMode Closed`
    /// (default) the request is denied instead of crashing the host.
    fn guard(&mut self, f: impl FnOnce(&mut Transaction) -> Option<Interruption>) -> Option<Interruption> {
        if let Some(i) = &self.interruption {
            return Some(i.clone());
        }
        // CorusTimeBudget: only the outermost call installs the deadline and
        // accounts CPU time (nested phase calls run inside it).
        let outer = self.guard_depth == 0;
        let budget = self.waf.config.time_budget;
        let start = Instant::now();
        let budget = budget.min(std::time::Duration::from_secs(60));
        let _deadline = if outer && !budget.is_zero() {
            // checked: a giant programmatic budget must not panic on
            // `Instant + Duration` (load-time validation caps SecLang).
            let dl = start.checked_add(budget.saturating_sub(self.cpu_used)).unwrap_or(start);
            Some(crate::budget::enter(Some(dl)))
        } else {
            None
        };
        self.guard_depth = self.guard_depth.saturating_add(1);
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(self)));
        self.guard_depth = self.guard_depth.saturating_sub(1);
        if outer {
            self.cpu_used += start.elapsed();
        }
        match r {
            Ok(r) => r,
            Err(_) => {
                if self.waf.config.fail_closed && self.engine == EngineMode::On {
                    let it = Interruption {
                        rule_id: 0,
                        action: "deny",
                        status: 500,
                        data: "internal error (fail-closed)".into(),
                    };
                    self.interruption = Some(it.clone());
                    Some(it)
                } else {
                    None
                }
            }
        }
    }

    /// The CPU budget ran out: never keep evaluating, never silently pass when
    /// fail-closed (the default). Rule evaluation stops for the transaction.
    pub(crate) fn budget_exhausted(&mut self) -> Option<Interruption> {
        self.budget_hit = true;
        self.anomaly("time_budget_exhausted");
        if self.engine != EngineMode::On || !self.waf.config.fail_closed {
            return None;
        }
        let it = Interruption {
            rule_id: 0,
            action: "deny",
            status: 503,
            data: "corus-budget: transaction time budget exhausted".into(),
        };
        self.matched_rules.push(MatchedRule {
            id: 0,
            phase: 0,
            msg: "CORUS time budget exhausted (CorusTimeBudget)".into(),
            logdata: String::new(),
            severity: Some(2),
            tags: vec!["corus-budget".into()],
            matched: Vec::new(),
            disruptive: true,
            file: String::new(),
            line: 0,
            log: true,
        });
        self.interruption = Some(it.clone());
        Some(it)
    }

    /// A transform expansion cap was exceeded: deterministic for this
    /// request and ruleset, so 403 (policy) rather than the budget's
    /// 503. Fail-closed under the same conditions as the budget
    /// (engine On + CorusFailMode Closed); DetectionOnly only records
    /// the anomaly and stops evaluating, exactly like the budget.
    pub(crate) fn transform_cap_exceeded(&mut self) -> Option<Interruption> {
        self.transform_cap_hit = true;
        self.anomaly("transform_expansion_limit");
        if self.engine != EngineMode::On || !self.waf.config.fail_closed {
            return None;
        }
        let it = Interruption {
            rule_id: 0,
            action: "deny",
            status: 403,
            data: "corus-transform-cap: transform expansion limit exceeded".into(),
        };
        self.matched_rules.push(MatchedRule {
            id: 0,
            phase: 0,
            msg: "CORUS transform expansion limit exceeded".into(),
            logdata: String::new(),
            severity: Some(2),
            tags: vec!["corus-transform-cap".into()],
            matched: Vec::new(),
            disruptive: true,
            file: String::new(),
            line: 0,
            log: true,
        });
        self.interruption = Some(it.clone());
        Some(it)
    }

    /// Fails closed (strict mode) when an operator could not decide exactly.
    pub(crate) fn resolve_inconclusive(&mut self) -> Option<Interruption> {
        let reason = self.inconclusive.take()?;
        self.anomaly("evaluation_inconclusive");
        self.strict_block_dyn(format!("inconclusive evaluation: {reason}"))
    }

    fn strict_block(&mut self, reason: &str) -> Option<Interruption> {
        self.strict_block_dyn(reason.to_string())
    }

    fn strict_block_dyn(&mut self, reason: String) -> Option<Interruption> {
        // `allow` bypasses rules, never built-in strict protection:
        // framing/parser disagreement (multiple Content-Type, dangerous
        // charset, multipart strict, body processor error, ...) and
        // inconclusive evaluation block even after allow:request/all,
        // because the backend may parse the request differently than
        // the rules that were bypassed assumed.
        if !self.waf.config.strict || self.engine != EngineMode::On {
            return None;
        }
        let it = Interruption {
            rule_id: 0,
            action: "deny",
            status: 400,
            data: format!("corus-strict: {reason}"),
        };
        self.matched_rules.push(MatchedRule {
            id: 0,
            phase: 0,
            msg: format!("CORUS strict mode: {reason}"),
            logdata: String::new(),
            severity: Some(2),
            tags: vec!["corus-strict".into()],
            matched: Vec::new(),
            disruptive: true,
            file: String::new(),
            line: 0,
            log: true,
        });
        self.interruption = Some(it.clone());
        Some(it)
    }

    // ------------------------------------------------------------------ request

    pub fn process_connection(&mut self, client_ip: &str, client_port: u16, server_ip: &str, server_port: u16) {
        self.client = (client_ip.to_string(), client_port);
        self.server = (server_ip.to_string(), server_port);
        self.set(VarKind::RemoteAddr, client_ip);
        self.set(VarKind::RemoteHost, client_ip);
        self.data.remote_port = SmallPort::from_u16(client_port);
        self.set(VarKind::ServerAddr, server_ip);
        self.data.server_port = SmallPort::from_u16(server_port);
    }

    /// Sets the request line. Never fails: malformed targets are still split
    /// and flagged (URI_PARSE_ERROR / PARSER_ANOMALIES).
    pub fn process_uri(&mut self, uri: &[u8], method: &str, protocol: &str) {
        let t = body::parse_target(uri);
        match method {
            "GET" => self.set_static(VarKind::RequestMethod, b"GET"),
            "POST" => self.set_static(VarKind::RequestMethod, b"POST"),
            "HEAD" => self.set_static(VarKind::RequestMethod, b"HEAD"),
            "PUT" => self.set_static(VarKind::RequestMethod, b"PUT"),
            "DELETE" => self.set_static(VarKind::RequestMethod, b"DELETE"),
            "PATCH" => self.set_static(VarKind::RequestMethod, b"PATCH"),
            "OPTIONS" => self.set_static(VarKind::RequestMethod, b"OPTIONS"),
            _ => self.set(VarKind::RequestMethod, method),
        }
        match protocol {
            "HTTP/1.1" => self.set_static(VarKind::RequestProtocol, b"HTTP/1.1"),
            "HTTP/1.0" => self.set_static(VarKind::RequestProtocol, b"HTTP/1.0"),
            "HTTP/2.0" => self.set_static(VarKind::RequestProtocol, b"HTTP/2.0"),
            "HTTP/2" => self.set_static(VarKind::RequestProtocol, b"HTTP/2"),
            "HTTP/3.0" => self.set_static(VarKind::RequestProtocol, b"HTTP/3.0"),
            "HTTP/3" => self.set_static(VarKind::RequestProtocol, b"HTTP/3"),
            _ => self.set(VarKind::RequestProtocol, protocol),
        }
        let mut line = Vec::with_capacity(method.len() + uri.len() + protocol.len() + 2);
        line.extend_from_slice(method.as_bytes());
        line.push(b' ');
        line.extend_from_slice(uri);
        line.push(b' ');
        line.extend_from_slice(protocol.as_bytes());
        self.set(VarKind::RequestLine, line);
        self.set(VarKind::RequestUriRaw, uri);
        let ru = if t.has_query {
            let mut ru = Vec::with_capacity(t.path.len() + 1 + t.query.len());
            ru.extend_from_slice(&t.path);
            ru.push(b'?');
            ru.extend_from_slice(&t.query);
            ru
        } else {
            t.path.clone()
        };
        self.set(VarKind::RequestUri, ru);
        // REQUEST_FILENAME/BASENAME/PATH_INFO are URL-decoded (ModSecurity
        // semantics); REQUEST_URI above stays raw.
        let decoded_path = crate::transforms::url_decode_bytes(&t.path, false, false);
        self.set(VarKind::RequestBasename, body::basename(&decoded_path));
        self.set(VarKind::RequestFilename, decoded_path.clone());
        self.set(VarKind::PathInfo, decoded_path.clone());
        if t.query.is_empty() {
            self.set_static(VarKind::QueryString, b"");
        } else {
            self.set(VarKind::QueryString, t.query.clone());
        }
        if t.control_chars {
            self.set(VarKind::UriParseError, "1");
            self.anomaly("uri_control_chars");
        }
        if t.fragment {
            self.anomaly("uri_fragment");
        }
        if body::path_parameter_traversal(&t.path) || body::path_parameter_traversal(&decoded_path) {
            // Servlet containers fold `/..;/` into `/../` after stripping
            // path parameters: a path-based rule (`/admin`) never sees it.
            self.anomaly("path_parameter_traversal");
            self.pending_strict.get_or_insert("path parameter traversal (/..;/)");
        }
        // ARGS_PATH: servlet path parameters (;k=v per segment)
        {
            let mut path_args = Vec::new();
            for seg in t.path.split(|&b| b == b'/') {
                let mut it = seg.split(|&b| b == b';');
                let _ = it.next();
                for param in it {
                    if param.is_empty() {
                        continue;
                    }
                    if path_args.len() >= self.waf.config.arguments_limit {
                        self.set(VarKind::ArgumentsLimitReached, "1");
                        break;
                    }
                    let (k, v) = match param.iter().position(|&b| b == b'=') {
                        Some(p) => (&param[..p], &param[p + 1..]),
                        None => (param, &b""[..]),
                    };
                    path_args.push((
                        crate::transforms::url_decode_bytes(k, false, false),
                        crate::transforms::url_decode_bytes(v, false, false),
                    ));
                }
            }
            self.data.colls[VarKind::ArgsPath as usize] = path_args;
        }
        // SecArgumentsLimit is a total: path parameters already parsed
        // count against the query arguments still to come.
        let remaining = self
            .waf
            .config
            .arguments_limit
            .saturating_sub(self.data.colls[VarKind::ArgsPath as usize].len());
        let mut args = Vec::new();
        let r = body::parse_urlencoded(&t.query, remaining, &mut args);
        if r.invalid_encoding {
            self.set(VarKind::UrlencodedError, "1");
        }
        if r.limit_reached {
            self.set(VarKind::ArgumentsLimitReached, "1");
        }
        if self.data.single[VarKind::ArgumentsLimitReached as usize].as_deref() == Some(b"1") {
            self.anomaly("arguments_limit_reached");
        }
        self.data.colls[VarKind::ArgsGet as usize] = args;
    }

    pub fn add_request_header(&mut self, name: &[u8], value: &[u8]) {
        let lname = name.to_ascii_lowercase();
        self.header_count += 1;
        if self.header_count > self.waf.config.max_headers {
            self.anomaly("too_many_headers");
            self.pending_strict.get_or_insert("too many request headers");
        }
        if !body::is_token(name) {
            self.anomaly("invalid_header_name");
            self.pending_strict.get_or_insert("invalid request header name");
        }
        if value.iter().any(|&b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            self.anomaly("header_value_control_chars");
            self.pending_strict
                .get_or_insert("control characters in a request header value");
        }
        match lname.as_slice() {
            b"cookie" => {
                let mut c = Vec::new();
                if body::parse_cookies(value, &mut c) {
                    self.anomaly("cookie_control_chars");
                }
                let cookies = &mut self.data.colls[VarKind::RequestCookies as usize];
                cookies.extend(c);
                if cookies.len() > self.waf.config.max_cookies {
                    self.anomaly("too_many_cookies");
                    self.pending_strict.get_or_insert("too many cookies");
                }
            }
            b"content-type" => {
                self.content_types += 1;
                if self.content_types > 1 {
                    self.anomaly("multiple_content_type");
                }
                if body::suspicious_media_type(value) {
                    // e.g. a leading NBSP: processors and backends disagree
                    self.anomaly("invalid_content_type");
                    self.pending_strict.get_or_insert("invalid Content-Type media type");
                }
                let (_, params) = body::media_type(value);
                // ANY charset/charset* parameter, not just the first: a safe
                // first value must not hide a UTF-16 second one.
                if body::any_dangerous_charset(&params) {
                    // UTF-7/16/32 and EBCDIC bodies decode differently on
                    // some backends (classic WAF bypass): never inspect-and-pass.
                    self.anomaly("dangerous_charset");
                    self.pending_strict
                        .get_or_insert("request charset decoded differently by backends");
                }
            }
            b"host" => {
                let host = value
                    .iter()
                    .position(|&b| b == b':')
                    .map_or(value, |p| &value[..p])
                    .to_vec();
                self.set(VarKind::ServerName, host);
            }
            b"authorization" => {
                let scheme = value.split(|&b| b == b' ').next().unwrap_or(b"").to_vec();
                self.set(VarKind::AuthType, scheme.clone());
                // REMOTE_USER: Basic user / Digest username
                let rest = &value[scheme.len()..];
                let rest = &rest[rest.iter().position(|b| *b != b' ').unwrap_or(rest.len())..];
                if scheme.eq_ignore_ascii_case(b"basic") {
                    let decoded = crate::transforms::base64_decode(rest, true);
                    if let Some(p) = decoded.iter().position(|&b| b == b':') {
                        self.set(VarKind::RemoteUser, decoded[..p].to_vec());
                    }
                } else if scheme.eq_ignore_ascii_case(b"digest") {
                    if let Some(p) = rest.windows(9).position(|w| w.eq_ignore_ascii_case(b"username=")) {
                        let v = &rest[p + 9..];
                        let v = v.strip_prefix(b"\"").unwrap_or(v);
                        let end = v.iter().position(|&b| b == b'"' || b == b',').unwrap_or(v.len());
                        self.set(VarKind::RemoteUser, v[..end].to_vec());
                    }
                }
            }
            _ => {}
        }
        self.data.colls[VarKind::RequestHeaders as usize].push((lname, value.to_vec()));
    }

    fn header(&self, name: &[u8]) -> Option<&[u8]> {
        self.data.colls[VarKind::RequestHeaders as usize]
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_slice())
    }

    fn build_full_request(&mut self, body: Option<&[u8]>) {
        if !self.waf.uses_full_request {
            return;
        }
        let mut out = Vec::new();
        if let Some(line) = &self.data.single[VarKind::RequestLine as usize] {
            out.extend_from_slice(line);
        }
        out.extend_from_slice(b"\r\n");
        for (k, v) in &self.data.colls[VarKind::RequestHeaders as usize] {
            out.extend_from_slice(k);
            out.extend_from_slice(b": ");
            out.extend_from_slice(v);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
        if let Some(b) = body {
            out.extend_from_slice(b);
        }
        self.set(VarKind::FullRequestLength, out.len().to_string());
        self.set(VarKind::FullRequest, out);
    }

    /// Phase 1.
    pub fn process_request_headers(&mut self) -> Option<Interruption> {
        self.guard(|tx| {
            if tx.done[1] {
                return None;
            }
            tx.done[1] = true;
            tx.build_full_request(None);
            if tx.req_body_access {
                if let Some((p, _, _)) = tx.select_processor() {
                    tx.set(VarKind::ReqbodyProcessor, p.name());
                }
            }
            // Strict blocks are decided before the rules but applied after
            // them, so CRS rules on the same condition still fire and log.
            let reason = if tx.data.single[VarKind::UriParseError as usize].as_deref() == Some(b"1") {
                Some("malformed request-target")
            } else if tx.content_types > 1 {
                Some("multiple Content-Type headers")
            } else if tx.data.single[VarKind::ArgumentsLimitReached as usize].as_deref() == Some(b"1") {
                // A GET/path argument flood is known in phase 1: block
                // there instead of letting the request reach phase 2
                // (or a connector that never runs phase 2 for GET).
                Some("too many arguments")
            } else {
                tx.pending_strict.take()
            };
            if let Some(i) = tx.run_phase(1) {
                return Some(i);
            }
            match reason {
                Some(r) => tx.strict_block(r),
                None => None,
            }
        })
    }

    /// Buffers request body bytes, enforcing SecRequestBodyLimit.
    pub fn write_request_body(&mut self, chunk: &[u8]) -> Option<Interruption> {
        if let Some(i) = &self.interruption {
            return Some(i.clone());
        }
        if !self.req_body_access || self.engine == EngineMode::Off {
            return None;
        }
        let room = self.req_body_limit.saturating_sub(self.data.req_body_inspect);
        if chunk.len() > room {
            self.data.req_body.truncate(self.data.req_body_inspect);
            self.data.req_body.extend_from_slice(&chunk[..room]);
            self.data.req_body_inspect = self.data.req_body.len();
            self.req_body_overflow = true;
            self.set(VarKind::InboundDataError, "1");
            if self.waf.config.request_body_limit_action == LimitAction::Reject && self.engine == EngineMode::On {
                let it = Interruption {
                    rule_id: 0,
                    action: "deny",
                    status: 413,
                    data: "request body limit exceeded".into(),
                };
                self.interruption = Some(it.clone());
                return Some(it);
            }
        } else {
            self.data.req_body.truncate(self.data.req_body_inspect);
            self.data.req_body.extend_from_slice(chunk);
            self.data.req_body_inspect = self.data.req_body.len();
        }
        None
    }

    /// Whole-body API for connectors that already buffered the request
    /// body: takes the `Vec<u8>` by value (no copy into the WAF), runs
    /// body processing and phase 2, and returns the same buffer for
    /// forwarding. Peak memory is ~1x the body: REQUEST_BODY aliases the
    /// buffer and is only populated when a rule reads it.
    ///
    /// Exceptions, both declared: when a rule after phase 2 reads
    /// REQUEST_BODY the buffer is kept and a clone is returned (2x); the
    /// first 64 KiB are retained for the audit log (only when SecAuditLog
    /// is configured: without it `audit_json()` omits the body). After this call
    /// `variable("REQUEST_BODY")` is `None` unless such a late rule
    /// exists. Call once, with the whole body, instead of
    /// `write_request_body` + `process_request_body`.
    pub fn process_request_body_owned(&mut self, body: Vec<u8>) -> (Option<Interruption>, Vec<u8>) {
        if let Some(i) = &self.interruption {
            return (Some(i.clone()), body);
        }
        if !self.data.req_body.is_empty() {
            // Not the fresh whole-body case: fall back to the chunked path.
            let it = self.write_request_body(&body).or_else(|| self.process_request_body());
            return (it, body);
        }
        if !self.req_body_access || self.engine == EngineMode::Off {
            let it = self.process_request_body();
            return (it, body);
        }
        if body.len() > self.req_body_limit {
            self.req_body_overflow = true;
            self.set(VarKind::InboundDataError, "1");
            self.data.req_body_inspect = self.req_body_limit;
            self.data.req_body = body;
            if self.waf.config.request_body_limit_action == LimitAction::Reject && self.engine == EngineMode::On {
                let it = Interruption {
                    rule_id: 0,
                    action: "deny",
                    status: 413,
                    data: "request body limit exceeded".into(),
                };
                self.interruption = Some(it.clone());
                return (Some(it), std::mem::take(&mut self.data.req_body));
            }
            // ProcessPartial: inspect the first `limit` bytes, forward all.
        } else {
            self.data.req_body_inspect = body.len();
            self.data.req_body = body;
        }
        let it = self.process_request_body();
        // Only an audit log reads it after the buffer goes back to the
        // connector: no 64 KiB copy per request without SecAuditLog.
        if self.waf.audit.is_some() {
            self.req_body_audit = self.data.req_body[..self.data.req_body.len().min(65536)].to_vec();
        }
        if self.waf.request_body_late && self.data.request_body_var {
            return (it, self.data.req_body.clone());
        }
        self.data.request_body_var = false;
        self.data.req_body_inspect = 0;
        (it, std::mem::take(&mut self.data.req_body))
    }

    fn select_processor(&mut self) -> Option<(BodyProcessor, Vec<u8>, Pairs)> {
        if let Some(p) = self.forced_processor.clone() {
            let ct = self.header(b"content-type").unwrap_or(b"").to_vec();
            let (_, params) = body::media_type(&ct);
            return Some((p, ct, params));
        }
        let ct = self.header(b"content-type")?.to_vec();
        let (mt, params) = body::media_type(&ct);
        let has = |s: &[u8]| mt.windows(s.len()).any(|w| w == s);
        let p = if has(b"x-www-form-urlencoded") {
            BodyProcessor::UrlEncoded
        } else if mt.starts_with(b"multipart/") {
            BodyProcessor::Multipart
        } else if has(b"json") {
            BodyProcessor::Json
        } else if has(b"xml") {
            BodyProcessor::Xml
        } else {
            return None;
        };
        Some((p, ct, params))
    }

    fn body_error(&mut self, msg: &str) {
        self.set(VarKind::ReqbodyError, "1");
        self.set(VarKind::ReqbodyErrorMsg, msg.as_bytes());
        self.set(VarKind::ReqbodyProcessorError, "1");
        self.set(VarKind::ReqbodyProcessorErrorMsg, msg.as_bytes());
    }

    /// Body processing + phase 2.
    pub fn process_request_body(&mut self) -> Option<Interruption> {
        self.guard(|tx| {
            if tx.done[2] {
                return None;
            }
            if !tx.done[1] {
                if let Some(i) = tx.process_request_headers() {
                    return Some(i);
                }
            }
            tx.done[2] = true;
            // Strict/limit blocks are deferred until after phase 2 so CRS
            // rules on REQBODY_ERROR/MULTIPART_STRICT_ERROR still fire and
            // are logged; the block still applies if no rule interrupts.
            let mut deferred = None;
            if tx.req_body_access && tx.engine != EngineMode::Off {
                deferred = tx.process_body();
                if deferred.is_some() {
                    tx.interruption = None;
                }
            }
            match tx.run_phase(2) {
                Some(i) => Some(i),
                None => {
                    if let Some(i) = &deferred {
                        tx.interruption = Some(i.clone());
                    }
                    deferred
                }
            }
        })
    }

    /// Records an XML parse into the XML collection: text (`/*`),
    /// attribute values (`//@*`), and -- separately, so XPath semantics
    /// of `/*` stay exact -- comment and processing-instruction content
    /// (`//comment()`, `//processing-instruction()`), each with an
    /// anomaly so their presence is never silent. Returns the parse
    /// error, if any, for the caller to surface.
    fn absorb_xml(&mut self, r: body::xml::XmlResult) -> Option<String> {
        if r.doctype {
            self.anomaly("xml_doctype");
        }
        if r.internal_subset {
            self.anomaly("xml_doctype_internal_subset");
        }
        if !r.comments.is_empty() {
            self.anomaly("xml_comment");
        }
        if !r.pis.is_empty() {
            self.anomaly("xml_processing_instruction");
        }
        // CorusXmlCommentsAsText On: comment/PI content is also offered
        // under XML:/*, so rules written for text content (the CRS
        // attack rules) inspect it without per-rule target changes.
        let as_text = self.waf.config.xml_comments_as_text;
        let c = &mut self.data.colls[VarKind::Xml as usize];
        c.push((b"/*".to_vec(), r.text));
        for a in r.attrs {
            c.push((b"//@*".to_vec(), a));
        }
        for a in r.comments {
            if as_text {
                c.push((b"/*".to_vec(), a.clone()));
            }
            c.push((b"//comment()".to_vec(), a));
        }
        for a in r.pis {
            if as_text {
                c.push((b"/*".to_vec(), a.clone()));
            }
            c.push((b"//processing-instruction()".to_vec(), a));
        }
        r.error
    }

    fn process_body(&mut self) -> Option<Interruption> {
        let full = std::mem::take(&mut self.data.req_body);
        let inspect = self.data.req_body_inspect.min(full.len());
        let body = &full[..inspect];
        let cfg = self.waf.config.clone();
        self.set(VarKind::RequestBodyLength, body.len().to_string());
        let proc = self.select_processor();
        let mut set_body_var = self.force_body_var;
        let mut no_files_size = body.len();
        // SecArgumentsLimit is a total across GET, path and POST
        // arguments: body arguments only get what is left.
        let args_remaining = cfg
            .arguments_limit
            .saturating_sub(self.data.colls[VarKind::ArgsGet as usize].len())
            .saturating_sub(self.data.colls[VarKind::ArgsPath as usize].len());
        if let Some((p, ct, params)) = proc {
            self.set(VarKind::ReqbodyProcessor, p.name());
            match p {
                BodyProcessor::UrlEncoded => {
                    set_body_var = true;
                    let mut args = Vec::new();
                    let r = body::parse_urlencoded(body, args_remaining, &mut args);
                    if r.invalid_encoding {
                        self.set(VarKind::UrlencodedError, "1");
                    }
                    if r.limit_reached {
                        self.set(VarKind::ArgumentsLimitReached, "1");
                    }
                    self.data.colls[VarKind::ArgsPost as usize] = args;
                }
                BodyProcessor::Json => {
                    set_body_var = true;
                    // REQUEST_BODY stays empty for JSON/XML processors
                    // unless ctl:forceRequestBodyVariable (CRS semantics).
                    let r = body::json::parse(
                        body,
                        cfg.json_depth_limit,
                        args_remaining,
                        // flattening budget proportional to the body (no 4x amplification of the limit)
                        body.len()
                            .saturating_mul(4)
                            .clamp(64 << 10, cfg.request_body_limit.saturating_mul(4)),
                    );
                    if r.bom {
                        self.anomaly("json_bom");
                    }
                    if r.duplicate_key {
                        self.anomaly("json_duplicate_key");
                    }
                    if r.name_collision {
                        self.anomaly("json_name_collision");
                    }
                    if r.limit_reached {
                        self.set(VarKind::ArgumentsLimitReached, "1");
                    }
                    self.data.colls[VarKind::ArgsPost as usize] = r.args;
                    if let Some(e) = r.error {
                        self.body_error(&e);
                    }
                }
                BodyProcessor::Xml => {
                    let r = body::xml::parse(body, cfg.json_depth_limit);
                    if let Some(e) = self.absorb_xml(r) {
                        self.body_error(&e);
                    }
                }
                BodyProcessor::Multipart => self.process_multipart(body, &ct, &params, &cfg, &mut no_files_size),
                BodyProcessor::Raw => set_body_var = true,
            }
        } else if !body.is_empty() {
            // No processor selected: missing or unknown Content-Type.
            // This used to leave ARGS blind with zero anomaly -- the
            // backend may still parse the body as a form, JSON or XML
            // (frameworks routinely sniff), so the WAF must look too.
            // Fail-closed fallback: record the anomaly, parse as
            // urlencoded into ARGS_POST, additionally sniff JSON/XML
            // shapes into their collections, and expose REQUEST_BODY.
            // An explicit ctl:requestBodyProcessor=RAW is the operator's
            // choice and does not take this path.
            set_body_var = true;
            if self.header(b"content-type").is_none() {
                self.anomaly("missing_content_type");
            } else {
                self.anomaly("unknown_content_type");
            }
            let mut args = Vec::new();
            let r = body::parse_urlencoded(body, args_remaining, &mut args);
            if r.invalid_encoding {
                self.set(VarKind::UrlencodedError, "1");
            }
            if r.limit_reached {
                self.set(VarKind::ArgumentsLimitReached, "1");
                self.anomaly("arguments_limit_reached");
            }
            self.data.colls[VarKind::ArgsPost as usize] = args;
            let sniff = body
                .strip_prefix(b"\xef\xbb\xbf")
                .unwrap_or(body)
                .iter()
                .position(|b| !b.is_ascii_whitespace())
                .map(|p| {
                    let b = body.strip_prefix(b"\xef\xbb\xbf").unwrap_or(body);
                    &b[p..]
                })
                .unwrap_or(b"");
            match sniff.first() {
                Some(b'{' | b'[') => {
                    let left = args_remaining.saturating_sub(self.data.colls[VarKind::ArgsPost as usize].len());
                    let r = body::json::parse(
                        body,
                        cfg.json_depth_limit,
                        left,
                        body.len()
                            .saturating_mul(4)
                            .clamp(64 << 10, cfg.request_body_limit.saturating_mul(4)),
                    );
                    if r.error.is_none() {
                        if r.bom {
                            self.anomaly("json_bom");
                        }
                        if r.duplicate_key {
                            self.anomaly("json_duplicate_key");
                        }
                        if r.name_collision {
                            self.anomaly("json_name_collision");
                        }
                        if r.limit_reached {
                            self.set(VarKind::ArgumentsLimitReached, "1");
                            self.anomaly("arguments_limit_reached");
                        }
                        self.data.colls[VarKind::ArgsPost as usize].extend(r.args);
                    }
                }
                Some(b'<') => {
                    let r = body::xml::parse(body, cfg.json_depth_limit);
                    if r.error.is_some() {
                        self.anomaly("xml_sniff_error");
                    }
                    let _ = self.absorb_xml(r);
                }
                _ => {}
            }
        }
        if self.req_body_overflow {
            self.anomaly("request_body_truncated");
        }
        let combined: usize = [VarKind::ArgsGet, VarKind::ArgsPost]
            .iter()
            .flat_map(|k| self.data.colls[*k as usize].iter())
            .map(|(k, v)| k.len() + v.len())
            .sum();
        self.set(VarKind::ArgsCombinedSize, combined.to_string());
        // REQUEST_BODY aliases the buffer (no clone) and only exists when
        // a rule reads it or ctl:forceRequestBodyVariable demands it.
        self.data.request_body_var = set_body_var && (self.waf.uses_request_body || self.force_body_var);
        self.build_full_request(Some(body));
        self.data.req_body = full;
        if no_files_size > cfg.request_body_no_files_limit
            && cfg.request_body_limit_action == LimitAction::Reject
            && self.engine == EngineMode::On
        {
            let it = Interruption {
                rule_id: 0,
                action: "deny",
                status: 413,
                data: "request body (no files) limit exceeded".into(),
            };
            self.interruption = Some(it.clone());
            return Some(it);
        }
        let reason = if self.data.single[VarKind::ReqbodyError as usize].as_deref() == Some(b"1") {
            Some("request body processor error")
        } else if self.data.single[VarKind::MultipartStrictError as usize].as_deref() == Some(b"1") {
            Some("multipart strict validation failed")
        } else if self.data.single[VarKind::ArgumentsLimitReached as usize].as_deref() == Some(b"1") {
            Some("too many arguments")
        } else {
            None
        };
        match reason {
            Some(r) => self.strict_block(r),
            None => None,
        }
    }

    fn process_multipart(
        &mut self,
        data: &[u8],
        ct: &[u8],
        params: &Pairs,
        cfg: &crate::waf::Config,
        no_files: &mut usize,
    ) {
        let mut flags = multipart::Flags::default();
        let boundary = match multipart::boundary(params, ct, &mut flags) {
            Ok(b) => b,
            Err(e) => {
                self.body_error(&e);
                self.set(VarKind::MultipartStrictError, "1");
                return;
            }
        };
        let get_args =
            self.data.colls[VarKind::ArgsGet as usize].len() + self.data.colls[VarKind::ArgsPath as usize].len();
        let lim = multipart::Limits {
            max_fields: cfg.arguments_limit.saturating_sub(get_args),
            max_files: cfg.upload_file_limit,
            max_file_bytes_kept: cfg.upload_keep_bytes,
        };
        let m = multipart::parse(data, &boundary, &lim, flags);
        let f = &m.flags;
        let b = |x: bool| if x { "1" } else { "0" };
        let pairs: [(VarKind, bool); 15] = [
            (VarKind::MultipartBoundaryQuoted, f.boundary_quoted),
            (VarKind::MultipartBoundaryWhitespace, f.boundary_whitespace),
            (VarKind::MultipartDataBefore, f.data_before),
            (VarKind::MultipartDataAfter, f.data_after),
            (VarKind::MultipartHeaderFolding, f.header_folding),
            (VarKind::MultipartInvalidHeaderFolding, f.invalid_header_folding),
            (VarKind::MultipartInvalidPart, f.invalid_part),
            (VarKind::MultipartInvalidQuoting, f.invalid_quoting),
            (VarKind::MultipartLfLine, f.lf_line),
            (VarKind::MultipartCrlfLfLines, f.crlf_lf_lines),
            (VarKind::MultipartMissingSemicolon, f.missing_semicolon),
            (VarKind::MultipartUnmatchedBoundary, f.unmatched_boundary),
            (VarKind::MultipartFileLimitExceeded, f.file_limit_exceeded),
            (VarKind::MultipartStrictError, f.strict_error() || m.error.is_some()),
            (VarKind::ArgumentsLimitReached, f.args_limit_reached),
        ];
        for (k, v) in pairs {
            if k != VarKind::ArgumentsLimitReached || v {
                self.set(k, b(v));
            }
        }
        if f.filename_conflict {
            self.anomaly("multipart_filename_conflict");
        }
        if f.duplicate_param {
            self.anomaly("multipart_duplicate_parameter");
        }
        if f.part_charset {
            self.anomaly("multipart_part_charset");
        }
        if f.part_dangerous_charset {
            self.anomaly("multipart_dangerous_charset");
        }
        if f.part_transfer_encoding {
            self.anomaly("multipart_part_transfer_encoding");
        }
        if f.name_conflict {
            self.anomaly("multipart_name_conflict");
        }
        if f.file_truncated {
            self.anomaly("multipart_file_truncated");
        }
        if let Some(e) = &m.error {
            self.body_error(e);
        }
        let mut files_size = 0usize;
        let mut file_bytes = 0usize;
        let mut part_idx = 0usize;
        for p in m.parts {
            part_idx += 1;
            for (hk, hv) in &p.headers {
                if hk.eq_ignore_ascii_case(b"content-type") {
                    self.data.tx.insert(
                        format!("multipart_headers_content_types_{part_idx}").into_bytes(),
                        hv.clone(),
                    );
                }
            }
            for (hk, hv) in &p.headers {
                let mut line = hk.clone();
                line.extend_from_slice(b": ");
                line.extend_from_slice(hv);
                self.data.colls[VarKind::MultipartPartHeaders as usize].push((p.name.clone(), line));
            }
            self.data.colls[VarKind::MultipartName as usize].push((p.name.clone(), p.name.clone()));
            if p.is_file() {
                file_bytes += p.size;
                files_size += p.size;
                let names: Vec<Vec<u8>> = [p.filename.clone(), p.filename_star.clone()]
                    .into_iter()
                    .flatten()
                    .collect();
                for n in &names {
                    self.data.colls[VarKind::Files as usize].push((p.name.clone(), n.clone()));
                    self.data.colls[VarKind::MultipartFilename as usize].push((p.name.clone(), n.clone()));
                }
                self.data.colls[VarKind::FilesNames as usize].push((p.name.clone(), p.name.clone()));
                self.data.colls[VarKind::FilesSizes as usize].push((p.name.clone(), p.size.to_string().into_bytes()));
                self.data.colls[VarKind::FilesTmpNames as usize].push((p.name.clone(), Vec::new()));
                self.data.colls[VarKind::FilesTmpContent as usize].push((p.name.clone(), p.data));
            } else {
                self.data.colls[VarKind::ArgsPost as usize].push((p.name, p.data));
            }
        }
        *no_files = data.len().saturating_sub(file_bytes);
        self.set(VarKind::FilesCombinedSize, files_size.to_string());
    }

    // ------------------------------------------------------------------ response

    pub fn add_response_header(&mut self, name: &[u8], value: &[u8]) {
        let lname = name.to_ascii_lowercase();
        if lname == b"content-type" {
            // Keep the first value as the canonical variable; inspection
            // considers every value (duplicate CT must not blind phase 4).
            if self.resp_content_types.is_empty() {
                self.set(VarKind::ResponseContentType, value);
            }
            self.resp_content_types.push(value.to_vec());
        }
        if lname == b"content-length" {
            self.set(VarKind::ResponseContentLength, value);
        }
        self.data.colls[VarKind::ResponseHeaders as usize].push((lname, value.to_vec()));
    }

    /// Phase 3.
    pub fn process_response_headers(&mut self, status: u16, protocol: &str) -> Option<Interruption> {
        self.guard(|tx| {
            if tx.done[3] {
                return None;
            }
            tx.done[3] = true;
            if tx.resp_content_types.len() > 1 {
                tx.anomaly("duplicate_response_content_type");
            }
            if tx.resp_content_types.is_empty() {
                tx.anomaly("missing_response_content_type");
            }
            tx.resp_status = status;
            tx.set(VarKind::ResponseStatus, status.to_string());
            tx.set(VarKind::ResponseProtocol, protocol);
            tx.set(VarKind::StatusLine, format!("{protocol} {status}"));
            tx.run_phase(3)
        })
    }

    fn response_mime_ok(&self) -> bool {
        // No Content-Type: browsers sniff the body, so inspect it
        // (fail-closed). With several Content-Type headers, inspect if
        // ANY normalized media type is listed -- a later unlisted value
        // must not blind phase 4.
        if self.resp_content_types.is_empty() {
            return true;
        }
        self.resp_content_types.iter().any(|ct| {
            let (mt, _) = body::media_type(ct);
            // an invalid type may be sniffed as HTML by browsers: inspect it
            mt.is_empty()
                || body::suspicious_media_type(ct)
                || self.waf.config.response_body_mime_types.iter().any(|m| {
                    // Exact type, or a `type/*` / `*/*` wildcard.
                    m.as_bytes() == mt.as_slice()
                        || m.strip_suffix("/*").is_some_and(|t| {
                            t == "*" || mt.strip_prefix(t.as_bytes()).is_some_and(|rest| rest.starts_with(b"/"))
                        })
                })
        })
    }

    pub fn write_response_body(&mut self, chunk: &[u8]) -> Option<Interruption> {
        if let Some(i) = &self.interruption {
            return Some(i.clone());
        }
        if !self.resp_body_access || self.engine == EngineMode::Off || !self.response_mime_ok() {
            return None;
        }
        let room = self.resp_body_limit.saturating_sub(self.data.resp_body_inspect);
        if chunk.len() > room {
            self.data.resp_body.truncate(self.data.resp_body_inspect);
            self.data.resp_body.extend_from_slice(&chunk[..room]);
            self.data.resp_body_inspect = self.data.resp_body.len();
            self.resp_body_overflow = true;
            self.set(VarKind::OutboundDataError, "1");
            if self.waf.config.response_body_limit_action == LimitAction::Reject && self.engine == EngineMode::On {
                let it = Interruption {
                    rule_id: 0,
                    action: "deny",
                    status: 500,
                    data: "response body limit exceeded".into(),
                };
                self.interruption = Some(it.clone());
                return Some(it);
            }
        } else {
            self.data.resp_body.truncate(self.data.resp_body_inspect);
            self.data.resp_body.extend_from_slice(chunk);
            self.data.resp_body_inspect = self.data.resp_body.len();
        }
        None
    }

    /// Whole-window response API, mirroring
    /// [`Transaction::process_request_body_owned`]: takes the buffered
    /// inspection window by value, runs phase 4 and returns the same
    /// buffer for delivery. RESPONSE_BODY aliases it and only exists
    /// when a rule reads it; a phase-5 reader forces a clone return.
    pub fn process_response_body_owned(&mut self, body: Vec<u8>) -> (Option<Interruption>, Vec<u8>) {
        if let Some(i) = &self.interruption {
            return (Some(i.clone()), body);
        }
        if !self.data.resp_body.is_empty() {
            let it = self.write_response_body(&body).or_else(|| self.process_response_body());
            return (it, body);
        }
        if !self.resp_body_access || self.engine == EngineMode::Off || !self.response_mime_ok() {
            let it = self.process_response_body();
            return (it, body);
        }
        if body.len() > self.resp_body_limit {
            self.resp_body_overflow = true;
            self.set(VarKind::OutboundDataError, "1");
            self.data.resp_body_inspect = self.resp_body_limit;
            self.data.resp_body = body;
            if self.waf.config.response_body_limit_action == LimitAction::Reject && self.engine == EngineMode::On {
                let it = Interruption {
                    rule_id: 0,
                    action: "deny",
                    status: 500,
                    data: "response body limit exceeded".into(),
                };
                self.interruption = Some(it.clone());
                return (Some(it), std::mem::take(&mut self.data.resp_body));
            }
        } else {
            self.data.resp_body_inspect = body.len();
            self.data.resp_body = body;
        }
        let it = self.process_response_body();
        if self.waf.audit.is_some() {
            self.resp_body_audit = self.data.resp_body[..self.data.resp_body.len().min(65536)].to_vec();
        }
        if self.waf.response_body_late && self.data.response_body_var {
            return (it, self.data.resp_body.clone());
        }
        self.data.response_body_var = false;
        self.data.resp_body_inspect = 0;
        (it, std::mem::take(&mut self.data.resp_body))
    }

    /// Phase 4.
    pub fn process_response_body(&mut self) -> Option<Interruption> {
        self.guard(|tx| {
            if tx.done[4] {
                return None;
            }
            tx.done[4] = true;
            // RESPONSE_BODY aliases the window; only when a rule reads it.
            tx.data.response_body_var =
                tx.resp_body_access && tx.data.resp_body_inspect > 0 && tx.waf.uses_response_body;
            tx.run_phase(4)
        })
    }

    /// Phase 5 and audit logging. Always runs, even after an interruption.
    ///
    /// Phase 5 runs under the transaction time budget (remaining CPU, like
    /// every other phase): expiry stops logging rules, never the audit
    /// write. The two steps are contained separately, so a panic in a
    /// logging rule cannot skip the audit record (and vice versa).
    pub fn process_logging(&mut self) {
        if self.done[5] {
            return;
        }
        self.done[5] = true;
        let budget = self.waf.config.time_budget;
        let remaining = budget.saturating_sub(self.cpu_used);
        let saved = self.interruption.take();
        let start = Instant::now();
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _deadline = if budget.is_zero() {
                None
            } else {
                Some(crate::budget::enter(Some(start + remaining)))
            };
            let _ = self.run_phase(5);
        }));
        self.cpu_used += start.elapsed();
        self.interruption = saved;
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.write_audit();
        }));
    }

    fn relevant(&self) -> bool {
        if self.interruption.is_some() || self.matched_rules.iter().any(|r| r.log || r.disruptive) {
            return true;
        }
        match &self.waf.config.audit_relevant_status {
            Some(re) if self.resp_status > 0 => re.is_match(self.resp_status.to_string().as_bytes()),
            _ => false,
        }
    }

    pub(crate) fn collect_sanitize(&mut self, actions: &[Sanitize]) {
        fn push(v: &mut Vec<Vec<u8>>, name: &str) {
            let n = name.trim().as_bytes().to_ascii_lowercase();
            if !n.is_empty() && !v.contains(&n) {
                v.push(n);
            }
        }
        for a in actions {
            match a {
                Sanitize::Arg(n) => push(&mut self.sanitize_args, n),
                Sanitize::RequestHeader(n) => push(&mut self.sanitize_req_headers, n),
                Sanitize::ResponseHeader(n) => push(&mut self.sanitize_resp_headers, n),
                Sanitize::Matched => self.sanitize_matched = true,
                Sanitize::MatchedBytes(n) => self.sanitize_matched_bytes = Some(*n),
            }
        }
    }

    fn has_sanitize(&self) -> bool {
        !self.sanitize_args.is_empty()
            || !self.sanitize_req_headers.is_empty()
            || !self.sanitize_resp_headers.is_empty()
            || self.sanitize_matched
            || self.sanitize_matched_bytes.is_some()
    }

    /// Secret values to scrub from log surfaces, derived at render time
    /// from the final collections (a phase-1 sanitizeArg must also cover
    /// a POST body parsed in phase 2). Includes percent-encoded variants
    /// so the raw URI / form body form is caught too.
    fn secrets(&self) -> Vec<Vec<u8>> {
        let mut out: Vec<Vec<u8>> = Vec::new();
        fn add(out: &mut Vec<Vec<u8>>, v: &[u8]) {
            if v.len() >= 3 && out.len() < 128 && !out.iter().any(|x| x == v) {
                out.push(v[..v.len().min(64 * 1024)].to_vec());
            }
        }
        for k in [VarKind::ArgsGet, VarKind::ArgsPost, VarKind::ArgsPath] {
            for (name, val) in &self.data.colls[k as usize] {
                if self.sanitize_args.iter().any(|n| n.eq_ignore_ascii_case(name)) {
                    add(&mut out, val);
                }
            }
        }
        for (k, names) in [
            (VarKind::RequestHeaders, &self.sanitize_req_headers),
            (VarKind::ResponseHeaders, &self.sanitize_resp_headers),
        ] {
            for (name, val) in &self.data.colls[k as usize] {
                if names.iter().any(|n| n.eq_ignore_ascii_case(name)) {
                    add(&mut out, val);
                }
            }
        }
        for m in &self.matched_rules {
            for (name, val) in &m.matched {
                if self.sanitize_matched || self.sanitize_matched_bytes.is_some() || self.matched_name_sanitized(name) {
                    add(&mut out, val);
                }
            }
        }
        // Token parts of compound secrets (Authorization: Bearer <tok>,
        // Cookie: a=<tok>) so a msg quoting only the token is scrubbed.
        let tokens: Vec<Vec<u8>> = out
            .iter()
            .flat_map(|v| v.split(|b| matches!(b, b' ' | b'\t' | b';' | b'=' | b',')))
            .filter(|t| t.len() >= 8)
            .map(|t| t.to_vec())
            .collect();
        for tok in &tokens {
            add(&mut out, tok);
        }
        let plain = out.clone();
        for v in plain {
            for variant in percent_variants(&v) {
                if variant != v && out.len() < 256 && !out.contains(&variant) {
                    out.push(variant);
                }
            }
        }
        out.sort_by_key(|v| std::cmp::Reverse(v.len()));
        out
    }

    fn matched_name_sanitized(&self, name: &str) -> bool {
        let Some((kind, key)) = name.split_once(':') else {
            return false;
        };
        let key = key.as_bytes();
        match kind {
            "ARGS" | "ARGS_GET" | "ARGS_POST" | "ARGS_PATH" => {
                self.sanitize_args.iter().any(|n| n.eq_ignore_ascii_case(key))
            }
            "REQUEST_HEADERS" => self.sanitize_req_headers.iter().any(|n| n.eq_ignore_ascii_case(key)),
            "RESPONSE_HEADERS" => self.sanitize_resp_headers.iter().any(|n| n.eq_ignore_ascii_case(key)),
            _ => false,
        }
    }

    fn redact_matched(&self, name: &str, value: &[u8], secrets: &[Vec<u8>]) -> Vec<u8> {
        if self.sanitize_matched || self.matched_name_sanitized(name) {
            return b"***".to_vec();
        }
        if let Some(keep) = self.sanitize_matched_bytes {
            return match keep {
                Some(n) if value.len() > n => {
                    let mut v = value[..n].to_vec();
                    v.extend_from_slice(b"***");
                    v
                }
                Some(_) => value.to_vec(),
                None => b"***".to_vec(),
            };
        }
        scrub_bytes(value, secrets)
    }

    /// Builds the JSON audit record (also used by the CLI).
    pub fn audit_json(&self) -> String {
        let parts = self.audit_parts_str();
        let secrets = if self.has_sanitize() {
            self.secrets()
        } else {
            Vec::new()
        };
        let g = |k: VarKind| self.data.scalar_slice(k).unwrap_or_default().to_vec();
        let headers = |k: VarKind, names: &[Vec<u8>]| {
            let items: Vec<String> = self.data.colls[k as usize]
                .iter()
                .map(|(a, b)| {
                    let mut s = String::from("[");
                    json_str(&mut s, a);
                    s.push(',');
                    if names.iter().any(|n| n.eq_ignore_ascii_case(a)) {
                        json_str(&mut s, b"***");
                    } else {
                        json_str(&mut s, &scrub_bytes(b, &secrets));
                    }
                    s.push(']');
                    s
                })
                .collect();
            json_array(&items)
        };
        // Part selection is honoured, not decorative: B gates the whole
        // request line + headers, F the status line + response headers,
        // H the trailer (producer, messages, anomalies, interruption),
        // K the matched-rules list on its own, J the uploaded-file info.
        // D/G are reserved in ModSecurity and I is the C substitute (here
        // the same body, bounded); A/Z are the mandatory frame.
        let uri = redact_uri(&g(VarKind::RequestUriRaw), &self.sanitize_args, &secrets);
        let mut req = Obj::new();
        if parts.contains('B') {
            req = req
                .str("method", &g(VarKind::RequestMethod))
                .str("uri", &uri)
                .str("protocol", &g(VarKind::RequestProtocol))
                .raw("headers", &headers(VarKind::RequestHeaders, &self.sanitize_req_headers));
        }
        if parts.contains('J') {
            let sizes = &self.data.colls[VarKind::FilesSizes as usize];
            let files: Vec<String> = self.data.colls[VarKind::Files as usize]
                .iter()
                .enumerate()
                .map(|(i, (field, name))| {
                    Obj::new()
                        .str("field", field)
                        .str("filename", &scrub_bytes(name, &secrets))
                        .str("size", sizes.get(i).map(|(_, v)| v.as_slice()).unwrap_or(b"0"))
                        .end()
                })
                .collect();
            req = req.raw("files", &json_array(&files));
        }
        if parts.contains('C') || parts.contains('I') {
            let b = if self.data.req_body.is_empty() {
                &self.req_body_audit[..]
            } else {
                &self.data.req_body[..self.data.req_body.len().min(65536)]
            };
            req = req.str("body", &scrub_bytes(&redact_pairs(b, &self.sanitize_args), &secrets));
        }
        let mut resp = Obj::new();
        if parts.contains('F') {
            resp = resp.num("status", self.resp_status as i64).raw(
                "headers",
                &headers(VarKind::ResponseHeaders, &self.sanitize_resp_headers),
            );
        }
        if parts.contains('E') {
            let b = if self.data.resp_body.is_empty() {
                &self.resp_body_audit[..]
            } else {
                &self.data.resp_body[..self.data.resp_body.len().min(65536)]
            };
            resp = resp.str("body", &scrub_bytes(&redact_pairs(b, &self.sanitize_args), &secrets));
        }
        let msgs: Vec<String> = self
            .matched_rules
            .iter()
            .map(|m| {
                let tags: Vec<String> = m
                    .tags
                    .iter()
                    .map(|t| {
                        let mut s = String::new();
                        json_str(&mut s, t.as_bytes());
                        s
                    })
                    .collect();
                let matched: Vec<String> = m
                    .matched
                    .iter()
                    .map(|(n, v)| {
                        Obj::new()
                            .str("name", n.as_bytes())
                            .str("value", &self.redact_matched(n, v, &secrets))
                            .end()
                    })
                    .collect();
                Obj::new()
                    .num("id", m.id)
                    .num("phase", m.phase as i64)
                    .str("msg", &scrub_bytes(m.msg.as_bytes(), &secrets))
                    .str("data", &scrub_bytes(m.logdata.as_bytes(), &secrets))
                    .str(
                        "severity",
                        crate::rule::severity_name(m.severity.unwrap_or(255)).as_bytes(),
                    )
                    .raw("tags", &json_array(&tags))
                    .raw("matched", &json_array(&matched))
                    .bool("disruptive", m.disruptive)
                    .str("file", m.file.as_bytes())
                    .num("line", m.line as i64)
                    .end()
            })
            .collect();
        let interruption = match &self.interruption {
            Some(i) => Obj::new()
                .num("rule_id", i.rule_id)
                .str("action", i.action.as_bytes())
                .num("status", i.status as i64)
                .str("data", &scrub_bytes(i.data.as_bytes(), &secrets))
                .end(),
            None => "null".into(),
        };
        let anomalies: Vec<String> = self.data.colls[VarKind::ParserAnomalies as usize]
            .iter()
            .map(|(k, _)| {
                let mut s = String::new();
                json_str(&mut s, k);
                s
            })
            .collect();
        let comps: Vec<String> = self
            .waf
            .config
            .component_signatures
            .iter()
            .map(|c| {
                let mut s = String::new();
                json_str(&mut s, c.as_bytes());
                s
            })
            .collect();
        let mut out = Obj::new()
            .raw(
                "transaction",
                &Obj::new()
                    .str("id", &self.data.tx_id)
                    .str("timestamp", &g(VarKind::TimeEpoch))
                    .str("client_ip", self.client.0.as_bytes())
                    .num("client_port", self.client.1 as i64)
                    .str("host_ip", self.server.0.as_bytes())
                    .num("host_port", self.server.1 as i64)
                    .str("engine", format!("{:?}", self.engine).as_bytes())
                    .end(),
            )
            .raw("request", &req.end())
            .raw("response", &resp.end());
        if parts.contains('H') {
            out = out
                .raw(
                    "producer",
                    &Obj::new()
                        .str("name", b"CORUS")
                        .str("version", env!("CARGO_PKG_VERSION").as_bytes())
                        .raw("components", &json_array(&comps))
                        .end(),
                )
                .raw("parser_anomalies", &json_array(&anomalies))
                .raw("interruption", &interruption);
        }
        if parts.contains('H') || parts.contains('K') {
            out = out.raw("messages", &json_array(&msgs));
        }
        out.end()
    }

    fn write_audit(&self) {
        if let Some(w) = &self.waf.audit {
            let go = match self.audit_engine {
                AuditMode::Off => false,
                AuditMode::On => true,
                AuditMode::RelevantOnly => self.relevant(),
            };
            if go {
                w.write(&self.audit_json());
            }
        }
        if let Some(w) = &self.waf.error_log {
            for line in self.error_log_lines() {
                w.write(&line);
            }
        }
    }

    /// ModSecurity-format error log lines, one per matched rule with
    /// the `log` action (what go-ftw and Apache log pipelines parse:
    /// `[id "..."] [msg "..."] [data "..."]`). Every interpolated field
    /// is escaped so request data cannot forge an `[id "..."]` field
    /// or split the line. Timestamp is UTC.
    pub fn error_log_lines(&self) -> Vec<String> {
        /// Escapes `"`, `\\` and every control or line-breaking character
        /// (C0, DEL, C1 such as NEL U+0085, U+2028/U+2029: some log
        /// pipelines split lines on them) and bounds the field, so one
        /// request cannot write megabytes of log per matched rule.
        fn esc(s: &str, max: usize) -> String {
            let mut out = String::with_capacity(s.len().min(max) + 4);
            for c in s.chars() {
                if out.len() >= max {
                    out.push_str("...");
                    break;
                }
                match c {
                    '"' => out.push_str("\\\""),
                    '\\' => out.push_str("\\\\"),
                    c if c.is_control() || c == '\u{2028}' || c == '\u{2029}' => {
                        let v = c as u32;
                        if v < 0x100 {
                            out.push_str(&format!("\\x{v:02x}"));
                        } else {
                            out.push_str(&format!("\\u{v:04x}"));
                        }
                    }
                    c => out.push(c),
                }
            }
            out
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let (y, mo, d, h, mi, sec, _wd) = civil(now);
        const MONTHS: [&str; 12] = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        let ts = format!(
            "{d:02}/{}/{y}:{h:02}:{mi:02}:{sec:02} +0000",
            MONTHS[(mo.clamp(1, 12) - 1) as usize]
        );
        let secrets = if self.has_sanitize() {
            self.secrets()
        } else {
            Vec::new()
        };
        let uri = String::from_utf8_lossy(&redact_uri(
            self.data.single[VarKind::RequestUriRaw as usize]
                .as_deref()
                .unwrap_or(b""),
            &self.sanitize_args,
            &secrets,
        ))
        .into_owned();
        let host = if self.sanitize_req_headers.iter().any(|n| n == b"host") {
            "***".to_string()
        } else {
            String::from_utf8_lossy(&scrub_bytes(
                self.data.colls[VarKind::RequestHeaders as usize]
                    .iter()
                    .find(|(k, _)| k == b"host")
                    .map(|(_, v)| v.as_slice())
                    .unwrap_or(b""),
                &secrets,
            ))
            .into_owned()
        };
        self.matched_rules
            .iter()
            .filter(|m| m.log)
            .map(|m| {
                let mut l = format!(
                    "[{ts}] [client {}] ModSecurity: Warning. Matched. \
                     [file \"{}\"] [line \"{}\"] [id \"{}\"] [msg \"{}\"] \
                     [data \"{}\"] [severity \"{}\"]",
                    esc(&self.client.0, 64),
                    esc(&m.file, 512),
                    m.line,
                    m.id,
                    esc(&String::from_utf8_lossy(&scrub_bytes(m.msg.as_bytes(), &secrets)), 2048),
                    esc(
                        &String::from_utf8_lossy(&scrub_bytes(m.logdata.as_bytes(), &secrets)),
                        1024
                    ),
                    crate::rule::severity_name(m.severity.unwrap_or(255)),
                );
                for t in &m.tags {
                    l.push_str(&format!(" [tag \"{}\"]", esc(t, 256)));
                }
                l.push_str(&format!(
                    " [hostname \"{}\"] [uri \"{}\"] [unique_id \"{}\"]",
                    esc(&host, 256),
                    esc(&uri, 2048),
                    self.id()
                ));
                l
            })
            .collect()
    }
}

/// Replaces every occurrence of each secret (longest first) with `***`.
/// KMP per secret: the naive starts_with scan is quadratic when the
/// data is a long near-match of the secret (attacker-chosen both).
fn scrub_bytes(data: &[u8], secrets: &[Vec<u8>]) -> Vec<u8> {
    let mut out = data.to_vec();
    for secret in secrets {
        if secret.is_empty() || secret.len() > out.len() {
            continue;
        }
        // KMP failure table
        let mut table = vec![0usize; secret.len()];
        let mut k = 0usize;
        for i in 1..secret.len() {
            while k > 0 && secret[i] != secret[k] {
                k = table[k - 1];
            }
            if secret[i] == secret[k] {
                k += 1;
            }
            table[i] = k;
        }
        let mut next = Vec::with_capacity(out.len());
        let mut k = 0usize; // length of current partial match
        for &b in &out {
            while k > 0 && b != secret[k] {
                // flush the part of the partial match that falls out
                let keep = table[k - 1];
                next.extend_from_slice(&secret[..k - keep]);
                k = keep;
            }
            if b == secret[k] {
                k += 1;
                if k == secret.len() {
                    next.extend_from_slice(b"***");
                    k = 0;
                }
            } else {
                next.push(b);
            }
        }
        if k > 0 {
            next.extend_from_slice(&secret[..k]);
        }
        out = next;
    }
    out
}

/// Percent-encoded forms of a secret (upper/lowercase hex, `+` for space),
/// as it would appear in a raw URI or form body.
fn percent_variants(v: &[u8]) -> Vec<Vec<u8>> {
    let enc = |upper: bool, plus: bool| -> Vec<u8> {
        let hex = if upper {
            b"0123456789ABCDEF"
        } else {
            b"0123456789abcdef"
        };
        let mut out = Vec::new();
        for &b in v {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                out.push(b);
            } else if b == b' ' && plus {
                out.push(b'+');
            } else {
                out.push(b'%');
                out.push(hex[(b >> 4) as usize]);
                out.push(hex[(b & 15) as usize]);
            }
        }
        out
    };
    vec![enc(true, false), enc(false, false), enc(true, true)]
}

fn decode_component(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        match s[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < s.len() => {
                let h = |c: u8| match c {
                    b'0'..=b'9' => Some(c - b'0'),
                    b'a'..=b'f' => Some(c - b'a' + 10),
                    b'A'..=b'F' => Some(c - b'A' + 10),
                    _ => None,
                };
                match (h(s[i + 1]), h(s[i + 2])) {
                    (Some(a), Some(b)) => {
                        out.push(a * 16 + b);
                        i += 2;
                    }
                    _ => out.push(s[i]),
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    out
}

/// Redacts `name=value` pairs (query string / form body) whose decoded
/// name is a sanitized argument -- covers even short secret values that
/// substring scrubbing deliberately skips.
fn redact_pairs(data: &[u8], arg_names: &[Vec<u8>]) -> Vec<u8> {
    if arg_names.is_empty() {
        return data.to_vec();
    }
    let mut out = Vec::with_capacity(data.len());
    for (i, pair) in data.split(|&b| b == b'&').enumerate() {
        if i > 0 {
            out.push(b'&');
        }
        match pair.iter().position(|&b| b == b'=') {
            Some(eq)
                if arg_names
                    .iter()
                    .any(|n| n.eq_ignore_ascii_case(&decode_component(&pair[..eq]))) =>
            {
                out.extend_from_slice(&pair[..eq]);
                out.extend_from_slice(b"=***");
            }
            _ => out.extend_from_slice(pair),
        }
    }
    out
}

fn redact_uri(uri: &[u8], arg_names: &[Vec<u8>], secrets: &[Vec<u8>]) -> Vec<u8> {
    let redacted = match uri.iter().position(|&b| b == b'?') {
        Some(q) => {
            let mut out = uri[..=q].to_vec();
            out.extend_from_slice(&redact_pairs(&uri[q + 1..], arg_names));
            out
        }
        None => uri.to_vec(),
    };
    scrub_bytes(&redacted, secrets)
}

impl Drop for Transaction {
    fn drop(&mut self) {
        if !self.done[5] && (self.done[1] || self.interruption.is_some()) {
            self.process_logging();
        }
        self.recycle_buffers();
    }
}
