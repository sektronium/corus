//! Rule evaluation: variable resolution, transformation cache, operators,
//! per-match actions, chains, flow control and disruptive actions.

use crate::macros::{Macro, Part};
use crate::operators::{Capture, Inconclusive, OpKind};
use crate::rule::{AllowScope, Ctl, Disruptive, Flow, NdAction, Rule, RuleMeta, SetOp};
use crate::transaction::{Coll, Interruption, MatchedRule, Transaction, TxData};
use crate::transforms::Transform;
use crate::variables::{Selector, VarKind, VarSpec};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::Arc;

/// Maximum bytes kept in the per-transaction transformation cache.
const TCACHE_BUDGET: usize = 8 << 20;
/// Values from this size on use the chain's shared literal scan (one
/// pass answers every @rx/@pm literal set of the chain); smaller values
/// keep the per-regex scan, which is cheaper than a hash lookup there.
const SHARED_SCAN_MIN: usize = 256;
/// Bound on cached shared-scan bitsets per transaction; past it the
/// scan still runs, it is just not retained.
const PFCACHE_MAX_ENTRIES: usize = 8192;
/// TX collection bounds (setvar with attacker-influenced names/values).
const MAX_TX_KEYS: usize = 20_000;
const MAX_TX_BYTES: usize = 16 << 20;
/// Largest value copied into a capture variable (TX.0..TX.9).
const MAX_CAPTURE: usize = 1 << 20;
/// Matches retained per rule link. Beyond this the evaluation is
/// inconclusive (fail-closed at phase end), never silently truncated:
/// per-match actions (anomaly scoring) would otherwise undercount.
const MAX_MATCHES: usize = 8192;
/// Total candidate bytes evaluated for one multimatch item.
const MAX_MULTIMATCH_BYTES: usize = 64 << 20;

pub(crate) struct Item<'a> {
    pub kind: VarKind,
    pub key: Cow<'a, [u8]>,
    pub value: Cow<'a, [u8]>,
    /// (source tag, index) for request data whose transformed value can be cached.
    pub cache: Option<(u8, u32)>,
}

/// Cached transformation result: unchanged (use the original) or the new value.
#[derive(Clone)]
pub(crate) enum Cached {
    Same,
    Changed(Arc<[u8]>),
}

enum Val<'a> {
    B(&'a [u8]),
    O(Vec<u8>),
    A(Arc<[u8]>),
}

impl Val<'_> {
    fn as_slice(&self) -> &[u8] {
        match self {
            Val::B(b) => b,
            Val::O(v) => v,
            Val::A(a) => a,
        }
    }
}

/// FxHash: tiny, fast hasher for small integer keys (not exposed to attacker-chosen keys).
#[derive(Default, Clone, Copy)]
pub(crate) struct FxHasher(u64);

impl std::hash::Hasher for FxHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.write_u64(b as u64);
        }
    }
    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.write_u64(i as u64);
    }
    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.write_u64(i as u64);
    }
    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 = (self.0.rotate_left(5) ^ i).wrapping_mul(0x51_7c_c1_b7_27_22_0a_95);
    }
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
}

pub(crate) type FxBuild = std::hash::BuildHasherDefault<FxHasher>;

pub(crate) struct Match {
    pub name: Vec<u8>,
    pub value: Vec<u8>,
    pub capture: Option<Capture>,
}

fn item_name(kind: VarKind, key: &[u8]) -> Vec<u8> {
    let mut n = kind.name().as_bytes().to_vec();
    if kind.is_collection() {
        n.push(b':');
        if matches!(kind, VarKind::RequestHeaders | VarKind::ResponseHeaders) {
            // Header keys are stored lowercase; MATCHED_VAR_NAME uses
            // canonical header casing (REQUEST_HEADERS:Referer).
            let mut cap = true;
            for &b in key {
                n.push(if cap { b.to_ascii_uppercase() } else { b });
                cap = b == b'-';
            }
        } else {
            n.extend_from_slice(key);
        }
    }
    n
}

fn rule_field(meta: &RuleMeta, phase: u8, key: &[u8]) -> Option<Vec<u8>> {
    Some(match key.to_ascii_lowercase().as_slice() {
        b"id" => meta.id.to_string().into_bytes(),
        b"msg" => meta.msg.as_ref()?.raw.clone().into_bytes(),
        b"logdata" => meta.logdata.as_ref()?.raw.clone().into_bytes(),
        b"rev" => meta.rev.clone().into_bytes(),
        b"ver" => meta.ver.clone().into_bytes(),
        b"severity" => meta.severity?.to_string().into_bytes(),
        b"maturity" => meta.maturity?.to_string().into_bytes(),
        b"accuracy" => meta.accuracy?.to_string().into_bytes(),
        b"phase" => phase.to_string().into_bytes(),
        _ => return None,
    })
}

impl TxData {
    fn coll(&self, k: VarKind) -> &Coll {
        &self.colls[k as usize]
    }

    /// Resolves one target spec into items.
    pub(crate) fn resolve<'a>(
        &'a self,
        spec: &VarSpec,
        meta: &RuleMeta,
        phase: u8,
        excluded: &dyn Fn(VarKind, VarKind, &[u8]) -> bool,
        out: &mut Vec<Item<'a>>,
    ) {
        let start = out.len();
        let sel_ok = |src: VarKind, key: &[u8]| {
            spec.sel.as_ref().map_or(true, |s| s.matches(key)) && !excluded(spec.kind, src, key)
        };
        let k = spec.kind;
        let push_coll = |src: VarKind, names: bool, out: &mut Vec<Item<'a>>| {
            let tag = src as u8 | if names { 0x80 } else { 0 };
            let src_kind = if names {
                match src {
                    VarKind::ArgsGet => VarKind::ArgsGetNames,
                    VarKind::ArgsPost => VarKind::ArgsPostNames,
                    VarKind::RequestHeaders => VarKind::RequestHeadersNames,
                    VarKind::RequestCookies => VarKind::RequestCookiesNames,
                    VarKind::ResponseHeaders => VarKind::ResponseHeadersNames,
                    VarKind::MatchedVars => VarKind::MatchedVarsNames,
                    other => other,
                }
            } else {
                src
            };
            for (i, (key, val)) in self.coll(src).iter().enumerate() {
                if sel_ok(src_kind, key) {
                    out.push(Item {
                        kind: k,
                        key: Cow::Borrowed(key),
                        value: Cow::Borrowed(if names { key } else { val }),
                        cache: if src.is_request_data() {
                            Some((tag, i as u32))
                        } else {
                            None
                        },
                    });
                }
            }
        };
        match k {
            VarKind::Args => {
                for s in [VarKind::ArgsGet, VarKind::ArgsPost, VarKind::ArgsPath] {
                    push_coll(s, false, out);
                }
            }
            VarKind::ArgsNames => {
                for s in [VarKind::ArgsGet, VarKind::ArgsPost, VarKind::ArgsPath] {
                    push_coll(s, true, out);
                }
            }
            VarKind::ArgsGetNames => push_coll(VarKind::ArgsGet, true, out),
            VarKind::ArgsPostNames => push_coll(VarKind::ArgsPost, true, out),
            VarKind::RequestHeadersNames => push_coll(VarKind::RequestHeaders, true, out),
            VarKind::RequestCookiesNames => push_coll(VarKind::RequestCookies, true, out),
            VarKind::ResponseHeadersNames => push_coll(VarKind::ResponseHeaders, true, out),
            VarKind::MatchedVarsNames => push_coll(VarKind::MatchedVars, true, out),
            VarKind::Tx => {
                for (key, val) in &self.tx {
                    if sel_ok(VarKind::Tx, key) {
                        out.push(Item {
                            kind: k,
                            key: Cow::Borrowed(key),
                            value: Cow::Borrowed(val),
                            cache: None,
                        });
                    }
                }
            }
            VarKind::Ip | VarKind::Session | VarKind::User | VarKind::Global | VarKind::Resource => {
                if let Some((_, m)) = self.pcolls.get(&k) {
                    for (key, val) in m {
                        if sel_ok(k, key) {
                            out.push(Item {
                                kind: k,
                                key: Cow::Borrowed(key),
                                value: Cow::Borrowed(val),
                                cache: None,
                            });
                        }
                    }
                }
            }
            VarKind::Rule => {
                for f in [
                    "id", "msg", "logdata", "rev", "ver", "severity", "maturity", "accuracy", "phase",
                ] {
                    if sel_ok(VarKind::Rule, f.as_bytes()) {
                        if let Some(v) = rule_field(meta, phase, f.as_bytes()) {
                            out.push(Item {
                                kind: k,
                                key: Cow::Owned(f.as_bytes().to_vec()),
                                value: Cow::Owned(v),
                                cache: None,
                            });
                        }
                    }
                }
            }
            VarKind::RequestBody | VarKind::ResponseBody => {
                // Aliases the buffered body; no clone was made for it.
                let (var, body, inspect) = if k == VarKind::RequestBody {
                    (self.request_body_var, &self.req_body, self.req_body_inspect)
                } else {
                    (self.response_body_var, &self.resp_body, self.resp_body_inspect)
                };
                if var && !excluded(k, k, b"") {
                    out.push(Item {
                        kind: k,
                        key: Cow::Borrowed(b""),
                        value: Cow::Borrowed(&body[..inspect.min(body.len())]),
                        cache: Some((k as u8, 0)),
                    });
                }
            }
            VarKind::Duration => {
                let v = (self.start.elapsed().as_millis() as u64).to_string().into_bytes();
                out.push(Item {
                    kind: k,
                    key: Cow::Borrowed(b""),
                    value: Cow::Owned(v),
                    cache: None,
                });
            }
            k if k.is_collection() => push_coll(k, false, out),
            k => {
                if excluded(k, k, b"") {
                    // ctl:ruleRemoveTargetByTag etc. also removes scalar vars.
                } else if let Some(v) = self.scalar_slice(k) {
                    out.push(Item {
                        kind: k,
                        key: Cow::Borrowed(b""),
                        value: Cow::Borrowed(v),
                        cache: if k.is_request_data() { Some((k as u8, 0)) } else { None },
                    });
                }
            }
        }
        if spec.count {
            const SMALL_NUMS: [&[u8]; 17] = [
                b"0", b"1", b"2", b"3", b"4", b"5", b"6", b"7", b"8", b"9", b"10", b"11", b"12", b"13", b"14", b"15",
                b"16",
            ];
            let n = out.len() - start;
            out.truncate(start);
            let value = match SMALL_NUMS.get(n) {
                Some(&s) => Cow::Borrowed(s),
                None => Cow::Owned(n.to_string().into_bytes()),
            };
            out.push(Item {
                kind: k,
                key: Cow::Borrowed(b""),
                value,
                cache: None,
            });
        }
    }

    /// Expands a macro template.
    pub(crate) fn expand(&self, m: &Macro, meta: Option<&RuleMeta>, phase: u8) -> Vec<u8> {
        if let Some(l) = m.literal() {
            return l.to_vec();
        }
        let mut out = Vec::new();
        for p in &m.parts {
            match p {
                Part::Lit(l) => out.extend_from_slice(l),
                Part::Var { kind, key } => {
                    let v: Option<Vec<u8>> = match (kind, key) {
                        (VarKind::Tx, Some(key)) => self.tx.get(key).cloned(),
                        (k, Some(key)) if k.is_persistent() => {
                            self.pcolls.get(k).and_then(|(_, m)| m.get(key).cloned())
                        }
                        (VarKind::Rule, Some(key)) => meta.and_then(|m| rule_field(m, phase, key)),
                        (k, key) => {
                            let spec = VarSpec {
                                kind: *k,
                                sel: key.as_ref().map(|x| Selector::Key(x.clone())),
                                count: false,
                            };
                            let mut items = Vec::new();
                            let dummy = RuleMeta::default();
                            self.resolve(&spec, meta.unwrap_or(&dummy), phase, &|_, _, _| false, &mut items);
                            items.into_iter().next().map(|i| i.value.into_owned())
                        }
                    };
                    if let Some(v) = v {
                        out.extend_from_slice(&v);
                    }
                }
            }
        }
        out
    }
}

impl Transaction {
    fn is_removed(&self, meta: &RuleMeta) -> bool {
        self.removed.iter().any(|s| s.matches(meta))
    }

    /// Auto-initializes a persistent collection from its natural identity
    /// (IP = REMOTE_ADDR, RESOURCE = REQUEST_FILENAME, GLOBAL = the shared
    /// record, SESSION/USER = the id established by setsid/setuid or auth).
    /// A `setvar:ip.hits=+1` without a preceding `initcol` used to be a
    /// silently dead counter: the write vanished and the rate-limit rule
    /// behind it never fired. Now the counter counts.
    ///
    /// When no identity exists (SESSION/USER with no id, an empty key)
    /// there is no safe bucket to invent -- a shared one would let one
    /// client exhaust or read another's counter. The collection is then
    /// transient: this transaction's own view, never persisted (see
    /// [`Transaction::no_identity`]). It used to fail closed (400 in
    /// strict mode) on every request without a session, i.e. on every
    /// first visit, which bought nothing: a client can always present a
    /// fresh id. `CorusPersistNoIdentity Block` restores that behavior.
    fn ensure_pcoll(&mut self, coll: VarKind) -> bool {
        if self.data.pcolls.contains_key(&coll) {
            return true;
        }
        let key: Option<Vec<u8>> = match coll {
            VarKind::Ip => self.data.scalar_slice(VarKind::RemoteAddr).map(|v| v.to_vec()),
            VarKind::Session => self.data.scalar_slice(VarKind::SessionId).map(|v| v.to_vec()),
            VarKind::User => self
                .data
                .scalar_slice(VarKind::UserId)
                .or_else(|| self.data.scalar_slice(VarKind::RemoteUser))
                .map(|v| v.to_vec()),
            VarKind::Global => Some(b"global".to_vec()),
            VarKind::Resource => self
                .data
                .scalar_slice(VarKind::RequestFilename)
                .or_else(|| self.data.scalar_slice(VarKind::RequestUri))
                .map(|v| v.to_vec()),
            _ => None,
        };
        match key {
            Some(k) if !k.is_empty() && k.len() <= crate::persist::MAX_PERSIST_KEY => {
                let snap = self.waf.persist.load(coll, &k);
                self.data.pcolls.insert(coll, (k, snap));
                true
            }
            _ => self.no_identity(coll),
        }
    }

    /// A persistent collection without identity: anomaly, then either a
    /// transient collection (default; empty key = never persisted) or,
    /// under `CorusPersistNoIdentity Block`, fail-closed (inconclusive).
    fn no_identity(&mut self, coll: VarKind) -> bool {
        self.anomaly("persist_not_initialized");
        if self.waf.config.persist_no_identity_block {
            self.inconclusive.get_or_insert_with(|| {
                format!(
                    "{} collection used without initcol and no identity to auto-initialize from",
                    coll.name()
                )
            });
            return false;
        }
        self.data.pcolls.insert(coll, (Vec::new(), BTreeMap::new()));
        true
    }

    /// initcol / setsid / setuid. An empty key (`setsid:%{REQUEST_COOKIES.sid}`
    /// on a request without the cookie) used to open one record shared by
    /// every such client; it is a missing identity instead.
    fn init_pcoll(&mut self, coll: VarKind, k: Vec<u8>) {
        if k.is_empty() {
            self.data.pcolls.remove(&coll);
            self.no_identity(coll);
            return;
        }
        let snap = self.waf.persist.load(coll, &k);
        self.data.pcolls.insert(coll, (k, snap));
    }

    /// Auto-initializes every persistent collection a macro reads, so
    /// `%{IP.hits}` sees the same record a later `setvar:ip.hits` writes.
    fn ensure_macro_pcolls(&mut self, m: &Macro) {
        for p in &m.parts {
            if let Part::Var { kind, .. } = p {
                if kind.is_persistent() {
                    self.ensure_pcoll(*kind);
                }
            }
        }
    }

    /// Evaluates one link of a rule. Returns the matches (immutable phase).
    fn match_link(&mut self, rule: &Rule, starter: &RuleMeta, phase: u8) -> Vec<Match> {
        // Reading a persistent collection auto-initializes it (see
        // ensure_pcoll): a check-then-increment counter must see the
        // record previous transactions wrote, not an empty collection.
        for spec in &rule.target.specs {
            if spec.kind.is_persistent() {
                self.ensure_pcoll(spec.kind);
            }
        }
        match &rule.op.kind {
            OpKind::Str(_, arg) | OpKind::Num(_, arg) | OpKind::RxDyn(arg, _) => self.ensure_macro_pcolls(arg),
            _ => {}
        }
        let waf = &self.waf;
        let chain: &[Transform] = &waf.chains[rule.chain_id as usize];
        let growth = waf.config.transform_growth_limit;
        let removed_targets: Vec<(VarKind, Option<Selector>)> = if self.removed_targets.is_empty() {
            Vec::new()
        } else {
            self.removed_targets
                .iter()
                .filter(|(s, _, _)| s.matches(starter))
                .map(|(_, k, sel)| (*k, sel.clone()))
                .collect()
        };
        let excluded = |kind: VarKind, src: VarKind, key: &[u8]| {
            rule.target.is_excluded(kind, key)
                || rule.target.is_excluded(src, key)
                || removed_targets
                    .iter()
                    .any(|(k, s)| (*k == kind || *k == src) && s.as_ref().map_or(true, |s| s.matches(key)))
        };
        let data = &self.data;
        let tcache = &mut self.tcache;
        let tcache_bytes = &mut self.tcache_bytes;
        let pfcache = &mut self.pfcache;
        let pf_set = rule
            .pf_slot
            .zip(waf.pf_sets.get(rule.chain_id as usize).and_then(|s| s.as_ref()));
        let mut items = Vec::new();
        let cacheable = waf.chain_shared[rule.chain_id as usize];
        if rule.target.specs.is_empty() {
            items.push(Item {
                kind: VarKind::Tx,
                key: Cow::Borrowed(b""),
                value: Cow::Borrowed(b""),
                cache: None,
            });
        }
        for spec in &rule.target.specs {
            data.resolve(spec, starter, phase, &excluded, &mut items);
        }
        let expand = |m: &Macro| data.expand(m, Some(starter), phase);
        let mut matches: Vec<Match> = Vec::new();
        let mut checked = 0u32;
        // A macro operator argument re-expands per item; with a large
        // expansion the 32-item budget stride is far too coarse.
        let macro_arg = match &rule.op.kind {
            OpKind::Str(_, arg) | OpKind::Num(_, arg) | OpKind::RxDyn(arg, _) => !arg.is_literal(),
            _ => false,
        };
        'items: for it in items {
            checked += 1;
            if (macro_arg || it.value.len() > 8192 || checked % 32 == 0) && crate::budget::expired() {
                self.budget_hit = true;
                break;
            }
            if rule.multimatch && !chain.is_empty() {
                // Streaming: evaluate each intermediate value as it is
                // produced and drop it, instead of retaining every
                // candidate copy of a large value at once.
                let mut cur: Vec<u8> = it.value.to_vec();
                let mut evaluated = 0usize;
                let mut step = 0usize;
                loop {
                    evaluated = evaluated.saturating_add(cur.len());
                    if evaluated > MAX_MULTIMATCH_BYTES {
                        self.inconclusive
                            .get_or_insert_with(|| "multimatch candidate limit reached".into());
                        break 'items;
                    }
                    let (m, cap) = match rule.op.eval_checked(&cur, &expand, rule.capture) {
                        Ok(r) => r,
                        Err(Inconclusive::Timeout) => {
                            self.budget_hit = true;
                            break 'items;
                        }
                        Err(Inconclusive::DynamicRegex(e)) | Err(Inconclusive::Limit(e)) => {
                            self.inconclusive.get_or_insert(e);
                            (false, None)
                        }
                    };
                    if m {
                        if matches.len() >= MAX_MATCHES {
                            self.inconclusive.get_or_insert_with(|| "match limit reached".into());
                            break 'items;
                        }
                        matches.push(Match {
                            name: item_name(it.kind, &it.key),
                            value: cur.clone(),
                            capture: cap,
                        });
                    }
                    // advance to the next distinct intermediate value
                    let mut advanced = false;
                    while step < chain.len() {
                        let n = match chain[step].apply_checked_detailed(&cur) {
                            Ok(c) => c.into_owned(),
                            Err(crate::transforms::CheckedError::CapExceeded) => {
                                self.transform_cap_hit = true;
                                break 'items;
                            }
                            Err(crate::transforms::CheckedError::Timeout) => {
                                self.budget_hit = true;
                                break 'items;
                            }
                        };
                        step += 1;
                        if n != cur {
                            cur = n;
                            advanced = true;
                            break;
                        }
                        cur = n;
                    }
                    if !advanced {
                        break;
                    }
                }
                continue;
            }
            let transformed: Val<'_> = match (it.cache.filter(|_| cacheable), chain.is_empty()) {
                (_, true) => Val::B(it.value.as_ref()),
                (Some((tag, idx)), false) => {
                    let key = (tag, idx, rule.chain_id);
                    match tcache.get(&key) {
                        Some(Cached::Same) => Val::B(it.value.as_ref()),
                        Some(Cached::Changed(a)) => Val::A(a.clone()),
                        None => match crate::transforms::apply_chain_checked_detailed_with(chain, &it.value, growth) {
                            Ok(Cow::Borrowed(_)) => {
                                tcache.insert(key, Cached::Same);
                                Val::B(it.value.as_ref())
                            }
                            Ok(Cow::Owned(v)) => {
                                if *tcache_bytes + v.len() <= TCACHE_BUDGET {
                                    *tcache_bytes += v.len();
                                    let a: Arc<[u8]> = Arc::from(v);
                                    tcache.insert(key, Cached::Changed(a.clone()));
                                    Val::A(a)
                                } else {
                                    Val::O(v)
                                }
                            }
                            Err(crate::transforms::CheckedError::CapExceeded) => {
                                self.transform_cap_hit = true;
                                break;
                            }
                            Err(crate::transforms::CheckedError::Timeout) => {
                                self.budget_hit = true;
                                break;
                            }
                        },
                    }
                }
                (None, false) => match crate::transforms::apply_chain_checked_detailed_with(chain, &it.value, growth) {
                    Ok(Cow::Borrowed(_)) => Val::B(it.value.as_ref()),
                    Ok(Cow::Owned(v)) => Val::O(v),
                    Err(crate::transforms::CheckedError::CapExceeded) => {
                        self.transform_cap_hit = true;
                        break;
                    }
                    Err(crate::transforms::CheckedError::Timeout) => {
                        self.budget_hit = true;
                        break;
                    }
                },
            };
            // Shared literal scan of this value for every @rx/@pm literal
            // set of the chain, computed once per (value, chain) and
            // cached. A budget expiry during the scan is inconclusive,
            // exactly like one inside the operator: fail closed.
            let pf = match (pf_set, it.cache.filter(|_| cacheable)) {
                (Some((slot, set)), Some((tag, idx))) if transformed.as_slice().len() >= SHARED_SCAN_MIN => {
                    let key = (tag, idx, rule.chain_id);
                    let bits = match pfcache.get(&key) {
                        Some(b) => b.clone(),
                        None => match set.scan(transformed.as_slice()) {
                            Ok(b) => {
                                let b: Arc<[u64]> = Arc::from(b);
                                if pfcache.len() < PFCACHE_MAX_ENTRIES {
                                    pfcache.insert(key, b.clone());
                                }
                                b
                            }
                            Err(_) => {
                                self.budget_hit = true;
                                break;
                            }
                        },
                    };
                    Some(bits[slot as usize / 64] >> (slot % 64) & 1 == 1)
                }
                _ => None,
            };
            let (m, cap) = match rule
                .op
                .eval_checked_pf(transformed.as_slice(), &expand, rule.capture, pf)
            {
                Ok(r) => r,
                Err(Inconclusive::Timeout) => {
                    self.budget_hit = true;
                    break;
                }
                Err(Inconclusive::DynamicRegex(e)) | Err(Inconclusive::Limit(e)) => {
                    self.inconclusive.get_or_insert(e);
                    (false, None)
                }
            };
            if m {
                if matches.len() >= MAX_MATCHES {
                    self.inconclusive.get_or_insert_with(|| "match limit reached".into());
                    break;
                }
                matches.push(Match {
                    name: item_name(it.kind, &it.key),
                    value: transformed.as_slice().to_vec(),
                    capture: cap,
                });
            }
        }
        matches
    }

    /// Evaluates a rule and its chain. Returns all matches if the whole chain matched.
    fn eval_chain(&mut self, rule: &Rule, starter: &Rule, phase: u8, acc: &mut Vec<(Vec<u8>, Vec<u8>)>) -> bool {
        let matches = self.match_link(rule, &starter.meta, phase);
        // Mutable phase: MATCHED_VARS now describes this link.
        self.data.colls[VarKind::MatchedVars as usize].clear();
        if matches.is_empty() {
            return false;
        }
        // sanitize* takes effect as soon as its link matches (like the
        // non-disruptive actions below), even if a later chain link fails.
        self.collect_sanitize(&rule.sanitize);
        for m in matches {
            // Actions expand macros per match: without a check here a
            // rule matching thousands of items, each expanding a
            // multi-MiB macro, runs orders of magnitude past the budget
            // before run_phase ever looks at the deadline.
            if crate::budget::expired() {
                self.budget_hit = true;
                return false;
            }
            self.data.single[VarKind::MatchedVar as usize] = Some(Cow::Owned(m.value.clone()));
            self.data.single[VarKind::MatchedVarName as usize] = Some(Cow::Owned(m.name.clone()));
            self.data.colls[VarKind::MatchedVars as usize].push((m.name.clone(), m.value.clone()));
            if let Some(cap) = &m.capture {
                for i in 0..10usize {
                    let k = i.to_string().into_bytes();
                    match cap.get(i) {
                        Some(v) => {
                            self.data.tx.insert(k, v[..v.len().min(MAX_CAPTURE)].to_vec());
                        }
                        None => {
                            self.data.tx.remove(&k);
                        }
                    }
                }
            }
            acc.push((m.name, m.value));
            // Non-disruptive actions run once per match (ModSecurity semantics).
            for a in &rule.actions {
                self.run_action(a, &starter.meta, phase);
            }
        }
        match &rule.chain {
            Some(child) => self.eval_chain(child, starter, phase, acc),
            None => true,
        }
    }

    /// setvar on TX with bounds: a rule set that builds TX names from request
    /// data (`tx.header_name_%{tx.0}`) cannot grow TX without limit. Going over
    /// the bound reverts the write and fails closed at the end of the phase.
    fn tx_setvar(&mut self, name: &[u8], op: SetOp, v: &[u8]) {
        let before = self.data.tx.get(name).cloned();
        set_var(&mut self.data.tx, name, op, v);
        let size = |x: &Option<Vec<u8>>| x.as_ref().map_or(0, |x| name.len() + x.len());
        let after = self.data.tx.get(name).cloned();
        self.tx_bytes = (self.tx_bytes + size(&after)).saturating_sub(size(&before));
        if self.data.tx.len() > MAX_TX_KEYS || self.tx_bytes > MAX_TX_BYTES {
            match before.clone() {
                Some(b) => {
                    self.data.tx.insert(name.to_vec(), b);
                }
                None => {
                    self.data.tx.remove(name);
                }
            }
            self.tx_bytes = (self.tx_bytes + size(&before)).saturating_sub(size(&after));
            self.anomaly("tx_budget_exceeded");
            self.inconclusive
                .get_or_insert_with(|| "TX collection limit reached".into());
        }
    }

    fn run_action(&mut self, a: &NdAction, meta: &RuleMeta, phase: u8) {
        // Macros may read persistent collections; auto-initialize those
        // records before expanding so the read is not silently empty.
        match a {
            NdAction::SetVar { name, value, .. } => {
                self.ensure_macro_pcolls(name);
                self.ensure_macro_pcolls(value);
            }
            NdAction::ExpireVar { name, secs, .. } => {
                self.ensure_macro_pcolls(name);
                self.ensure_macro_pcolls(secs);
            }
            NdAction::DeprecateVar {
                name, amount, period, ..
            } => {
                self.ensure_macro_pcolls(name);
                self.ensure_macro_pcolls(amount);
                self.ensure_macro_pcolls(period);
            }
            NdAction::InitCol { key, .. } => self.ensure_macro_pcolls(key),
            NdAction::SetUid(m) | NdAction::SetSid(m) => self.ensure_macro_pcolls(m),
            NdAction::Ctl(_) => {}
        }
        match a {
            NdAction::SetVar { coll, name, op, value } => {
                let n = self.data.expand(name, Some(meta), phase).to_ascii_lowercase();
                let v = self.data.expand(value, Some(meta), phase);
                if *coll == VarKind::Tx {
                    self.tx_setvar(&n, *op, &v);
                } else if self.ensure_pcoll(*coll) {
                    let (key, local) = self.data.pcolls.get_mut(coll).expect("ensured above");
                    let (nv, rejected) = if key.is_empty() {
                        transient_update(local, &n, *op, &v)
                    } else {
                        self.waf.persist.update_checked(*coll, key, &n, *op, &v)
                    };
                    match nv {
                        Some(nv) => {
                            local.insert(n, nv);
                        }
                        None => {
                            local.remove(&n);
                        }
                    }
                    if let Some(reason) = rejected {
                        self.anomaly("persist_bound_rejected");
                        self.inconclusive.get_or_insert_with(|| reason.to_string());
                    }
                }
                // ensure_pcoll failure already recorded anomaly +
                // inconclusive (fail-closed at phase end).
            }
            NdAction::ExpireVar { coll, name, secs } => {
                let n = self.data.expand(name, Some(meta), phase).to_ascii_lowercase();
                let s = crate::operators::atoi(&self.data.expand(secs, Some(meta), phase)).max(0) as u64;
                if self.ensure_pcoll(*coll) {
                    let (key, local) = self.data.pcolls.get_mut(coll).expect("ensured above");
                    // A transient collection ends with the transaction:
                    // only an immediate expiry is observable.
                    if !key.is_empty() {
                        self.waf.persist.expire(*coll, key, &n, s);
                    }
                    if s == 0 {
                        local.remove(&n);
                    }
                }
            }
            NdAction::DeprecateVar {
                coll,
                name,
                amount,
                period,
            } => {
                let n = self.data.expand(name, Some(meta), phase).to_ascii_lowercase();
                let dec = std::str::from_utf8(&self.data.expand(amount, Some(meta), phase))
                    .ok()
                    .and_then(|s| s.trim().parse::<u64>().ok());
                let per = std::str::from_utf8(&self.data.expand(period, Some(meta), phase))
                    .ok()
                    .and_then(|s| s.trim().parse::<u64>().ok())
                    .filter(|p| *p >= 1);
                match (dec, per) {
                    (Some(dec), Some(per)) => {
                        if self.ensure_pcoll(*coll) {
                            let (key, local) = self.data.pcolls.get_mut(coll).expect("ensured above");
                            // No period elapses within one transaction:
                            // decay of a transient collection is a no-op.
                            if !key.is_empty() {
                                match self.waf.persist.deprecate(*coll, key, &n, dec, per) {
                                    Some(nv) => {
                                        local.insert(n, nv);
                                    }
                                    None => {
                                        local.remove(&n);
                                    }
                                }
                            }
                        }
                    }
                    _ => {
                        // A macro amount/period that does not expand to a
                        // valid schedule is inconclusive, never a silent
                        // no-op that turns a rate limit into a permanent ban.
                        self.anomaly("deprecatevar_bad_schedule");
                        self.inconclusive
                            .get_or_insert_with(|| "deprecatevar amount/period invalid".to_string());
                    }
                }
            }
            NdAction::InitCol { coll, key } => {
                let k = self.data.expand(key, Some(meta), phase);
                if k.len() > crate::persist::MAX_PERSIST_KEY {
                    self.anomaly("persist_key_too_large");
                    self.inconclusive
                        .get_or_insert_with(|| "persistent collection key too large".to_string());
                }
                self.init_pcoll(*coll, k);
            }
            NdAction::SetUid(m) => {
                let k = self.data.expand(m, Some(meta), phase);
                if k.len() > crate::persist::MAX_PERSIST_KEY {
                    self.anomaly("persist_key_too_large");
                    self.inconclusive
                        .get_or_insert_with(|| "persistent collection key too large".to_string());
                }
                self.data.single[VarKind::UserId as usize] = Some(Cow::Owned(k.clone()));
                self.init_pcoll(VarKind::User, k);
            }
            NdAction::SetSid(m) => {
                let k = self.data.expand(m, Some(meta), phase);
                if k.len() > crate::persist::MAX_PERSIST_KEY {
                    self.anomaly("persist_key_too_large");
                    self.inconclusive
                        .get_or_insert_with(|| "persistent collection key too large".to_string());
                }
                self.data.single[VarKind::SessionId as usize] = Some(Cow::Owned(k.clone()));
                self.init_pcoll(VarKind::Session, k);
            }
            NdAction::Ctl(c) => match c {
                Ctl::RuleEngine(m) => self.engine = *m,
                Ctl::RuleRemove(s) => self.removed.push(s.clone()),
                Ctl::RuleRemoveTarget(s, k, sel) => self.removed_targets.push((s.clone(), *k, sel.clone())),
                Ctl::RequestBodyAccess(b) => self.req_body_access = *b,
                Ctl::RequestBodyLimit(n) => self.req_body_limit = *n,
                Ctl::RequestBodyProcessor(p) => self.forced_processor = Some(p.clone()),
                Ctl::ForceRequestBodyVariable(b) => self.force_body_var = *b,
                Ctl::ResponseBodyAccess(b) => self.resp_body_access = *b,
                Ctl::ResponseBodyLimit(n) => self.resp_body_limit = *n,
                Ctl::AuditEngine(m) => self.audit_engine = *m,
                Ctl::AuditLogParts(p) => {
                    if let Some(add) = p.strip_prefix('+') {
                        let s = self
                            .audit_parts
                            .get_or_insert_with(|| self.waf.config.audit_parts.clone());
                        for ch in add.chars() {
                            if !s.contains(ch) {
                                s.push(ch);
                            }
                        }
                    } else if let Some(del) = p.strip_prefix('-') {
                        let s = self
                            .audit_parts
                            .get_or_insert_with(|| self.waf.config.audit_parts.clone());
                        s.retain(|ch| !del.contains(ch));
                    } else {
                        self.audit_parts = Some(p.clone());
                    }
                }
                Ctl::Ignored => {}
            },
        }
    }

    /// Runs all rules of a phase. Returns an interruption if one occurred.
    pub(crate) fn run_phase(&mut self, phase: u8) -> Option<Interruption> {
        if self.engine == crate::rule::EngineMode::Off {
            return None;
        }
        match self.allow {
            Some(AllowScope::All) if phase < 5 => {
                // allow bypasses rules, never the CPU budget: body parsing
                // after an allow still has to finish inside it. It also
                // never bypasses inconclusive evaluation: work that could
                // not be decided exactly fails closed even here.
                if self.transform_cap_hit {
                    return self.transform_cap_exceeded();
                }
                if self.budget_hit || crate::budget::expired() {
                    return self.budget_exhausted();
                }
                return self.resolve_inconclusive();
            }
            Some(AllowScope::Request) if phase <= 2 => {
                if self.transform_cap_hit {
                    return self.transform_cap_exceeded();
                }
                if self.budget_hit || crate::budget::expired() {
                    return self.budget_exhausted();
                }
                return self.resolve_inconclusive();
            }
            _ => {}
        }
        // Phase 5 is logging: an earlier budget hit must not deny (the
        // response is already gone) nor skip logging rules outright --
        // they run under the phase-5 deadline installed by
        // process_logging, and expiry there only stops logging.
        if self.transform_cap_hit && phase < 5 {
            return self.transform_cap_exceeded();
        }
        if self.budget_hit && phase < 5 {
            return self.budget_exhausted();
        }
        if self.waf.phases[phase as usize].is_empty() {
            if phase == 5 {
                if self.transform_cap_hit {
                    self.transform_cap_hit = false;
                    self.anomaly("transform_expansion_limit");
                }
                if self.inconclusive.take().is_some() {
                    self.anomaly("evaluation_inconclusive");
                }
                return None;
            }
            if self.transform_cap_hit {
                return self.transform_cap_exceeded();
            }
            if crate::budget::expired() {
                return self.budget_exhausted();
            }
            return self.resolve_inconclusive();
        }
        let waf = self.waf.clone();
        let mut skip = 0u32;
        let mut skip_after: Option<String> = None;
        for rule in &waf.phases[phase as usize] {
            if crate::budget::expired() {
                if phase == 5 {
                    self.budget_hit = false;
                    self.anomaly("time_budget_exhausted");
                    return None;
                }
                return self.budget_exhausted();
            }
            if let Some(target) = &skip_after {
                if rule.marker.as_deref() == Some(target.as_str())
                    || (rule.marker.is_none() && rule.meta.id.to_string() == *target)
                {
                    skip_after = None;
                }
                continue;
            }
            if rule.marker.is_some() {
                continue;
            }
            if skip > 0 {
                skip -= 1;
                continue;
            }
            if self.is_removed(&rule.meta) {
                continue;
            }
            let mut acc = Vec::new();
            let hit = self.eval_chain(rule, rule, phase, &mut acc);
            if self.transform_cap_hit {
                if phase == 5 {
                    if hit {
                        self.record_match(rule, phase, acc);
                    }
                    self.transform_cap_hit = false;
                    self.anomaly("transform_expansion_limit");
                    return None;
                }
                return self.transform_cap_exceeded();
            }
            if self.budget_hit || (hit && crate::budget::expired()) {
                if phase == 5 {
                    if hit {
                        self.record_match(rule, phase, acc);
                    }
                    self.budget_hit = false;
                    self.anomaly("time_budget_exhausted");
                    return None;
                }
                return self.budget_exhausted();
            }
            if !hit {
                continue;
            }
            self.record_match(rule, phase, acc);
            match &rule.flow {
                Some(Flow::Skip(n)) => skip = *n,
                Some(Flow::SkipAfter(m)) => skip_after = Some(m.clone()),
                None => {}
            }
            let defaults = &waf.config.defaults[phase as usize];
            let d = match &rule.disruptive {
                None | Some(Disruptive::Block) => defaults.disruptive.clone(),
                Some(d) => d.clone(),
            };
            let status = rule.status.unwrap_or(403);
            let it = match d {
                Disruptive::Pass => None,
                Disruptive::Allow(scope) => {
                    if self.engine == crate::rule::EngineMode::On {
                        if scope != AllowScope::Phase {
                            self.allow = Some(scope);
                        }
                        // allow bypasses rules, not the CPU budget: an
                        // expired deadline still fails closed.
                        if phase < 5 && self.transform_cap_hit {
                            return self.transform_cap_exceeded();
                        }
                        if phase < 5 && crate::budget::expired() {
                            return self.budget_exhausted();
                        }
                        // allow also never swallows inconclusive
                        // evaluation from an earlier rule in this phase:
                        // resolve it (fail-closed in strict mode, anomaly
                        // recorded otherwise) before honouring the allow.
                        // Returning early with the flag still set let
                        // allow / allow:request skip every later phase
                        // that would have resolved it.
                        if phase < 5 {
                            if let Some(it) = self.resolve_inconclusive() {
                                return Some(it);
                            }
                        }
                        return None;
                    }
                    // DetectionOnly: allow must not stop the phase --
                    // later rules still evaluate and log, and an
                    // inconclusive flag is recorded at phase end.
                    None
                }
                Disruptive::Deny | Disruptive::Block => Some(Interruption {
                    rule_id: rule.meta.id,
                    action: "deny",
                    status,
                    data: String::new(),
                }),
                Disruptive::Drop => Some(Interruption {
                    rule_id: rule.meta.id,
                    action: "drop",
                    status,
                    data: String::new(),
                }),
                Disruptive::Redirect(url) => Some(Interruption {
                    rule_id: rule.meta.id,
                    action: "redirect",
                    status: rule.status.filter(|s| (300..400).contains(s)).unwrap_or(302),
                    data: safe_location(&self.data.expand(&url, Some(&rule.meta), phase)),
                }),
            };
            if let Some(it) = it {
                if let Some(last) = self.matched_rules.last_mut() {
                    last.disruptive = true;
                }
                if self.engine == crate::rule::EngineMode::On {
                    self.interruption = Some(it.clone());
                    return Some(it);
                }
            }
        }
        // End of phase: work that finished after the deadline without an
        // operator noticing (transforms, actions, detectors) still fails
        // closed instead of passing silently.
        if self.transform_cap_hit && phase < 5 {
            return self.transform_cap_exceeded();
        }
        if crate::budget::expired() && (phase < 5 || !waf.phases[phase as usize].is_empty()) {
            if phase == 5 {
                self.budget_hit = false;
                self.anomaly("time_budget_exhausted");
                return None;
            }
            return self.budget_exhausted();
        }
        if phase == 5 {
            if self.transform_cap_hit {
                self.transform_cap_hit = false;
                self.anomaly("transform_expansion_limit");
            }
            // Logging-phase inconclusive cannot deny; record and move on
            // so the audit write still happens.
            if self.inconclusive.take().is_some() {
                self.anomaly("evaluation_inconclusive");
            }
            return None;
        }
        if self.transform_cap_hit {
            return self.transform_cap_exceeded();
        }
        if self.budget_hit || crate::budget::expired() {
            return self.budget_exhausted();
        }
        // Some operator could not decide exactly (e.g. an invalid pattern built
        // from request data): fail closed instead of treating it as no-match.
        self.resolve_inconclusive()
    }

    fn record_match(&mut self, rule: &Rule, phase: u8, acc: Vec<(Vec<u8>, Vec<u8>)>) {
        if let Some(m) = &rule.meta.msg {
            self.ensure_macro_pcolls(m);
        }
        if let Some(m) = &rule.meta.logdata {
            self.ensure_macro_pcolls(m);
        }
        let meta = &rule.meta;
        if let Some(s) = meta.severity {
            let cur = self.data.single[VarKind::HighestSeverity as usize]
                .as_deref()
                .map(crate::operators::atoi)
                .unwrap_or(255);
            if (s as i64) < cur {
                self.data.single[VarKind::HighestSeverity as usize] = Some(Cow::Owned(s.to_string().into_bytes()));
            }
        }
        if !rule.log && !rule.auditlog {
            return;
        }
        let msg = truncate(
            meta.msg
                .as_ref()
                .map(|m| String::from_utf8_lossy(&self.data.expand(m, Some(meta), phase)).into_owned())
                .unwrap_or_default(),
            1024,
        );
        let logdata = meta
            .logdata
            .as_ref()
            .map(|m| String::from_utf8_lossy(&self.data.expand(m, Some(meta), phase)).into_owned())
            .unwrap_or_default();
        self.matched_rules.push(MatchedRule {
            id: meta.id,
            phase,
            msg,
            logdata: truncate(logdata, 512),
            severity: meta.severity,
            tags: meta.tags.clone(),
            matched: acc
                .into_iter()
                .take(16)
                .map(|(n, v)| {
                    (
                        String::from_utf8_lossy(&n).into_owned(),
                        v.into_iter().take(256).collect(),
                    )
                })
                .collect(),
            disruptive: false,
            file: meta.file.clone(),
            line: meta.line,
            log: rule.log,
        });
    }
}

/// A redirect target built from macros may carry request data: it becomes a
/// `Location` header in every connector, so control bytes, spaces and
/// non-ASCII are percent-encoded (no header injection / response splitting).
pub(crate) fn safe_location(raw: &[u8]) -> String {
    let mut out = String::with_capacity(raw.len());
    for &b in raw {
        if b <= 0x20 || b >= 0x7f || b == b'"' || b == b'<' || b == b'>' || b == b'\\' {
            out.push_str(&format!("%{b:02X}"));
        } else {
            out.push(b as char);
        }
    }
    out
}

fn truncate(mut s: String, n: usize) -> String {
    if s.len() > n {
        let mut cut = n;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
    }
    s
}

pub(crate) fn set_var(map: &mut BTreeMap<Vec<u8>, Vec<u8>>, name: &[u8], op: SetOp, v: &[u8]) {
    match op {
        SetOp::Delete => {
            map.remove(name);
        }
        SetOp::Set => {
            map.insert(name.to_vec(), v.to_vec());
        }
        SetOp::Add | SetOp::Sub => {
            let a = map.get(name).map(|x| crate::operators::atoi(x)).unwrap_or(0);
            let b = crate::operators::atoi(v);
            let r = if op == SetOp::Add {
                a.saturating_add(b)
            } else {
                a.saturating_sub(b)
            };
            map.insert(name.to_vec(), r.to_string().into_bytes());
        }
    }
}

/// `setvar` on a transient collection (no identity, see
/// [`Transaction::no_identity`]): the persistent-collection semantics and
/// bounds of [`crate::persist::PersistStore::update_checked`], applied to
/// this transaction's view only.
fn transient_update(
    local: &mut BTreeMap<Vec<u8>, Vec<u8>>,
    var: &[u8],
    op: SetOp,
    value: &[u8],
) -> (Option<Vec<u8>>, Option<&'static str>) {
    use crate::persist::{MAX_PERSIST_RECORD_BYTES, MAX_PERSIST_VALUE, MAX_PERSIST_VARS, MAX_PERSIST_VAR_NAME};
    if var.len() > MAX_PERSIST_VAR_NAME {
        return (None, Some("persistent variable name too large"));
    }
    if matches!(var, b"is_new" | b"timeout" | b"key" | b"create_time") && op != SetOp::Delete {
        return (None, Some("persistent variable name is reserved"));
    }
    let cur = local.get(var).cloned();
    let new = match op {
        SetOp::Delete => return (None, None),
        SetOp::Set => value.to_vec(),
        SetOp::Add | SetOp::Sub => {
            let a = cur.as_deref().map(crate::operators::atoi).unwrap_or(0);
            let b = crate::operators::atoi(value);
            (if op == SetOp::Add {
                a.saturating_add(b)
            } else {
                a.saturating_sub(b)
            })
            .to_string()
            .into_bytes()
        }
    };
    let bytes: usize = local.iter().map(|(k, v)| k.len() + v.len()).sum();
    let old_bytes = cur.as_ref().map_or(0, |v| var.len() + v.len());
    if new.len() > MAX_PERSIST_VALUE
        || (cur.is_none() && local.len() >= MAX_PERSIST_VARS)
        || bytes - old_bytes + var.len() + new.len() > MAX_PERSIST_RECORD_BYTES
    {
        return (cur, Some("persistent record bound exceeded"));
    }
    (Some(new), None)
}
