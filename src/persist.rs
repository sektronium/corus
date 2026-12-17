//! Persistent collections (IP, SESSION, USER, GLOBAL, RESOURCE).
//! In-memory, sharded, with per-variable expiry and hard
//! bounds on records, variables per record, key/name/value sizes and bytes
//! per record, enforced on *every* path (`load`, `update`, `expire`) so an
//! attacker rotating keys or inflating values cannot exhaust memory.
//! Updates such as `setvar:ip.hits=+1` are atomic.
//!
//! Bounds (writes past a bound are rejected, never truncated; a rejected
//! write to an existing variable keeps its old value):
//! - records: `max_records` total across shards (clamped to 1..=1_000_000)
//! - key <= 1024 bytes, variable name <= 256 bytes, value <= 8192 bytes
//! - <= 256 variables and <= 64 KiB of name+value bytes per record
//! - record TTL and per-variable expiry clamped to 1s..=1 year; all
//!   `Instant` arithmetic is checked, so a giant `expirevar` cannot panic.

use crate::rule::SetOp;
use crate::variables::VarKind;
use std::collections::{BTreeMap, HashMap};
use std::hash::{BuildHasher, Hash, Hasher};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const MAX_PERSIST_KEY: usize = 1024;
pub const MAX_PERSIST_VAR_NAME: usize = 256;
pub const MAX_PERSIST_VALUE: usize = 8192;
pub const MAX_PERSIST_VARS: usize = 256;
pub const MAX_PERSIST_RECORD_BYTES: usize = 64 * 1024;
pub const MAX_PERSIST_RECORDS: usize = 1_000_000;
pub const MAX_PERSIST_TTL_SECS: u64 = 31_536_000; // 1 year

type Vars = BTreeMap<Vec<u8>, (Vec<u8>, Option<Instant>)>;

struct Record {
    vars: Vars,
    last: Instant,
    /// deprecatevar schedule per variable: (amount, period_secs, anchor
    /// of the last applied decay). Applied by `prune`, so a counter
    /// decays on load/update even if the action is not re-issued.
    deprecate_anchors: BTreeMap<Vec<u8>, (u64, u64, Instant)>,
}

impl Record {
    fn fresh(key: &[u8], now: Instant) -> Record {
        let mut vars = Vars::new();
        vars.insert(b"create_time".to_vec(), (now_epoch().to_string().into_bytes(), None));
        vars.insert(b"key".to_vec(), (key.to_vec(), None));
        Record {
            vars,
            last: now,
            deprecate_anchors: BTreeMap::new(),
        }
    }
    fn bytes(&self) -> usize {
        self.vars.iter().map(|(k, (v, _))| k.len() + v.len()).sum()
    }
    /// Drops expired variables and applies `deprecatevar` decay for
    /// every whole period elapsed since the schedule was last applied
    /// (floored at removal, as the live counter semantics had it).
    fn prune(&mut self, now: Instant) {
        self.vars.retain(|_, (_, exp)| exp.map_or(true, |e| e > now));
        let mut dead = Vec::new();
        for (var, (amount, period, anchor)) in self.deprecate_anchors.iter_mut() {
            if *period == 0 {
                continue;
            }
            let periods = now.duration_since(*anchor).as_secs() / *period;
            if periods == 0 {
                continue;
            }
            let advance = Duration::from_secs(periods.saturating_mul(*period));
            *anchor = anchor.checked_add(advance).unwrap_or(now);
            let Some((v, exp)) = self.vars.get(var).map(|(v, e)| (v.clone(), *e)) else {
                dead.push(var.clone());
                continue;
            };
            let cur = crate::operators::atoi(&v);
            let decay = amount.saturating_mul(periods).min(i64::MAX as u64) as i64;
            let next = cur.saturating_sub(decay);
            if next <= 0 {
                self.vars.remove(var);
                dead.push(var.clone());
            } else {
                self.vars.insert(var.clone(), (next.to_string().into_bytes(), exp));
            }
        }
        for var in dead {
            self.deprecate_anchors.remove(&var);
        }
    }
}

type Shard = Mutex<HashMap<(VarKind, Vec<u8>), Record>>;

pub struct PersistStore {
    hasher: std::collections::hash_map::RandomState,
    shards: Vec<Shard>,
    max_per_shard: usize,
    ttl: Duration,
}

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl PersistStore {
    pub fn new(max_records: usize, ttl_secs: u64) -> PersistStore {
        // Clamp instead of trusting the caller: 0 must not mean "unbounded"
        // and an absurd cap must not defeat the memory bound. Per-shard caps
        // sum to <= max_records, so the total is a real ceiling.
        let max_records = max_records.clamp(1, MAX_PERSIST_RECORDS);
        let n = 16usize.min(max_records);
        PersistStore {
            hasher: std::collections::hash_map::RandomState::new(),
            shards: (0..n).map(|_| Mutex::new(HashMap::new())).collect(),
            max_per_shard: (max_records / n).max(1),
            ttl: Duration::from_secs(ttl_secs.clamp(1, MAX_PERSIST_TTL_SECS)),
        }
    }

    fn shard(&self, coll: VarKind, key: &[u8]) -> &Shard {
        // Randomly keyed per store: an attacker cannot aim many keys at one
        // shard to evict other clients' counters (rate-limit flushing).
        let mut h = self.hasher.build_hasher();
        coll.hash(&mut h);
        key.hash(&mut h);
        &self.shards[(h.finish() as usize) % self.shards.len()]
    }

    /// Makes room for one new record: expired records first, then the
    /// oldest eighth (amortized, so churn does not sort on every insert).
    fn evict(&self, map: &mut HashMap<(VarKind, Vec<u8>), Record>, now: Instant) {
        let ttl = self.ttl;
        map.retain(|_, r| now.duration_since(r.last) < ttl);
        if map.len() >= self.max_per_shard {
            let mut ages: Vec<(Instant, (VarKind, Vec<u8>))> = map.iter().map(|(k, r)| (r.last, k.clone())).collect();
            ages.sort_by_key(|(t, _)| *t);
            let drop_n = (self.max_per_shard / 8 + 1).max(map.len() + 1 - self.max_per_shard);
            for (_, k) in ages.into_iter().take(drop_n) {
                map.remove(&k);
            }
        }
    }

    /// Returns the live record for (coll, key), creating it (with eviction)
    /// or resetting it when its TTL has passed. `None` for an oversize key.
    /// The bool says whether the record is newly created/reset.
    fn ensure<'m>(
        &self,
        map: &'m mut HashMap<(VarKind, Vec<u8>), Record>,
        coll: VarKind,
        key: &[u8],
        now: Instant,
    ) -> Option<(&'m mut Record, bool)> {
        if key.len() > MAX_PERSIST_KEY {
            return None;
        }
        let k = (coll, key.to_vec());
        let stale = match map.get(&k) {
            Some(r) => now.duration_since(r.last) >= self.ttl,
            None => false,
        };
        if stale {
            map.remove(&k);
        }
        if !map.contains_key(&k) {
            if map.len() >= self.max_per_shard {
                self.evict(map, now);
            }
            map.insert(k.clone(), Record::fresh(key, now));
            return map.get_mut(&k).map(|r| (r, true));
        }
        map.get_mut(&k).map(|r| (r, false))
    }

    /// Loads (creating if needed) a record and returns a snapshot of its live variables.
    /// An oversize key yields an empty snapshot and stores nothing.
    pub fn load(&self, coll: VarKind, key: &[u8]) -> BTreeMap<Vec<u8>, Vec<u8>> {
        let mut map = self.shard(coll, key).lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let Some((r, is_new)) = self.ensure(&mut map, coll, key, now) else {
            return BTreeMap::new();
        };
        r.last = now;
        r.prune(now);
        let mut out: BTreeMap<Vec<u8>, Vec<u8>> = r.vars.iter().map(|(k, (v, _))| (k.clone(), v.clone())).collect();
        out.insert(b"is_new".to_vec(), if is_new { b"1".to_vec() } else { b"0".to_vec() });
        out.insert(b"timeout".to_vec(), self.ttl.as_secs().to_string().into_bytes());
        out
    }

    /// Atomically applies a setvar operation and returns the resulting value.
    /// `None` means the variable is absent afterwards (deleted, or a rejected
    /// write to a new variable); a rejected write to an existing variable
    /// returns its old value so callers' snapshots stay consistent.
    pub fn update(&self, coll: VarKind, key: &[u8], var: &[u8], op: SetOp, value: &[u8]) -> Option<Vec<u8>> {
        self.update_checked(coll, key, var, op, value).0
    }

    /// Like [`PersistStore::update`], but a write rejected by a bound
    /// (oversize key/name/value, record full, reserved name) is reported
    /// instead of vanishing: a rate-limit counter that silently stops
    /// counting is a bypass, so callers fail closed on `Err`.
    pub fn update_checked(
        &self,
        coll: VarKind,
        key: &[u8],
        var: &[u8],
        op: SetOp,
        value: &[u8],
    ) -> (Option<Vec<u8>>, Option<&'static str>) {
        if var.len() > MAX_PERSIST_VAR_NAME {
            return (None, Some("persistent variable name too large"));
        }
        if matches!(var, b"is_new" | b"timeout" | b"key" | b"create_time") && op != SetOp::Delete {
            return (None, Some("persistent variable name is reserved"));
        }
        let mut map = self.shard(coll, key).lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        // Delete never creates a record.
        if op == SetOp::Delete {
            if key.len() <= MAX_PERSIST_KEY {
                if let Some(r) = map.get_mut(&(coll, key.to_vec())) {
                    if now.duration_since(r.last) >= self.ttl {
                        map.remove(&(coll, key.to_vec()));
                    } else {
                        r.prune(now);
                        r.vars.remove(var);
                        r.last = now;
                    }
                }
            }
            return (None, None);
        }
        let Some((r, _is_new)) = self.ensure(&mut map, coll, key, now) else {
            return (None, Some("persistent collection key too large"));
        };
        r.prune(now);
        // An expired variable is gone: its stale expiry must neither kill a
        // fresh write nor be carried over to it.
        let cur = r.vars.get(var).map(|(v, e)| (v.clone(), *e));
        let new = match op {
            SetOp::Delete => return (None, None),
            SetOp::Set => value.to_vec(),
            SetOp::Add | SetOp::Sub => {
                let a = cur.as_ref().map(|(v, _)| crate::operators::atoi(v)).unwrap_or(0);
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
        let old_bytes = cur.as_ref().map_or(0, |(v, _)| var.len() + v.len());
        let over = new.len() > MAX_PERSIST_VALUE
            || (cur.is_none() && r.vars.len() >= MAX_PERSIST_VARS)
            || r.bytes() - old_bytes + var.len() + new.len() > MAX_PERSIST_RECORD_BYTES;
        if over {
            return (cur.map(|(v, _)| v), Some("persistent record bound exceeded"));
        }
        // A fresh write keeps a still-live expiry (expirevar semantics);
        // prune() above already removed expired entries, so any expiry
        // carried here is in the future.
        let exp = cur.and_then(|(_, e)| e);
        r.vars.insert(var.to_vec(), (new.clone(), exp));
        r.last = now;
        (Some(new), None)
    }

    /// deprecatevar: subtract `decrement` per elapsed `period_secs`
    /// since the last anchor for this variable (floor 0, removed at 0).
    /// Returns the resulting value, or None if absent/removed.
    pub fn deprecate(
        &self,
        coll: VarKind,
        key: &[u8],
        var: &[u8],
        decrement: u64,
        period_secs: u64,
    ) -> Option<Vec<u8>> {
        self.deprecate_at(coll, key, var, decrement, period_secs, Instant::now())
    }

    pub(crate) fn deprecate_at(
        &self,
        coll: VarKind,
        key: &[u8],
        var: &[u8],
        decrement: u64,
        period_secs: u64,
        now: Instant,
    ) -> Option<Vec<u8>> {
        if key.len() > MAX_PERSIST_KEY || var.len() > MAX_PERSIST_VAR_NAME || period_secs == 0 {
            return None;
        }
        let mut map = self.shard(coll, key).lock().unwrap_or_else(|e| e.into_inner());
        let k = (coll, key.to_vec());
        let r = map.get_mut(&k)?;
        if now.duration_since(r.last) >= self.ttl {
            map.remove(&k);
            return None;
        }
        // Decay under the previously armed schedule first, then arm (or
        // re-arm) this one. Re-arming with the same schedule keeps the
        // original phase: ModSecurity recipes re-issue deprecatevar on
        // every request, and resetting the clock each time would never
        // decay under steady traffic.
        r.prune(now);
        let value = r.vars.get(var).map(|(v, _)| v.clone())?;
        match r.deprecate_anchors.get(var) {
            Some((a, p, _)) if *a == decrement && *p == period_secs => {}
            _ => {
                r.deprecate_anchors.insert(var.to_vec(), (decrement, period_secs, now));
            }
        }
        r.last = now;
        Some(value)
    }

    pub fn expire(&self, coll: VarKind, key: &[u8], var: &[u8], secs: u64) {
        if key.len() > MAX_PERSIST_KEY || var.len() > MAX_PERSIST_VAR_NAME {
            return;
        }
        let mut map = self.shard(coll, key).lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let k = (coll, key.to_vec());
        let Some(r) = map.get_mut(&k) else { return };
        if now.duration_since(r.last) >= self.ttl {
            map.remove(&k);
            return;
        }
        r.prune(now);
        if secs == 0 {
            r.vars.remove(var);
            return;
        }
        // Clamp + checked arithmetic: `Instant + Duration::from_secs(u64::MAX)`
        // panics, and a contained panic in fail-open mode is a bypass.
        let secs = secs.min(MAX_PERSIST_TTL_SECS);
        if let Some(v) = r.vars.get_mut(var) {
            v.1 = now
                .checked_add(Duration::from_secs(secs))
                .or_else(|| now.checked_add(self.ttl));
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.lock().unwrap_or_else(|e| e.into_inner()).len())
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn counters_and_bounds() {
        let s = PersistStore::new(64, 60);
        assert_eq!(
            s.load(VarKind::Ip, b"1.2.3.4")
                .get(&b"is_new"[..])
                .map(|v| v.as_slice()),
            Some(&b"1"[..])
        );
        for _ in 0..5 {
            s.update(VarKind::Ip, b"1.2.3.4", b"hits", SetOp::Add, b"1");
        }
        assert_eq!(
            s.load(VarKind::Ip, b"1.2.3.4").get(&b"hits"[..]).map(|v| v.as_slice()),
            Some(&b"5"[..])
        );
        for i in 0..10_000 {
            s.load(VarKind::Ip, format!("10.0.{}.{}", i / 256, i % 256).as_bytes());
        }
        assert!(s.len() <= 64, "{}", s.len());
    }
    #[test]
    fn deprecate_decays_by_elapsed_periods() {
        let s = PersistStore::new(64, 3600);
        s.load(VarKind::Ip, b"1.2.3.4");
        s.update(VarKind::Ip, b"1.2.3.4", b"c", SetOp::Set, b"10");
        let t0 = Instant::now();
        // first call anchors, no decay yet
        assert_eq!(
            s.deprecate_at(VarKind::Ip, b"1.2.3.4", b"c", 1, 1, t0).as_deref(),
            Some(&b"10"[..])
        );
        assert_eq!(
            s.deprecate_at(VarKind::Ip, b"1.2.3.4", b"c", 1, 1, t0 + Duration::from_millis(3500))
                .as_deref(),
            Some(&b"7"[..])
        );
        // anchor advanced by whole periods only: +600ms more crosses one
        assert_eq!(
            s.deprecate_at(VarKind::Ip, b"1.2.3.4", b"c", 1, 1, t0 + Duration::from_millis(4100))
                .as_deref(),
            Some(&b"6"[..])
        );
        assert_eq!(
            s.deprecate_at(VarKind::Ip, b"1.2.3.4", b"c", 2, 1, t0 + Duration::from_secs(30)),
            None
        );
        // reserved names and oversize are reported, not silent
        assert!(s
            .update_checked(VarKind::Ip, b"1.2.3.4", b"is_new", SetOp::Set, b"0")
            .1
            .is_some());
        assert!(s
            .update_checked(VarKind::Ip, &[b'k'; 2000], b"c", SetOp::Add, b"1")
            .1
            .is_some());
    }
}
