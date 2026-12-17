//! Lazy DFA for is-match queries (the hot path of a WAF). States are built on
//! demand from NFA state sets and cached in a bounded table. When the table is
//! full it is flushed; if that happens repeatedly the caller falls back to the
//! Pike VM. Either way the work per input byte is bounded: no ReDoS is possible.

use super::compile::{Inst, Program};
use super::hir::{is_word, Look};
use super::pikevm::SparseSet;
use crate::budget::{Ticker, Timeout};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

/// Bytes held by all lazy-DFA caches of the process (every regex, every thread).
static GLOBAL_BYTES: AtomicUsize = AtomicUsize::new(0);
/// Process-wide ceiling for DFA cache memory (CorusDfaMemoryLimit).
static GLOBAL_CAP: AtomicUsize = AtomicUsize::new(256 << 20);

/// Sets the process-wide DFA cache ceiling in bytes.
pub fn set_global_cap(bytes: usize) {
    GLOBAL_CAP.store(bytes.max(1 << 20), Ordering::Relaxed);
}

/// Bytes currently held by DFA caches (for tests and metrics).
pub fn global_bytes() -> usize {
    GLOBAL_BYTES.load(Ordering::Relaxed)
}

/// Reserves `bytes` from the same process-wide ceiling (the shared
/// bit-parallel table is charged here too); false when it would exceed.
pub(crate) fn try_reserve(bytes: usize) -> bool {
    let before = GLOBAL_BYTES.fetch_add(bytes, Ordering::Relaxed);
    if before + bytes > GLOBAL_CAP.load(Ordering::Relaxed) {
        GLOBAL_BYTES.fetch_sub(bytes, Ordering::Relaxed);
        return false;
    }
    true
}

/// Returns memory obtained with [`try_reserve`].
pub(crate) fn release(bytes: usize) {
    GLOBAL_BYTES.fetch_sub(bytes, Ordering::Relaxed);
}

const UNKNOWN: u32 = u32::MAX;
const MATCH: u32 = u32::MAX - 1;
const DEAD: u32 = u32::MAX - 2;
const F_START: u32 = 1;
const F_WORD: u32 = 2;
const F_NL: u32 = 4;

pub struct DfaCache {
    /// Exact accounting of what this cache holds (keys, transitions, maps).
    bytes: usize,
    budget: usize,
    /// State key: word 0 = context flags, words 1.. = bitset of seed pcs.
    /// Bitset encoding is a bijection with the sorted pc set, so state
    /// identity (and therefore every verdict) is unchanged; for large
    /// expanded programs it is ~15x smaller than a Vec<u32> of pcs
    /// (20,203 insts: 2.5 KiB vs ~38 KiB at ~9.5k active pcs), which keeps
    /// the working set inside the budget instead of flushing every call.
    keys: Vec<Arc<[u64]>>,
    map: HashMap<Arc<[u64]>, u32>,
    trans: Vec<u32>,
    /// Cached EOI match verdict per state: 0 = unknown, 1 = false, 2 = true.
    eoi: Vec<u8>,
    /// Cached initial state id (cleared on cache flush).
    start: Option<u32>,
    stride: usize,
    words: usize,
    max_states: usize,
    seen: SparseSet,
    stack: Vec<u32>,
    consuming: Vec<u32>,
    scratch: Vec<u64>,
}

#[inline]
fn look_ctx(look: Look, flags: u32, next: Option<u8>) -> bool {
    let at_start = flags & F_START != 0;
    let prev_word = flags & F_WORD != 0;
    let prev_nl = flags & F_NL != 0;
    let next_word = next.is_some_and(is_word);
    match look {
        Look::StartText => at_start,
        Look::EndText => next.is_none(),
        Look::StartLine => at_start || prev_nl,
        Look::EndLine => next.is_none() || next == Some(b'\n'),
        Look::WordB => prev_word != next_word,
        Look::NotWordB => prev_word == next_word,
    }
}

impl DfaCache {
    pub fn new(prog: &Program, budget_bytes: usize) -> Self {
        let stride = prog.classes.n;
        let words = prog.insts.len().div_ceil(64);
        let per_state = stride * 4 + 97 + (words + 1) * 8;
        DfaCache {
            bytes: 0,
            budget: budget_bytes.max(4096),
            keys: Vec::new(),
            map: HashMap::new(),
            trans: Vec::new(),
            eoi: Vec::new(),
            start: None,
            stride,
            words,
            max_states: (budget_bytes / per_state).clamp(32, 200_000),
            seen: SparseSet::new(prog.insts.len()),
            stack: Vec::new(),
            consuming: Vec::new(),
            scratch: Vec::new(),
        }
    }

    fn clear(&mut self) {
        self.keys.clear();
        self.map.clear();
        self.trans.clear();
        self.eoi.clear();
        self.start = None;
        GLOBAL_BYTES.fetch_sub(self.bytes, Ordering::Relaxed);
        self.bytes = 0;
    }

    fn intern(&mut self, key: &[u64]) -> Option<u32> {
        if let Some(&id) = self.map.get(key) {
            return Some(id);
        }
        // Cost of one state: the key (shared by map and list), its transition
        // row, EOI cache byte and the bookkeeping of both containers.
        let cost = key.len() * 8 + 16 + self.stride * 4 + 97;
        if self.keys.len() >= self.max_states
            || self.bytes + cost > self.budget
            || GLOBAL_BYTES.load(Ordering::Relaxed) + cost > GLOBAL_CAP.load(Ordering::Relaxed)
        {
            return None;
        }
        self.bytes += cost;
        GLOBAL_BYTES.fetch_add(cost, Ordering::Relaxed);
        let id = self.keys.len() as u32;
        let k: Arc<[u64]> = Arc::from(key);
        self.keys.push(k.clone());
        self.map.insert(k, id);
        self.trans.extend(std::iter::repeat(UNKNOWN).take(self.stride));
        self.eoi.push(0);
        Some(id)
    }

    /// Epsilon closure of `pcs` in the context (previous-position flags, next byte).
    /// Fills `self.consuming`; returns true if a Match instruction is reachable.
    fn closure(&mut self, prog: &Program, bits: &[u64], flags: u32, next: Option<u8>) -> bool {
        self.seen.clear();
        self.consuming.clear();
        let mut matched = false;
        for (wi, &w0) in bits.iter().enumerate() {
            let mut w = w0;
            while w != 0 {
                let pc = (wi * 64 + w.trailing_zeros() as usize) as u32;
                if (pc as usize) < prog.insts.len() {
                    self.stack.push(pc);
                }
                w &= w - 1;
            }
        }
        while let Some(mut pc) = self.stack.pop() {
            loop {
                if self.seen.contains(pc) {
                    break;
                }
                self.seen.insert(pc);
                match prog.insts[pc as usize] {
                    Inst::Nop { next: n } | Inst::Save { next: n, .. } => pc = n,
                    Inst::Split { x, y } => {
                        self.stack.push(y);
                        pc = x;
                    }
                    Inst::Look { look, next: n } => {
                        if look_ctx(look, flags, next) {
                            pc = n;
                        } else {
                            break;
                        }
                    }
                    Inst::Match => {
                        matched = true;
                        break;
                    }
                    Inst::Byte { .. } | Inst::Set { .. } | Inst::Count { .. } => {
                        self.consuming.push(pc);
                        break;
                    }
                }
            }
        }
        matched
    }

    fn step(&mut self, prog: &Program, s: u32, b: u8) -> Option<u32> {
        let key = self.keys[s as usize].clone();
        let r = if self.closure(prog, &key[1..], key[0] as u32, Some(b)) {
            self.stack.clear();
            MATCH
        } else {
            let mut nk = std::mem::take(&mut self.scratch);
            nk.clear();
            nk.resize(self.words + 1, 0);
            nk[0] = (if is_word(b) { F_WORD } else { 0 } | if b == b'\n' { F_NL } else { 0 }) as u64;
            for &pc in &self.consuming {
                let next = match prog.insts[pc as usize] {
                    Inst::Byte { b: x, next } if x == b => Some(next),
                    Inst::Set { set, next } if prog.sets[set as usize].contains(b) => Some(next),
                    _ => None,
                };
                if let Some(next) = next {
                    nk[1 + next as usize / 64] |= 1u64 << (next % 64);
                }
            }
            if !prog.anchored {
                nk[1 + prog.start as usize / 64] |= 1u64 << (prog.start % 64);
            }
            let res = if nk[1..].iter().all(|&w| w == 0) {
                Some(DEAD)
            } else {
                self.intern(&nk)
            };
            self.scratch = nk;
            res?
        };
        let cls = prog.classes.map[b as usize] as usize;
        self.trans[s as usize * self.stride + cls] = r;
        Some(r)
    }
}

impl Drop for DfaCache {
    fn drop(&mut self) {
        GLOBAL_BYTES.fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

/// `Ok(None)` when the cache thrashes (caller falls back to the Pike VM);
/// `Err(Timeout)` when the transaction deadline passed while building states.
pub fn is_match(prog: &Program, cache: &mut DfaCache, input: &[u8]) -> Result<Option<bool>, Timeout> {
    let mut s = match cache.start {
        Some(s) => s,
        None => {
            let mut start_key = std::mem::take(&mut cache.scratch);
            start_key.clear();
            start_key.resize(cache.words + 1, 0);
            start_key[0] = F_START as u64;
            start_key[1 + prog.start as usize / 64] |= 1u64 << (prog.start % 64);
            let id = match cache.intern(&start_key) {
                Some(s) => Some(s),
                None => {
                    cache.clear();
                    cache.intern(&start_key)
                }
            };
            cache.scratch = start_key;
            let Some(id) = id else {
                return Ok(None);
            };
            cache.start = Some(id);
            id
        }
    };
    let stride = cache.stride;
    let mut flushes = 0;
    let mut ticker = Ticker::new(64);
    for &b in input {
        let cls = prog.classes.map[b as usize] as usize;
        let mut t = cache.trans[s as usize * stride + cls];
        if t == UNKNOWN {
            ticker.tick()?;
            t = match cache.step(prog, s, b) {
                Some(t) => t,
                None => {
                    flushes += 1;
                    if flushes > 4 {
                        return Ok(None);
                    }
                    let key = cache.keys[s as usize].clone();
                    cache.clear();
                    s = match cache.intern(&key) {
                        Some(s) => s,
                        None => return Ok(None),
                    };
                    match cache.step(prog, s, b) {
                        Some(t) => t,
                        None => return Ok(None),
                    }
                }
            };
        }
        if t == MATCH {
            return Ok(Some(true));
        }
        if t == DEAD {
            return Ok(Some(false));
        }
        s = t;
    }
    let cached = cache.eoi[s as usize];
    if cached != 0 {
        return Ok(Some(cached == 2));
    }
    let key = cache.keys[s as usize].clone();
    let m = cache.closure(prog, &key[1..], key[0] as u32, None);
    cache.stack.clear();
    cache.eoi[s as usize] = if m { 2 } else { 1 };
    Ok(Some(m))
}
