//! CORUS regex: RE2/Go-compatible syntax, guaranteed linear time.
//!
//! Pipeline: literal prefilter (Aho-Corasick) -> lazy DFA (is-match, and
//! DFA-first gate for captures: proven no-match never enters the Pike VM) ->
//! bounded backtracker (bitstate: visited set over instruction x
//! position, step- and memory-capped, same leftmost-first captures) ->
//! Pike VM (exact fallback when the backtracker is ineligible or
//! aborts). Only expansion-heavy programs (large because of counted
//! repetition copies, with no compact Count program) try the
//! step-capped backtracker before the DFA; a large alternation of
//! literals goes DFA-first, where a warm DFA is far faster than
//! per-start-position backtracking.
//! No unbounded backtracking anywhere,
//! no recursion on the input, bounded memory per regex. Caches are owned by the
//! `Regex` value itself (no global memoization), so dropping a WAF frees them.

mod backtrack;
mod bitpar;
mod compile;
mod dfa;
mod hir;
mod literal;
mod parse;
mod pikevm;

use crate::ahocorasick::AhoCorasick;
pub use crate::budget::Timeout;
use std::fmt;
use std::sync::{Arc, Mutex, RwLock};

pub use backtrack::{global_bytes as backtrack_memory_in_use, set_global_cap as set_backtrack_memory_limit};
pub use compile::MAX_GROUPS;
pub use dfa::{global_bytes as dfa_memory_in_use, set_global_cap as set_dfa_memory_limit};

/// Private caches kept per regex for reuse by concurrent threads
/// (more are created on demand and dropped after use, so memory stays
/// bounded under bursts). The pool is deliberately far smaller than a
/// many-worker server: warm DFA states are shared through an
/// immutable snapshot (see `dfa::SharedDfa`) instead of retaining a
/// private cache per worker per regex, which would multiply memory
/// by workers x rules.
const POOL_MAX: usize = 16;

/// Maximum NFA instructions per pattern.
pub const DEFAULT_PROG_LIMIT: usize = 400_000;
/// DFA cache budget per (regex, concurrent thread).
pub const DEFAULT_DFA_BUDGET: usize = 1 << 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegexError {
    Syntax { pos: usize, msg: String },
    TooBig(usize),
}

impl fmt::Display for RegexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RegexError::Syntax { pos, msg } => write!(f, "regex syntax error at byte {pos}: {msg}"),
            RegexError::TooBig(n) => write!(f, "regex too large (more than {n} instructions)"),
        }
    }
}

impl std::error::Error for RegexError {}

/// Required-literal prefilter. For `(?i)` patterns whose `s`/`k` also
/// match U+017F / U+212A, the lead bytes of those characters (0xC5,
/// 0xE2) are extra one-byte literals of the same automaton: one pass
/// instead of a separate scan of the whole input before the automaton,
/// and the shared scan sees exactly the same literal set.
struct Prefilter {
    ac: AhoCorasick,
}

impl Prefilter {
    #[inline]
    fn may_match(&self, input: &[u8]) -> Result<bool, Timeout> {
        // A timeout here is inconclusive, not "no literal present":
        // propagate it so try_* fails closed instead of guessing.
        Ok(self.ac.find_checked(input)?.is_some())
    }
}

struct Cache {
    dfa: dfa::DfaCache,
    pike: Option<pikevm::PikeCache>,
    /// Per-thread masks for the shared bit-parallel table.
    bitpar: bitpar::Scratch,
    /// Negative memory: shortest input length at which the DFA cache
    /// thrashed (flush limit) for this program. At or above it, later
    /// calls skip the DFA and go straight to the exact fallback
    /// (compact/bitpar/backtracker/Pike) instead of re-paying the
    /// thrash (~38 ms/op on (a|b)*a(a|b){23}c over 100k). Shorter
    /// inputs still try the DFA, which may decide them before any
    /// flush. Verdicts are unchanged either way; only routing moves.
    dfa_thrash_min_len: Option<usize>,
    /// Same negative memory for start-cutoff DFA scans, kept separate:
    /// cutoff scans thrash on nested counted repetition (the
    /// no-inject state set ages through many configurations) even
    /// though the normal saturated DFA scan is fast, and recording
    /// that against the normal gate would poison it.
    cutoff_thrash_min_len: Option<usize>,
}

impl Cache {
    fn dfa_worth_trying(&self, input_len: usize) -> bool {
        match self.dfa_thrash_min_len {
            Some(min) => input_len < min,
            None => true,
        }
    }
    fn note_dfa_thrash(&mut self, input_len: usize) {
        self.dfa_thrash_min_len = Some(match self.dfa_thrash_min_len {
            Some(min) => min.min(input_len),
            None => input_len,
        });
    }
}

const POOL_SHARDS: usize = 16;

#[repr(align(64))]
#[allow(clippy::vec_box)]
struct CacheShard(Mutex<Vec<Box<Cache>>>);

#[inline]
fn pool_shard_idx() -> usize {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT_SHARD: AtomicUsize = AtomicUsize::new(0);
    thread_local! {
        static SHARD: usize = NEXT_SHARD.fetch_add(1, Ordering::Relaxed) & (POOL_SHARDS - 1);
    }
    SHARD.with(|&i| i)
}

enum BitParSlot {
    Unknown,
    /// The program does not qualify (look-arounds, size): Pike VM.
    NotApplicable,
    Ready(Arc<bitpar::Table>),
}

pub struct Regex {
    pattern: String,
    prog: compile::Program,
    /// Compact program with native Count instructions, when it is
    /// strictly smaller than the expanded one. Executed only by the
    /// bounded backtracker; the expanded program remains the fallback
    /// for DFA/Pike/BitPar and for inputs where the backtracker is
    /// ineligible.
    compact: Option<compile::Program>,
    /// Capture-safe compact program (Count for inner counted repeats,
    /// no nested collapse): same DFS priority order as expanded.
    compact_cap: Option<compile::Program>,
    prefilter: Option<Prefilter>,
    pool: Box<[CacheShard; POOL_SHARDS]>,
    budget: usize,
    /// Expansion-heavy program: step-capped backtracker before the DFA
    /// (when no compact program already handles it).
    bt_first: bool,
    /// Shared bit-parallel table, built on first DFA thrash.
    bitpar: Mutex<BitParSlot>,
    /// Immutable DFA snapshot shared by all workers (large programs
    /// only; small programs rebuild cheaply from the private pool).
    shared_dfa: RwLock<Option<Arc<dfa::SharedDfa>>>,
}

impl fmt::Debug for Regex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Regex({:?})", self.pattern)
    }
}

/// Capture positions for groups 0..=9 (TX.0..TX.9).
pub type Captures = Vec<Option<(usize, usize)>>;

fn slots_to_captures(slots: &[u32]) -> Captures {
    let mut caps = Vec::with_capacity(slots.len() / 2);
    for pair in slots.chunks(2) {
        if pair.len() == 2 && pair[0] != pikevm::NONE && pair[1] != pikevm::NONE && pair[0] <= pair[1] {
            caps.push(Some((pair[0] as usize, pair[1] as usize)));
        } else {
            caps.push(None);
        }
    }
    caps
}

impl Regex {
    pub fn new(pattern: &str) -> Result<Regex, RegexError> {
        Self::with_limits(pattern.as_bytes(), DEFAULT_PROG_LIMIT, DEFAULT_DFA_BUDGET)
    }

    pub fn from_bytes(pattern: &[u8]) -> Result<Regex, RegexError> {
        Self::with_limits(pattern, DEFAULT_PROG_LIMIT, DEFAULT_DFA_BUDGET)
    }

    pub fn with_limits(pattern: &[u8], prog_limit: usize, dfa_budget: usize) -> Result<Regex, RegexError> {
        let parsed = parse::parse(pattern)?;
        let prog = compile::compile(&parsed.hir, prog_limit)?;
        let compact =
            compile::compile_compact(&parsed.hir, prog_limit, true).filter(|c| c.insts.len() < prog.insts.len());
        let compact_cap =
            compile::compile_compact(&parsed.hir, prog_limit, false).filter(|c| c.insts.len() < prog.insts.len());
        let prefilter = literal::extract(&parsed.hir).map(|e| {
            let mut lits = e.lits;
            if e.guard {
                lits.push(vec![0xC5]);
                lits.push(vec![0xE2]);
            }
            Prefilter {
                ac: AhoCorasick::new(&lits),
            }
        });
        // Backtracker-first only pays off when the program is large
        // because of repetition copies (huge DFA states per position).
        // A large alternation of literals has no copies and a warm DFA
        // decides it far faster than per-start-position backtracking
        // (measured 26-298x on CRS-like SQL-function alternations).
        let n = prog.insts.len();
        let bt_first = n > 2048 && prog.expanded.saturating_mul(2) >= n;
        Ok(Regex {
            pattern: String::from_utf8_lossy(pattern).into_owned(),
            prog,
            compact,
            compact_cap,
            prefilter,
            pool: Box::new(std::array::from_fn(|_| CacheShard(Mutex::new(Vec::new())))),
            budget: dfa_budget,
            bt_first,
            bitpar: Mutex::new(BitParSlot::Unknown),
            shared_dfa: RwLock::new(None),
        })
    }

    /// Same regex without the literal prefilter (used to benchmark the automata alone).
    #[doc(hidden)]
    pub fn without_prefilter(mut self) -> Regex {
        self.prefilter = None;
        self
    }

    pub fn as_str(&self) -> &str {
        &self.pattern
    }

    pub fn has_prefilter(&self) -> bool {
        self.prefilter.is_some()
    }

    pub fn num_insts(&self) -> usize {
        self.prog.insts.len()
    }

    /// Whether this program is expansion-heavy and takes the
    /// backtracker-first path when no compact program handles it
    /// (exposed for tests and diagnostics).
    #[doc(hidden)]
    pub fn backtracker_first(&self) -> bool {
        self.bt_first
    }

    /// Shared bit-parallel table, built on first DFA thrash. `None`:
    /// not applicable, or the memory budget refused it for now.
    fn bitpar_table(&self) -> Option<Arc<bitpar::Table>> {
        let mut slot = self.bitpar.lock().unwrap_or_else(|e| e.into_inner());
        match &*slot {
            BitParSlot::Ready(t) => return Some(t.clone()),
            BitParSlot::NotApplicable => return None,
            BitParSlot::Unknown => {}
        }
        match bitpar::Table::new(&self.prog) {
            Ok(t) => {
                let t = Arc::new(t);
                *slot = BitParSlot::Ready(t.clone());
                Some(t)
            }
            Err(bitpar::Refused::NotApplicable) => {
                *slot = BitParSlot::NotApplicable;
                None
            }
            Err(bitpar::Refused::Budget) => None,
        }
    }

    /// Step cap for the capped backtracker first attempt on the expanded
    /// program: a greedy match costs O(input) steps with a small constant
    /// (8,086 steps for the 4,000-byte nested-counted case), so the cap
    /// scales with the input instead of wasting a flat 2^20 steps
    /// (~4 ms) proving nothing on every no-match.
    fn capped_steps(input_len: usize) -> u64 {
        (16 * (input_len as u64 + 1)).clamp(1 << 15, 1 << 20)
    }

    /// Whether the compact program is enough smaller than the expanded
    /// one to try before the DFA. A compact program that merely swaps
    /// `\\s+` for a Count (same size) must not pre-empt the DFA: the
    /// capped attempt would waste steps and a run-cache build on every
    /// benign input. It still runs after the DFA proves a match, where
    /// Count enumeration is the fast capture path.
    fn compact_first(&self, which: &Option<compile::Program>) -> bool {
        which
            .as_ref()
            .is_some_and(|c| c.insts.len().saturating_mul(4) <= self.prog.insts.len())
    }

    /// Whether the collapsed verdict program is enough smaller than
    /// the capture program to gate anchored captures: collapse
    /// actually happened (nested counted repetition), so its exact
    /// no-match proof is far cheaper than the capture program's
    /// partition proof. Without collapse the two programs are the
    /// same size and the gate would only duplicate the work.
    fn verdict_gate_applies(&self) -> bool {
        match (&self.compact, &self.compact_cap) {
            (Some(v), Some(c)) => v.insts.len().saturating_mul(4) <= c.insts.len(),
            _ => false,
        }
    }

    /// Exact decision via the compact program when present and eligible.
    /// Steps are O(insts x positions) by the visited argument (Count
    /// enumeration included, via DSU skipping), so the cap is a generous
    /// multiple of the entry count and abort is a safety net only.
    fn compact_search(
        &self,
        which: &Option<compile::Program>,
        input: &[u8],
        slots: &mut [u32],
    ) -> Option<Result<Option<bool>, Timeout>> {
        let c = which.as_ref()?;
        if !backtrack::eligible(c, input) {
            return None;
        }
        let entries = c.insts.len() as u64 * (input.len() as u64 + 1);
        // The large ceiling only where the compact program is the fast
        // path (much smaller than expanded, or a small program whose
        // Pike VM walk is the slow path). A same-size compact program
        // over a large alternation gets the small ceiling: aborting to
        // the Pike VM bounds memory instead of growing a sparse visited
        // set to tens of MiB per concurrent capture.
        let byte_cap = if self.compact_first(which) || self.prog.insts.len() <= 512 || self.bt_first {
            backtrack::MAX_CALL_BYTES
        } else {
            backtrack::SMALL_CALL_BYTES
        };
        Some(backtrack::search_capped(
            c,
            input,
            slots,
            entries.saturating_mul(8) + 1024,
            byte_cap,
        ))
    }

    /// Cheap compact first attempt (greedy match path is O(input) with a
    /// tiny constant: 166 steps for the nested-counted case). Abort
    /// falls through to the DFA, whose saturated state proves the
    /// unanchored no-match far cheaper than a full compact proof
    /// (403 insts x 4,001 positions); anchored programs skip the DFA
    /// (it thrashes there) and use the exact compact search directly.
    fn compact_capped(
        &self,
        which: &Option<compile::Program>,
        input: &[u8],
        slots: &mut [u32],
    ) -> Option<Result<Option<bool>, Timeout>> {
        let c = which.as_ref()?;
        if !backtrack::eligible(c, input) {
            return None;
        }
        Some(backtrack::search_capped(
            c,
            input,
            slots,
            1 << 12,
            backtrack::MAX_CALL_BYTES,
        ))
    }

    fn take_cache(&self) -> Box<Cache> {
        let shard = &self.pool[pool_shard_idx()];
        let popped = shard.0.lock().unwrap_or_else(|e| e.into_inner()).pop();
        popped.unwrap_or_else(|| {
            Box::new(Cache {
                dfa: dfa::DfaCache::new(&self.prog, self.budget),
                pike: None,
                bitpar: bitpar::Scratch::default(),
                dfa_thrash_min_len: None,
                cutoff_thrash_min_len: None,
            })
        })
    }

    fn give_cache(&self, c: Box<Cache>) {
        let shard = &self.pool[pool_shard_idx()];
        let mut g = shard.0.lock().unwrap_or_else(|e| e.into_inner());
        let per_shard_max = (POOL_MAX / POOL_SHARDS).max(2);
        if g.len() < per_shard_max {
            g.push(c);
        }
    }

    /// Rough retained size of this compiled regex, for bounding
    /// caches of dynamic (macro-built) patterns by bytes, not just
    /// entry count: a 20k-instruction pattern must not cost the same
    /// cache slot as a 10-instruction one.
    pub(crate) fn estimated_bytes(&self) -> usize {
        let prog_bytes = |p: &compile::Program| p.insts.len() * 32 + p.sets.len() * 32 + 256;
        self.pattern.len()
            + prog_bytes(&self.prog)
            + self.compact.as_ref().map_or(0, prog_bytes)
            + self.compact_cap.as_ref().map_or(0, prog_bytes)
            + 8192 // pool shards, prefilter, snapshot bookkeeping (DFA state memory is charged to the global DFA ceiling separately)
    }

    fn shared_dfa(&self) -> Option<Arc<dfa::SharedDfa>> {
        if self.prog.insts.len() < 128 {
            return None;
        }
        self.shared_dfa.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Publishes the private cache's DFA states as the shared
    /// snapshot when it has grown materially past the current one.
    fn maybe_publish(&self, c: &Cache) {
        if self.prog.insts.len() < 128 {
            return;
        }
        let states = c.dfa.state_count();
        if states == 0 {
            return;
        }
        if let Some(cur) = self.shared_dfa() {
            if states < cur.state_count() + (cur.state_count() / 4).max(16) {
                return;
            }
        }
        if let Some(snap) = c.dfa.snapshot() {
            let mut g = self.shared_dfa.write().unwrap_or_else(|e| e.into_inner());
            if g.as_ref().map_or(true, |cur| snap.state_count() > cur.state_count()) {
                *g = Some(snap);
            }
        }
    }

    /// Earliest match start, by binary search on the monotone
    /// predicate "a match starts at or before k" (DFA with start
    /// injection cut off at k). `end` is the earliest match end from
    /// the DFA gate, an upper bound on the start. `Ok(None)` when the
    /// snapshot misses and no private cache was supplied, or the DFA
    /// thrashes: the caller falls back to the unanchored search.
    fn earliest_start(
        &self,
        input: &[u8],
        end: usize,
        lo_bound: usize,
        mut cache: Option<&mut Cache>,
    ) -> Result<Option<usize>, Timeout> {
        if self.prog.anchored {
            return Ok(Some(0));
        }
        if let Some(c) = cache.as_deref() {
            if c.cutoff_thrash_min_len.is_some_and(|min| input.len() >= min) {
                // Snapshot may still answer; private scans would thrash.
                if self.shared_dfa().is_none() {
                    return Ok(None);
                }
            }
        }
        let snap = self.shared_dfa();
        let (mut lo, mut hi) = (lo_bound.min(end), end);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let verdict = match snap.as_ref().and_then(|s| s.scan(&self.prog, input, Some(mid))) {
                Some((v, _)) => Some(v),
                None => match cache.as_deref_mut() {
                    Some(c) => {
                        if c.cutoff_thrash_min_len.is_some_and(|min| input.len() >= min) {
                            return Ok(None);
                        }
                        match dfa::scan(&self.prog, &mut c.dfa, input, Some(mid))? {
                            Some((v, _)) => Some(v),
                            None => {
                                c.cutoff_thrash_min_len =
                                    Some(c.cutoff_thrash_min_len.map_or(input.len(), |min| min.min(input.len())));
                                None
                            }
                        }
                    }
                    None => return Ok(None),
                },
            };
            match verdict {
                Some(true) => hi = mid,
                Some(false) => lo = mid + 1,
                None => return Ok(None),
            }
        }
        Ok(Some(lo))
    }

    /// Program used for anchored capture extraction (same choice as
    /// the unanchored routing: compact only when it is much smaller
    /// or the program is small).
    fn extraction_prog(&self) -> &compile::Program {
        if self.compact_first(&self.compact_cap) || self.prog.insts.len() <= 512 {
            if let Some(c) = &self.compact_cap {
                return c;
            }
        }
        &self.prog
    }

    /// Whether anchored extraction pays: restarting the search at
    /// every position costs O(end x insts); binary search costs
    /// O(end log end) DFA steps plus one anchored DFS. Only when the
    /// restart product is large and the match is not near the start.
    fn should_anchor(&self, end: usize) -> bool {
        let insts = self.extraction_prog().insts.len();
        !self.prog.anchored && end >= 1024 && insts >= 128 && insts.saturating_mul(end) > 2_000_000
    }

    /// Capture extraction anchored at a candidate start.
    /// `Ok(Some(true))` with slots filled; abort/false falls back to
    /// the exact unanchored search (never a guessed verdict).
    fn anchored_captures(
        &self,
        input: &[u8],
        start: usize,
        slots: &mut [u32],
        step_cap: u64,
    ) -> Result<Option<bool>, Timeout> {
        let prog = self.extraction_prog();
        if !backtrack::eligible_capped(prog, input) {
            return Ok(None);
        }
        backtrack::search_anchored(prog, input, start, slots, step_cap, backtrack::MAX_CALL_BYTES)
    }

    /// Step cap for anchored extraction at the proven earliest start:
    /// a greedy anchored match costs O(input + insts) steps with a
    /// small constant; the cap is a generous multiple, aborting to
    /// the exact search on partition explosions instead of paying
    /// the full proof here and again there.
    fn anchored_step_cap(&self, input_len: usize) -> u64 {
        let insts = self.extraction_prog().insts.len() as u64;
        (8 * (input_len as u64 + insts) + 65_536).clamp(65_536, 8_000_000)
    }

    /// Never fails. Under an expired transaction deadline it may return
    /// `false`; callers that must fail closed use [`Regex::try_is_match`].
    pub fn is_match(&self, input: &[u8]) -> bool {
        self.try_is_match(input).unwrap_or(false)
    }

    /// Is-match that reports an exhausted transaction budget instead of guessing.
    pub fn try_is_match(&self, input: &[u8]) -> Result<bool, Timeout> {
        if let Some(p) = &self.prefilter {
            if !p.may_match(input)? {
                return Ok(false);
            }
        }
        self.try_is_match_unfiltered(input)
    }

    /// Literals of the prefilter (lowercased; any of them must occur, ASCII
    /// case-insensitively, for the regex to match), when it has one.
    pub fn prefilter_literals(&self) -> Option<&[Vec<u8>]> {
        self.prefilter.as_ref().map(|p| p.ac.patterns())
    }

    /// [`Regex::try_is_match`] without the literal prefilter: for callers
    /// that already know one of [`Regex::prefilter_literals`] occurs in
    /// `input` (a shared scan). Exact either way; only the scan is skipped.
    pub fn try_is_match_unfiltered(&self, input: &[u8]) -> Result<bool, Timeout> {
        // Compact program (native counted repetition), before the DFA
        // only when it is much smaller than the expanded program.
        if self.compact_first(&self.compact) {
            if self.prog.anchored {
                if let Some(r) = self.compact_search(&self.compact, input, &mut []) {
                    if let Some(r) = r? {
                        return Ok(r);
                    }
                }
            } else if let Some(r) = self.compact_capped(&self.compact, input, &mut []) {
                if let Some(r) = r? {
                    return Ok(r);
                }
            }
        }
        // Expansion-heavy programs (nested bounded repetition with no
        // compact form) make the lazy DFA build a huge state per
        // position; the bounded backtracker decides those directly,
        // aborting to the DFA/Pike path if its step cap is ever hit.
        // Large alternations are not expansion-heavy: DFA-first.
        if !self.compact_first(&self.compact) && self.bt_first && backtrack::eligible(&self.prog, input) {
            if let Some(r) = backtrack::search_capped(
                &self.prog,
                input,
                &mut [],
                Self::capped_steps(input.len()),
                backtrack::MAX_CALL_BYTES,
            )? {
                return Ok(r);
            }
        }
        // Shared snapshot first: every worker reuses the warm DFA
        // instead of rebuilding it when the private pool (32 caches)
        // is far smaller than the worker count.
        if let Some(snap) = self.shared_dfa() {
            if let Some((v, _)) = snap.scan(&self.prog, input, None) {
                return Ok(v);
            }
        }
        let mut c = self.take_cache();
        let dfa_r = if c.dfa_worth_trying(input.len()) {
            dfa::scan(&self.prog, &mut c.dfa, input, None)
        } else {
            Ok(None)
        };
        let r = match dfa_r {
            Ok(Some((r, _))) => Ok(r),
            Ok(None) => {
                c.note_dfa_thrash(input.len());
                // DFA thrashing: exact compact search when available
                // (anchored counted repetition thrashes the DFA and the
                // Pike VM costs O(insts x input) on the expanded prog).
                let compact_r = match self.compact_search(&self.compact, input, &mut []) {
                    Some(r) => r?,
                    None => None,
                };
                match compact_r {
                    Some(r) => Ok(r),
                    None => {
                        // Bit-parallel simulation first, Pike VM as exact fallback.
                        let prog = &self.prog;
                        match self.bitpar_table() {
                            Some(t) => t.is_match(prog, input, &mut c.bitpar),
                            None => {
                                let pike = c.pike.get_or_insert_with(|| pikevm::PikeCache::new(prog));
                                pikevm::search(prog, pike, input, &mut [])
                            }
                        }
                    }
                }
            }
            Err(t) => Err(t),
        };
        self.maybe_publish(&c);
        self.give_cache(c);
        r
    }

    /// Leftmost-first match with capture groups 0..=9.
    pub fn captures(&self, input: &[u8]) -> Option<Captures> {
        self.try_captures(input).unwrap_or(None)
    }

    /// Captures that report an exhausted transaction budget instead of guessing.
    pub fn try_captures(&self, input: &[u8]) -> Result<Option<Captures>, Timeout> {
        if let Some(p) = &self.prefilter {
            if !p.may_match(input)? {
                return Ok(None);
            }
        }
        self.try_captures_unfiltered(input)
    }

    /// [`Regex::try_captures`] without the literal prefilter (see
    /// [`Regex::try_is_match_unfiltered`]).
    pub fn try_captures_unfiltered(&self, input: &[u8]) -> Result<Option<Captures>, Timeout> {
        // Compact capture program: cheap capped attempt first (a greedy
        // match decides in O(input) steps, anchored or not). On abort,
        // unanchored programs fall through to the DFA-first gate below;
        // anchored ones cannot (the DFA thrashes there), so they first
        // ask the collapsed verdict program -- language-equal, never
        // used for captures -- to prove no-match. That proof is the
        // is_match cost (~130 us on ^(a{1,100}){1,100}$ over 4,001
        // bytes) instead of the exact partition proof on the capture
        // program (~27 ms). Only a proven match (or an aborted gate,
        // the safety net) pays the exact capture search.
        if self.compact_first(&self.compact_cap) {
            let mut slots = vec![pikevm::NONE; self.prog.nslots];
            if let Some(r) = self.compact_capped(&self.compact_cap, input, &mut slots) {
                if let Some(ok) = r? {
                    if !ok {
                        return Ok(None);
                    }
                    return Ok(Some(slots_to_captures(&slots)));
                }
            }
            if self.prog.anchored {
                if self.verdict_gate_applies() {
                    if let Some(r) = self.compact_search(&self.compact, input, &mut []) {
                        if let Some(false) = r? {
                            return Ok(None);
                        }
                    }
                }
                if let Some(r) = self.compact_search(&self.compact_cap, input, &mut slots) {
                    if let Some(ok) = r? {
                        if !ok {
                            return Ok(None);
                        }
                        return Ok(Some(slots_to_captures(&slots)));
                    }
                }
            }
        }
        // Expansion-heavy program with no compact capture form:
        // step-capped backtracker first (greedy match in microseconds,
        // same captures); abort falls through to the DFA-first gate,
        // which proves no-match. Large alternations go DFA-first.
        if !self.compact_first(&self.compact_cap) && self.bt_first && backtrack::eligible(&self.prog, input) {
            let mut slots = vec![pikevm::NONE; self.prog.nslots];
            if let Some(ok) = backtrack::search_capped(
                &self.prog,
                input,
                &mut slots,
                Self::capped_steps(input.len()),
                backtrack::MAX_CALL_BYTES,
            )? {
                if !ok {
                    return Ok(None);
                }
                return Ok(Some(slots_to_captures(&slots)));
            }
        }
        // DFA-first: the DFA runs the same program; if it proves no match,
        // the PikeVM is never entered (it is ~30x slower and explodes on
        // large nested bounded-repetition programs, e.g. (a{1,100}){1,100}$
        // with 20,203 instructions: ~1s even without matching). If the DFA
        // matches or gives up on cache thrash (None), extraction below
        // decides and fills the groups. The shared snapshot is tried
        // before taking a private cache, so many workers neither
        // rebuild the DFA nor churn the bounded pool on a hit.
        let mut cache: Option<Box<Cache>> = None;
        let mut dfa_unknown = false;
        let mut match_end: Option<usize> = None;
        let snap_verdict = self.shared_dfa().and_then(|snap| snap.scan(&self.prog, input, None));
        match snap_verdict {
            Some((false, _)) => return Ok(None),
            Some((true, end)) => match_end = end,
            None => {
                let mut c = self.take_cache();
                let dfa_r = if c.dfa_worth_trying(input.len()) {
                    dfa::scan(&self.prog, &mut c.dfa, input, None)
                } else {
                    Ok(None)
                };
                match dfa_r {
                    Ok(Some((false, _))) => {
                        self.maybe_publish(&c);
                        self.give_cache(c);
                        return Ok(None);
                    }
                    Err(t) => {
                        self.give_cache(c);
                        return Err(t);
                    }
                    Ok(None) => {
                        c.note_dfa_thrash(input.len());
                        dfa_unknown = true;
                    }
                    Ok(Some((true, end))) => match_end = end,
                }
                cache = Some(c);
            }
        }
        let mut slots = vec![pikevm::NONE; self.prog.nslots];
        // Anchored extraction: when the match is late and the program
        // large, restarting the capture search at every position is
        // O(input x insts) (measured ~950x the DFA verdict on a large
        // alternation, and a 8k->16k cliff on nested counted
        // repetition where partitions from early starts are re-proved
        // per start). The DFA instead binary-searches the earliest
        // match start (monotone start-cutoff predicate), and one
        // anchored DFS from there yields the same leftmost-first
        // captures. Any abort falls through to the exact search below.
        if let Some(end) = match_end {
            if self.should_anchor(end) {
                // Bounded match length gives a lower bound on the
                // start: no match starts before end - max_len (it
                // would end before the earliest end). Trying anchored
                // extraction upward from that bound usually lands on
                // the earliest start in a few trials -- and avoids
                // cutoff DFA scans entirely on nested counted
                // repetition, where they thrash. A trial that proves
                // no match at its start advances; an abort stops the
                // trials and binary search / exact search decides.
                let lo_bound = self.prog.max_len.map_or(0, |m| end.saturating_sub(m));
                if self.prog.max_len.is_some() {
                    let insts = self.extraction_prog().insts.len() as u64;
                    let trial_cap =
                        (16 * insts + 4 * self.prog.max_len.unwrap_or(0) as u64 + 8192).clamp(8192, 1_000_000);
                    for trial in 0..32usize {
                        let start = lo_bound + trial;
                        if start > end {
                            break;
                        }
                        match self.anchored_captures(input, start, &mut slots, trial_cap)? {
                            Some(true) => {
                                if let Some(c) = cache.take() {
                                    self.maybe_publish(&c);
                                    self.give_cache(c);
                                }
                                return Ok(Some(slots_to_captures(&slots)));
                            }
                            Some(false) => {
                                for v in slots.iter_mut() {
                                    *v = pikevm::NONE;
                                }
                            }
                            None => break,
                        }
                    }
                }
                {
                    let mut start = self.earliest_start(input, end, lo_bound, None)?;
                    if start.is_none() {
                        if cache.is_none() {
                            cache = Some(self.take_cache());
                        }
                        start = self.earliest_start(input, end, lo_bound, cache.as_deref_mut())?;
                        if let Some(c) = &cache {
                            self.maybe_publish(c);
                        }
                    }
                    if let Some(start) = start {
                        let cap = self.anchored_step_cap(input.len());
                        if let Some(true) = self.anchored_captures(input, start, &mut slots, cap)? {
                            if let Some(c) = cache.take() {
                                self.maybe_publish(&c);
                                self.give_cache(c);
                            }
                            return Ok(Some(slots_to_captures(&slots)));
                        }
                        for v in slots.iter_mut() {
                            *v = pikevm::NONE;
                        }
                    }
                }
            }
        }
        // DFA proved a match or thrashed: compact exact search extracts
        // captures when the compact program is much smaller (nested
        // counted repetition) or the program is small (`(a+)` over a
        // multi-MiB value). A same-size compact program over a large
        // alternation is slower than the expanded backtracker below
        // (Count/DSU overhead per branch), so it is skipped there.
        if self.compact_first(&self.compact_cap) || self.prog.insts.len() <= 512 {
            if let Some(r) = self.compact_search(&self.compact_cap, input, &mut slots) {
                if let Some(ok) = r? {
                    if let Some(c) = cache.take() {
                        self.maybe_publish(&c);
                        self.give_cache(c);
                    }
                    if !ok {
                        return Ok(None);
                    }
                    return Ok(Some(slots_to_captures(&slots)));
                }
            }
        }
        // DFA thrashed (or was skipped by negative memory): the
        // bit-parallel simulation can still prove no-match exactly,
        // sparing the O(insts x input) backtracker proof on
        // state-explosion patterns. A proven match falls through to
        // capture extraction below.
        if dfa_unknown {
            if let Some(t) = self.bitpar_table() {
                let c = cache.get_or_insert_with(|| self.take_cache());
                match t.is_match(&self.prog, input, &mut c.bitpar) {
                    Ok(false) => {
                        let c = cache.take().unwrap();
                        self.give_cache(c);
                        return Ok(None);
                    }
                    Ok(true) => {}
                    Err(t) => {
                        let c = cache.take().unwrap();
                        self.give_cache(c);
                        return Err(t);
                    }
                }
            }
        }
        // Bounded backtracker first when eligible (same captures as the
        // Pike VM, far cheaper on alternation-heavy programs); the Pike
        // VM remains the exact fallback on abort / ineligibility.
        // Small programs also get the large ceiling: their visited
        // bitmap is at most entries/8 and the Pike VM's per-byte
        // closure walk is the slow path on multi-MiB captures (a
        // 3 MiB `(a+)` capture must finish inside the time budget).
        // Large alternations keep the small ceiling: the Pike VM is a
        // fine alternative there and memory stays tight.
        let byte_cap = if self.bt_first || self.prog.insts.len() <= 512 {
            backtrack::MAX_CALL_BYTES
        } else {
            backtrack::SMALL_CALL_BYTES
        };
        let bt = if backtrack::eligible(&self.prog, input) {
            backtrack::search(&self.prog, input, &mut slots, byte_cap)?
        } else {
            None
        };
        let ok = match bt {
            Some(ok) => Ok(ok),
            None => {
                let prog = &self.prog;
                let c = cache.get_or_insert_with(|| self.take_cache());
                let pike = c.pike.get_or_insert_with(|| pikevm::PikeCache::new(prog));
                pikevm::search(prog, pike, input, &mut slots)
            }
        };
        if let Some(c) = cache.take() {
            self.maybe_publish(&c);
            self.give_cache(c);
        }
        if !ok? {
            return Ok(None);
        }
        Ok(Some(slots_to_captures(&slots)))
    }

    /// Span of the leftmost-first match.
    pub fn find(&self, input: &[u8]) -> Option<(usize, usize)> {
        self.captures(input).and_then(|c| c.first().copied().flatten())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(p: &str, s: &str) -> bool {
        Regex::new(p)
            .unwrap_or_else(|e| panic!("{p}: {e}"))
            .is_match(s.as_bytes())
    }
    fn f(p: &str, s: &str) -> Option<(usize, usize)> {
        Regex::new(p).unwrap().find(s.as_bytes())
    }

    #[test]
    fn basics() {
        assert!(m("abc", "xxabcxx"));
        assert!(!m("abc", "ab"));
        assert!(m("^abc$", "abc"));
        assert!(!m("^abc$", "abcd"));
        assert!(m("a|b|c", "zzc"));
        assert!(m("(?i)select\\s+.*\\s+from", "SeLeCt * FROM t"));
        assert!(!m("select", "SELECT"));
        assert!(m("a{2,3}", "aaa"));
        assert!(!m("^a{2,3}$", "aaaa"));
        assert!(m("[^a-z]", "abc1"));
        assert!(!m("^[^a-z]+$", "abc"));
        assert!(m("\\bor\\b", "1 or 1"));
        assert!(!m("\\bor\\b", "door"));
        assert!(m("(?m)^b$", "a\nb\nc"));
        assert!(!m("^b$", "a\nb\nc"));
        assert!(m("[[:digit:]]+", "x9"));
        assert!(m("\\x41", "A"));
        assert!(m("a.c", "abc"));
        assert!(!m("a.c", "a\nc"));
        assert!(m("(?s)a.c", "a\nc"));
        assert!(m("", ""));
        assert!(m("x*", ""));
    }

    #[test]
    fn captures_leftmost_first() {
        assert_eq!(f("a+", "baaa"), Some((1, 4)));
        assert_eq!(f("a+?", "baaa"), Some((1, 2)));
        assert_eq!(f("(a|ab)(c|bcd)", "abcd"), Some((0, 4)));
        let r = Regex::new("(\\w+)@(\\w+)").unwrap();
        let c = r.captures(b"mail: bob@example").unwrap();
        assert_eq!(c[1], Some((6, 9)));
        assert_eq!(c[2], Some((10, 17)));
    }

    #[test]
    fn captures_agrees_with_is_match() {
        // DFA-first in captures(): no DFA match, no PikeVM entry.
        // The result must be identical: same program, not a heuristic.
        let cases: &[(&str, &[u8])] = &[
            ("(a{1,100}){1,100}$", b"aaaa"),
            ("(a{1,100}){1,100}$", b"aaaa!"),
            ("(a{1,100}){1,100}$", b""),
            ("(\\w+)@(\\w+)", b"mail: bob@example"),
            ("(\\w+)@(\\w+)", b"no at sign here"),
            ("(?i)(union\\s+(all\\s+)?select)", b"1 UNION ALL SELECT 2"),
            ("(?i)(union\\s+(all\\s+)?select)", b"onion select"),
            ("^a{2,3}$", b"aaa"),
            ("^a{2,3}$", b"aaaa"),
            ("\\bor\\b", b"1 or 1"),
            ("\\bor\\b", b"door"),
            ("(?m)^b$", b"a\nb\nc"),
            ("x*", b""),
            ("(a|ab)(c|bcd)", b"abcd"),
            ("(a|ab)(c|bcd)", b"abx"),
        ];
        for (p, input) in cases {
            let r = Regex::new(p).unwrap();
            assert_eq!(r.captures(input).is_some(), r.is_match(input), "{p} vs {input:?}");
        }
        // Group spans unchanged on the matching path.
        let r = Regex::new("(\\w+)@(\\w+)").unwrap();
        let c = r.captures(b"mail: bob@example").unwrap();
        assert_eq!(c[0], Some((6, 17)));
        assert_eq!(c[1], Some((6, 9)));
        assert_eq!(c[2], Some((10, 17)));
    }

    #[test]
    fn captures_tiny_dfa_budget_still_exact() {
        // A minimal budget forces DFA flush/thrash; when it gives up
        // (None), captures() must fall back to the PikeVM and stay exact.
        let pats = ["(a|b)*a(a|b){20}$", "(a{1,50}){1,50}$", "(\\w+)@(\\w+)"];
        let inputs: Vec<Vec<u8>> = vec![
            (0..500).map(|i| if i % 3 == 0 { b'a' } else { b'b' }).collect(),
            vec![b'a'; 300],
            b"mail: bob@example".to_vec(),
            b"nothing here".to_vec(),
        ];
        for p in pats {
            let tiny = Regex::with_limits(p.as_bytes(), DEFAULT_PROG_LIMIT, 0).unwrap();
            let full = Regex::new(p).unwrap();
            for input in &inputs {
                assert_eq!(tiny.captures(input), full.captures(input), "{p}");
                assert_eq!(tiny.is_match(input), full.is_match(input), "{p}");
            }
        }
    }

    #[test]
    fn captures_no_match_nested_bounded_is_fast() {
        // Measured residual: nested bounded repetition expanded to
        // 20,203 instructions and the PikeVM took ~1s even without matching.
        // With DFA-first, the no-match case exits in microseconds.
        let r = Regex::new("(a{1,100}){1,100}$").unwrap();
        let mut input = vec![b'a'; 4000];
        input.push(b'!');
        assert!(r.captures(&input).is_none()); // warm up the DFA
        let t = std::time::Instant::now();
        assert!(r.captures(&input).is_none());
        assert!(
            t.elapsed().as_millis() < 500,
            "captures no-match took {:?}",
            t.elapsed()
        );
    }

    #[test]
    fn captures_matching_nested_bounded_is_fast() {
        // P3.2 residual: the MATCHING case (a{1,100}){1,100}$ n=4000 took
        // ~1.1 s in the PikeVM (20,203 instructions x 4,000 positions).
        let r = Regex::new("(a{1,100}){1,100}$").unwrap();
        let input = vec![b'a'; 4000];
        let c = r.captures(&input).expect("matches"); // warm up
        assert_eq!(c[0], Some((0, 4000)));
        let t = std::time::Instant::now();
        assert!(r.captures(&input).is_some());
        assert!(t.elapsed().as_millis() < 500, "captures match took {:?}", t.elapsed());
    }

    #[test]
    fn captures_anchored_no_match_counted_is_fast() {
        // Audit residual 2026-12-16: anchored captures no-match with
        // counted repetition took ~25-34 ms (exact proof in compact_cap,
        // without collapse), while anchored is_match decided in ~130 µs
        // on the collapsed program. The verdict gate must prove the
        // no-match before extraction, without changing matching spans.
        let r = Regex::new("^(a{1,100}){1,100}$").unwrap();
        let mut bang = vec![b'a'; 4000];
        bang.push(b'!');
        assert!(r.captures(&bang).is_none()); // aquece
        let best = (0..5)
            .map(|_| {
                let t = std::time::Instant::now();
                assert!(r.captures(&bang).is_none());
                t.elapsed()
            })
            .min()
            .unwrap();
        assert!(best.as_millis() < 5, "captures anchored no-match took {best:?}");
        let big = vec![b'a'; 4000];
        assert_eq!(r.captures(&big).unwrap(), vec![Some((0, 4000)), Some((3900, 4000))]);
    }

    #[test]
    fn captures_unanchored_no_match_capped_attempt_is_cheap() {
        // The capped attempt (4,096 steps) must not seed the DSU from a
        // Count copy: that cost ~320 µs before the DFA gate, more than
        // the whole proof. Without the DSU the enumeration stays exact
        // (visited prunes the same) and the abort falls back to the DFA.
        let r = Regex::new("(a{1,100}){1,100}$").unwrap();
        let mut bang = vec![b'a'; 4000];
        bang.push(b'!');
        assert!(r.captures(&bang).is_none()); // warm up the DFA
        let best = (0..5)
            .map(|_| {
                let t = std::time::Instant::now();
                assert!(r.captures(&bang).is_none());
                t.elapsed()
            })
            .min()
            .unwrap();
        assert!(best.as_micros() < 150, "captures unanchored no-match took {best:?}");
    }

    #[test]
    fn mixed_greediness_counted_collapse_verdict_exact() {
        // Mixed greediness (inner lazy / outer greedy and vice versa):
        // the language is the same as the collapsed one; only priority
        // changes, and priority does not affect the verdict. Spans follow
        // the captures program (no collapse), checked against the baseline.
        let lazy_inner = Regex::new("^(a{1,100}?){1,100}$").unwrap();
        assert_eq!(
            lazy_inner.captures(b"aaaaaaa").unwrap(),
            vec![Some((0, 7)), Some((6, 7))]
        );
        let lazy_outer = Regex::new("^(a{1,100}){1,100}?$").unwrap();
        assert_eq!(
            lazy_outer.captures(b"aaaaaaa").unwrap(),
            vec![Some((0, 7)), Some((0, 7))]
        );
        assert_eq!(
            lazy_outer.captures(&[b'a'; 150]).unwrap(),
            vec![Some((0, 150)), Some((100, 150))]
        );
        let mut bang = vec![b'a'; 4000];
        bang.push(b'!');
        for r in [&lazy_inner, &lazy_outer] {
            assert!(!r.is_match(&bang));
            assert!(r.captures(&bang).is_none());
            let best = (0..5)
                .map(|_| {
                    let t = std::time::Instant::now();
                    assert!(r.captures(&bang).is_none());
                    t.elapsed()
                })
                .min()
                .unwrap();
            assert!(best.as_millis() < 5, "mixed-greediness no-match took {best:?}");
        }
        // Non-contiguous totals stay rejected: 5 is not a total of (a{2}){2,3}.
        assert!(!m("^(?:a{2,2}?){2,3}$", "aaaaa"));
        assert!(m("^(?:a{2,2}?){2,3}$", "aaaaaa"));
    }

    #[test]
    fn rejects_non_linear_constructs() {
        assert!(Regex::new("(a)\\1").is_err());
        assert!(Regex::new("a(?=b)").is_err());
        assert!(Regex::new("(?<!a)b").is_err());
        assert!(Regex::new("a{1001}").is_err());
        assert!(Regex::new(&"(".repeat(200)).is_err());
    }

    #[test]
    fn redos_patterns_are_linear() {
        let evil = [
            "(a+)+$",
            "(a|aa)+$",
            "(a|a?)+$",
            "(.*a){12}",
            "^(([a-z])+.)+[A-Z]([a-z])+$",
        ];
        let input = "a".repeat(50_000) + "!";
        for p in evil {
            let r = Regex::new(p).unwrap();
            let t = std::time::Instant::now();
            let _ = r.is_match(input.as_bytes());
            let _ = r.captures(input.as_bytes());
            assert!(t.elapsed().as_secs() < 5, "{p} took {:?}", t.elapsed());
        }
    }

    #[test]
    fn unicode_and_bytes() {
        assert!(m("é", "café"));
        assert!(m("(?i)É", "café"));
        assert!(m("[à-ü]", "über"));
        assert!(m("\\xe9", "caf\u{e9}"));
        assert!(Regex::new("\\xe9").unwrap().is_match(b"caf\xe9"));
        assert!(m("(?i)select", "\u{17f}elect"));
        assert!(m("[\\x{2018}\\x{2019}]", "it\u{2019}s"));
    }

    #[test]
    fn case_fold_closure_inside_classes() {
        // P2 defect: case-fold closure was not applied inside classes
        // ((?i)[a-z], (?i)\\w, (?i)[s]cript did not match U+017F/U+212A;
        // Go/PCRE2 match). The literal (?i)s already matched.
        assert!(m("(?i)[a-z]", "\u{17f}"));
        assert!(m("(?i)[a-z]", "\u{212a}"));
        assert!(m("(?i)\\w", "\u{17f}"));
        assert!(m("(?i)\\w", "\u{212a}"));
        assert!(m("(?i)[s]cript", "\u{17f}cript"));
        assert!(m("(?i)[k]", "\u{212a}"));
        assert!(m("(?i)[\u{17f}]", "s"));
        assert!(m("(?i)[\u{17f}]", "S"));
        assert!(m("(?i)[\u{212a}]", "k"));
        assert!(m("(?i)[\u{212a}]", "K"));
        assert!(m("(?i)\u{17f}", "s"));
        assert!(m("(?i)\u{212a}", "K"));
        assert!(m("(?i)[[:alpha:]]", "\u{17f}"));
        assert!(m("(?i)[\\w]", "\u{17f}"));
        // Negated classes: closure comes before negation.
        assert!(!m("^(?i)[^s]$", "\u{17f}"));
        assert!(!m("^(?i)[^s]$", "S"));
        assert!(m("^(?i)[^s]$", "a"));
        assert!(!m("^(?i)[^a-z]$", "\u{17f}"));
        assert!(!m("^(?i)[^a-z]$", "\u{212a}"));
        assert!(!m("^(?i)\\W$", "\u{17f}"));
        assert!(m("^(?i)\\W$", " "));
        assert!(!m("^(?i)[\\W]$", "\u{17f}"));
        assert!(!m("^(?i)[[:^lower:]]$", "a"));
        assert!(!m("^(?i)[[:^lower:]]$", "\u{17f}"));
        assert!(m("^(?i)[[:^lower:]]$", "1"));
    }

    #[test]
    fn negated_posix_fold_closure_before_negation() {
        // Go/RE2: (?i)[[:^lower:]] does not match A (fold before
        // negating); without (?i) it matches. Same for upper/alpha/
        // xdigit and combinations.
        assert!(!m("(?i)[[:^lower:]]", "A"));
        assert!(!m("(?i)[[:^lower:]]", "a"));
        assert!(m("(?i)[[:^lower:]]", "1"));
        assert!(m("[[:^lower:]]", "A"));
        assert!(!m("(?i)[[:^upper:]]", "a"));
        assert!(!m("(?i)[[:^upper:]]", "A"));
        assert!(!m("(?i)[[:^alpha:]]", "A"));
        assert!(m("(?i)[[:^alpha:]]", "1"));
        assert!(!m("(?i)[[:^xdigit:]]", "F"));
        assert!(m("(?i)[[:^xdigit:]]", "g"));
        assert!(m("(?i)[[:^xdigit:]]", "G"));
        assert!(m("(?i)[[:^lower:]b]", "b"));
        assert!(m("(?i)[[:^lower:]b]", "B"));
        assert!(!m("(?i)[[:^lower:]b]", "a"));
        assert!(m("(?i)[^[:^lower:]]", "a"));
        assert!(m("(?i)[^[:^lower:]]", "A"));
        assert!(!m("(?i)[^[:^lower:]]", "1"));
        assert!(m("(?i)[[:lower:]]", "A"));
    }

    #[test]
    fn capture_arity_group_under_zero_repeat() {
        // Go: (a){0}b has 2 groups (0 and 1=None), not 1.
        let c = Regex::new("(a){0}b").unwrap().captures(b"b").unwrap();
        assert_eq!(c, vec![Some((0, 1)), None]);
        let c = Regex::new("(a){0,0}b").unwrap().captures(b"b").unwrap();
        assert_eq!(c, vec![Some((0, 1)), None]);
        let c = Regex::new("((a)){0}b").unwrap().captures(b"b").unwrap();
        assert_eq!(c, vec![Some((0, 1)), None, None]);
        let c = Regex::new("(a){0}(b)").unwrap().captures(b"b").unwrap();
        assert_eq!(c, vec![Some((0, 1)), None, Some((0, 1))]);
        let c = Regex::new("((a){0})b").unwrap().captures(b"b").unwrap();
        assert_eq!(c, vec![Some((0, 1)), Some((0, 0)), None]);
        let c = Regex::new("(a){0}").unwrap().captures(b"").unwrap();
        assert_eq!(c, vec![Some((0, 0)), None]);
    }

    #[test]
    fn counted_repeat_compact_semantics() {
        // Collapse/Count must not change verdict or spans: lexicographic
        // partition of the expanded form, non-contiguous totals rejected,
        // mixed greediness likewise. Values checked against Go/baseline.
        let c = Regex::new("(a{2,3}){2,3}b").unwrap().captures(b"aaaaab").unwrap();
        assert_eq!(c, vec![Some((0, 6)), Some((3, 5))]);
        let c = Regex::new("(a{3,5}){2,4}$").unwrap().captures(b"aaaaaaa").unwrap();
        assert_eq!(c, vec![Some((0, 7)), Some((4, 7))]);
        assert!(m("(a{2}){2,3}$", "aaaaa")); // matches at 1..5
        assert_eq!(f("(a{2}){2,3}$", "aaaaa"), Some((1, 5)));
        assert!(!m("^(?:a{2}){2,3}$", "aaaaa")); // 5 is not a reachable total
        assert!(m("^(?:a{2}){2,3}$", "aaaaaa"));
        assert!(!m("^(?:a{3,5}){2,4}$", "aaaaaaa".get(..5).unwrap()));
        assert!(m("^(?:a{3,5}){2,4}$", "aaaaaaa"));
        let big = vec![b'a'; 4000];
        let r = Regex::new("(a{1,100}){1,100}$").unwrap();
        assert_eq!(r.captures(&big).unwrap(), vec![Some((0, 4000)), Some((3900, 4000))]);
        let mut bang = big.clone();
        bang.push(b'!');
        assert!(!r.is_match(&bang));
        assert!(r.captures(&bang).is_none());
        let ra = Regex::new("^(a{1,100}){1,100}$").unwrap();
        assert!(ra.is_match(&big));
        assert!(!ra.is_match(&bang));
        assert!(ra.captures(&bang).is_none());
        // Simple Count (no nesting) and lazy.
        assert_eq!(f("a{16,100}b", &("a".repeat(50) + "b")), Some((0, 51)));
        assert_eq!(f("a{16,100}?b", &("a".repeat(50) + "b")), Some((0, 51)));
        assert!(!m("^a{16,100}$", &"a".repeat(15)));
        assert!(m("^a{16,100}$", &"a".repeat(100)));
        assert!(!m("^a{16,100}$", &"a".repeat(101)));
    }

    #[test]
    fn unbounded_count_semantics() {
        // Unbounded atom repetition compiles to a native Count in the
        // compact program; verdicts and spans must match the expanded
        // program (greedy descending, lazy ascending enumeration).
        let c = Regex::new("(a+)(b*)").unwrap().captures(b"aabbb").unwrap();
        assert_eq!(c, vec![Some((0, 5)), Some((0, 2)), Some((2, 5))]);
        let c = Regex::new("(a+?)b").unwrap().captures(b"aaab").unwrap();
        assert_eq!(c, vec![Some((0, 4)), Some((0, 3))]);
        let c = Regex::new("(a*?)b").unwrap().captures(b"aaab").unwrap();
        assert_eq!(c, vec![Some((0, 4)), Some((0, 3))]);
        let c = Regex::new(r"(\w+)@(\w+)")
            .unwrap()
            .captures(b"mail: bob@example")
            .unwrap();
        assert_eq!(c[1], Some((6, 9)));
        assert_eq!(c[2], Some((10, 17)));
        assert!(m("^a+$", "aaa"));
        assert!(!m("^a+$", "aaab"));
        assert!(m("^[0-9]*$", ""));
        assert_eq!(f("a+b", "aaab"), Some((0, 4)));
        assert_eq!(f("a+?b", "aaab"), Some((0, 4)));
        // Large capture: Count enumeration, not one frame per byte.
        let big = vec![b'a'; 1 << 20];
        let c = Regex::new("(a+)").unwrap().captures(&big).unwrap();
        assert_eq!(c[0], Some((0, 1 << 20)));
    }

    #[test]
    fn dfa_thrash_negative_memory() {
        // A zero budget forces DFA thrash; the negative memory records
        // the length and repetitions go straight to the exact fallback,
        // with the same verdict. A short matching input stays exact.
        let r = Regex::with_limits(b"(a|b)*a(a|b){23}c", DEFAULT_PROG_LIMIT, 0)
            .unwrap()
            .without_prefilter();
        let mut seed = 7u64;
        let body: Vec<u8> = (0..20_000)
            .map(|_| {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                if (seed >> 33) & 1 == 0 {
                    b'a'
                } else {
                    b'b'
                }
            })
            .collect();
        assert!(!r.is_match(&body));
        assert!(!r.is_match(&body));
        assert!(r.captures(&body).is_none());
        {
            let pool = r.pool[pool_shard_idx()].0.lock().unwrap();
            assert!(
                pool.iter().any(|c| c.dfa_thrash_min_len == Some(body.len())),
                "thrash not recorded"
            );
        }
        let mut yes = vec![b'a'];
        yes.extend(vec![b'b'; 23]);
        yes.push(b'c');
        assert!(r.is_match(&yes));
        assert_eq!(r.captures(&yes).unwrap()[0], Some((0, 25)));
    }

    #[test]
    fn prefilter_is_sound() {
        let r = Regex::new("(?i)union\\s+(all\\s+)?select").unwrap();
        assert!(r.has_prefilter());
        assert!(r.is_match(b"1 UNION ALL SELECT 2"));
        assert!(!r.is_match(b"onion select"));
    }
}

#[cfg(test)]
mod go_divergence_tests {
    //! Found by differential testing against Go 1.24 regexp: Go's alternation
    //! prefix factoring compares literals without their case-fold flag, so it
    //! returns wrong answers for these patterns. CORUS returns the correct ones.
    use super::Regex;

    #[test]
    fn fold_flag_is_respected_in_alternations() {
        // Go reports a match of "a" (wrong: needs "aa" or "A").
        assert!(!Regex::new("(?i:a)a|A").unwrap().is_match(b"a"));
        // Go reports no match (wrong: (?i:B) matches "b").
        assert!(Regex::new("B|(?i:B)()").unwrap().is_match(b"b"));
        // Go reports an empty match at 0 (wrong: (?i:b) matches "b").
        assert_eq!(Regex::new("B|(?i:b|)").unwrap().find(b"b"), Some((0, 1)));
        // Go reports no match (wrong: [Aa] matches "a").
        assert!(Regex::new("A[[_]|[Aa]").unwrap().is_match(b"a"));
    }
}
