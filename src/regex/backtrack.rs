//! Bounded backtracker (RE2/Go "bitstate" style) for the Pike VM's worst
//! cases: programs with many instructions (nested bounded repetition
//! expands to tens of thousands) or DFA-thrashing alternations.
//!
//! Depth-first search in priority order, so the first match found is the
//! leftmost-first one, with the same captures the Pike VM would report.
//! A visited set over (instruction, position) pairs bounds the work:
//! each pair is explored at most once, so the search is O(program x input)
//! steps and can never blow up exponentially (no ReDoS). It is only used
//! when that product fits the entry cap below and a step cap is enforced
//! as well; on abort the caller falls back to the DFA / Pike VM, which
//! decide exactly. The transaction deadline is checked throughout.
//!
//! Visited representation: a bitmap (entries/8 bytes, up to 32 MiB) for
//! full searches, but a sparse open-addressing set for step-capped first
//! attempts, where touched pairs are bounded by the cap: allocating and
//! zeroing a 10 MiB bitmap to find a greedy match in ~8k steps was the
//! dominant cost of the matching case (~250 us/op).
//!
//! Memory: every transient allocation of a search -- visited set
//! (sparse table or bitmap), frame stack, Count DSUs and run caches --
//! is reserved from a process-wide budget (`CorusBacktrackMemoryLimit`,
//! 64 MiB by default) with a per-call ceiling. A refused reservation
//! aborts the search and the exact fallback (DFA / Pike VM) decides, so
//! concurrency cannot multiply backtracker memory. Reservations are
//! monotonic within a search (a grown sparse table's old allocation
//! stays charged until the search ends): conservative, never under.
//!
//! Count instructions (compact program): counted repetition of a
//! single-byte atom is enumerated lazily in priority order (greedy:
//! descending count, lazy: ascending), exactly the order the expanded
//! quest chain explores. A DSU "next unvisited position" structure per
//! continuation pc skips counts whose continuation state was already
//! explored (the same pruning the visited set applies everywhere), so
//! total enumeration work stays O(program x input), not
//! O(entries x count range).

use super::compile::{Inst, Program};
use super::pikevm::{look_ok, NONE};
use crate::budget::{expired, Timeout};
use std::sync::atomic::{AtomicUsize, Ordering};

/// Maximum (instruction x position) pairs: visited bitmap of 32 MiB.
pub const MAX_ENTRIES: usize = 1 << 28;
/// Step cap: aborting is always safe (the caller falls back), so this
/// only trades a bounded amount of wasted work for the fast path.
pub const MAX_STEPS: u64 = 1 << 27;
/// Memory one search may reserve when it is the only fast path
/// (expansion-heavy or compact programs: the Pike VM is far slower on
/// the expanded program there).
pub const MAX_CALL_BYTES: usize = 32 << 20;
/// Memory one search may reserve when the Pike VM is a fine alternative
/// (every other program): a late match in a large input would otherwise
/// grow the visited set to `insts x len` bits for no speed gain, so the
/// search gives up after 1 MiB and the Pike VM (O(program) memory)
/// finishes.
pub const SMALL_CALL_BYTES: usize = 1 << 20;

/// Bytes reserved by every running backtracker search of the process.
static GLOBAL_BYTES: AtomicUsize = AtomicUsize::new(0);
/// Process-wide ceiling for those bytes (CorusBacktrackMemoryLimit).
static GLOBAL_CAP: AtomicUsize = AtomicUsize::new(64 << 20);

/// Sets the process-wide ceiling for transient backtracker memory.
pub fn set_global_cap(bytes: usize) {
    GLOBAL_CAP.store(bytes.max(1 << 20), Ordering::Relaxed);
}

/// Bytes currently reserved by running searches (for tests and metrics).
pub fn global_bytes() -> usize {
    GLOBAL_BYTES.load(Ordering::Relaxed)
}

/// Memory reserved by one search; released when the search ends.
struct Reservation {
    bytes: usize,
    cap: usize,
}

impl Reservation {
    fn grow(&mut self, n: usize) -> bool {
        if self.bytes + n > self.cap {
            return false;
        }
        let before = GLOBAL_BYTES.fetch_add(n, Ordering::Relaxed);
        if before + n > GLOBAL_CAP.load(Ordering::Relaxed) {
            GLOBAL_BYTES.fetch_sub(n, Ordering::Relaxed);
            return false;
        }
        self.bytes += n;
        true
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        GLOBAL_BYTES.fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

const RESTORE: u32 = u32::MAX;
const COUNT_ALT: u32 = u32::MAX - 1;

#[derive(Clone, Copy)]
struct Frame {
    pc: u32,
    pos: u32,
    /// RESTORE: slot to restore (pos holds the old value).
    /// COUNT_ALT: the Count instruction pc (pos = entry position,
    /// aux2 = next count to try, as i64 offset encoded in u32 bits).
    aux: u32,
    aux2: u32,
}

enum Visited {
    Bitmap(Vec<u64>),
    /// Open addressing, stores idx+1 (0 = empty). Grows on demand.
    Sparse {
        slots: Vec<u32>,
        len: usize,
        entries: usize,
    },
}

impl Visited {
    /// `None` when the memory budget refuses the initial allocation.
    #[cfg(test)]
    fn new(entries: usize, step_cap: u64, res: &mut Reservation) -> Option<Visited> {
        Self::with_hint(entries, step_cap, res, false)
    }
    fn with_hint(entries: usize, step_cap: u64, res: &mut Reservation, sparse_hint: bool) -> Option<Visited> {
        // Sparse for step-capped first attempts over a large entry
        // space (touched pairs are bounded by the cap; zeroing a
        // multi-MiB bitmap to find a greedy match in a few thousand
        // steps was the dominant cost) and for exact searches whose
        // bitmap would exceed 8 MiB (the table then grows only with
        // touched pairs, converts to a bitmap when that is smaller,
        // and the per-call ceiling aborts to the Pike VM). Other exact
        // searches take the bitmap directly: bit tests beat hash
        // probes when most pairs are touched.
        if entries > (1 << 20) && (sparse_hint || step_cap <= (entries / 32) as u64 || entries / 8 > (8 << 20)) {
            if !res.grow((1 << 12) * 4) {
                return None;
            }
            Some(Visited::Sparse {
                slots: vec![0; 1 << 12],
                len: 0,
                entries,
            })
        } else {
            let words = entries.div_ceil(64);
            if !res.grow(words * 8) {
                return None;
            }
            Some(Visited::Bitmap(vec![0u64; words]))
        }
    }
    #[inline]
    fn contains(&self, idx: usize) -> bool {
        match self {
            Visited::Bitmap(b) => b[idx / 64] >> (idx % 64) & 1 == 1,
            Visited::Sparse { slots, .. } => {
                let mask = slots.len() - 1;
                let mut i = (idx as u32).wrapping_mul(0x9E3779B1) as usize & mask;
                loop {
                    let v = slots[i];
                    if v == 0 {
                        return false;
                    }
                    if v as usize == idx + 1 {
                        return true;
                    }
                    i = (i + 1) & mask;
                }
            }
        }
    }
    /// `Some(true)` if newly inserted, `Some(false)` if already
    /// present, `None` if the memory budget refused growth (abort).
    #[inline]
    fn insert(&mut self, idx: usize, res: &mut Reservation) -> Option<bool> {
        match self {
            Visited::Bitmap(b) => {
                let bit = 1u64 << (idx % 64);
                if b[idx / 64] & bit != 0 {
                    return Some(false);
                }
                b[idx / 64] |= bit;
                Some(true)
            }
            Visited::Sparse { slots, len, entries } => {
                // Convert to a bitmap once the sparse table would exceed
                // it (hash probes then cost more than bit tests), but
                // never allocate a bitmap over the 8 MiB ceiling here:
                // beyond it the sparse table, bounded by the step cap
                // that selected it, stays the smaller resident set.
                if *len > (1 << 18) && *entries / 8 < slots.len() * 4 && *entries / 8 <= (8 << 20) {
                    if !res.grow(entries.div_ceil(64) * 8) {
                        return None;
                    }
                    let mut b = vec![0u64; entries.div_ceil(64)];
                    for &v in slots.iter() {
                        if v != 0 {
                            let i = v as usize - 1;
                            b[i / 64] |= 1u64 << (i % 64);
                        }
                    }
                    *self = Visited::Bitmap(b);
                    return self.insert(idx, res);
                }
                if (*len + 1) * 10 > slots.len() * 7 {
                    if !res.grow(slots.len() * 4) {
                        return None;
                    }
                    let mut bigger = vec![0u32; slots.len() * 2];
                    let mask = bigger.len() - 1;
                    for &v in slots.iter() {
                        if v != 0 {
                            let mut i = (v - 1).wrapping_mul(0x9E3779B1) as usize & mask;
                            while bigger[i] != 0 {
                                i = (i + 1) & mask;
                            }
                            bigger[i] = v;
                        }
                    }
                    *slots = bigger;
                }
                let mask = slots.len() - 1;
                let mut i = (idx as u32).wrapping_mul(0x9E3779B1) as usize & mask;
                loop {
                    let v = slots[i];
                    if v == 0 {
                        slots[i] = idx as u32 + 1;
                        *len += 1;
                        return Some(true);
                    }
                    if v as usize == idx + 1 {
                        return Some(false);
                    }
                    i = (i + 1) & mask;
                }
            }
        }
    }
    #[cfg(test)]
    fn bytes(&self) -> usize {
        match self {
            Visited::Bitmap(b) => b.len() * 8,
            Visited::Sparse { slots, .. } => slots.len() * 4,
        }
    }
}

/// DSU over positions 0..=n (stored +1; 0 and n+2 are sentinels) to find
/// the nearest unvisited position in one direction. `greedy` searches
/// downward (predecessor), lazy upward (successor).
struct Dsu {
    parent: Vec<u32>,
    greedy: bool,
}

impl Dsu {
    fn new(npos: usize, greedy: bool) -> Dsu {
        Dsu {
            parent: (0..=(npos + 1) as u32).collect(),
            greedy,
        }
    }
    fn find(&mut self, x: u32) -> u32 {
        // iterative path compression; x is a stored index (pos+1 or sentinel)
        let mut root = x;
        while self.parent[root as usize] != root {
            root = self.parent[root as usize];
        }
        let mut cur = x;
        while self.parent[cur as usize] != root {
            let nxt = self.parent[cur as usize];
            self.parent[cur as usize] = root;
            cur = nxt;
        }
        root
    }
    fn remove(&mut self, pos: usize) {
        let x = pos as u32 + 1;
        let rep = if self.greedy {
            self.find(x - 1)
        } else {
            self.find(x + 1)
        };
        self.parent[x as usize] = rep;
    }
    /// Nearest unvisited position <= pos (greedy) or >= pos (lazy).
    /// Positions visited through other paths are deleted lazily here
    /// (each position is removed once), so DSU creation is O(1)-ish
    /// instead of seeding from the whole visited set per Count copy.
    fn nearest(&mut self, pos: usize, visited: &Visited, pc: usize, npos: usize) -> Option<usize> {
        loop {
            let x = pos as u32 + 1;
            let r = self.find(x);
            if r == 0 || r as usize > self.parent.len() - 2 {
                return None;
            }
            let p = r as usize - 1;
            if visited.contains(pc * npos + p) {
                self.remove(p);
                continue;
            }
            return Some(p);
        }
    }
}

pub fn eligible(prog: &Program, input: &[u8]) -> bool {
    prog.insts
        .len()
        .checked_mul(input.len() + 1)
        .is_some_and(|n| n <= MAX_ENTRIES)
}

/// Eligibility for a step-capped search whose visited set is sparse:
/// touched pairs are bounded by the step cap (and the byte ceiling),
/// not by the entry space, so the only hard limit is that a pair
/// index fits the sparse set's u32 slot. This removes the cliff
/// where a program x input product just over MAX_ENTRIES fell back
/// to an O(program x input) Pike VM walk even though the greedy
/// anchored match needs only O(input + program) steps.
pub fn eligible_capped(prog: &Program, input: &[u8]) -> bool {
    prog.insts
        .len()
        .checked_mul(input.len() + 1)
        .is_some_and(|n| n <= u32::MAX as usize)
}

/// Pushes a frame, reserving stack growth from the budget first: a
/// `\\w+` over 1 MiB of input would otherwise stack ~16 MiB of frames
/// per concurrent search, unbounded. Consecutive frames for the same
/// pc at consecutive positions (the exit frame of a greedy loop, once
/// per iteration) are run-length compressed into the top frame
/// (`aux2` counts the extra positions below `pos`): same DFS order,
/// O(1) stack for a loop. Restore/Count frames never compress (their
/// `pos`/`aux2` mean something else), and a Save inside the loop puts
/// a Restore frame between exits, which also prevents compression --
/// capture state then differs per iteration and must be kept.
#[inline]
fn push(stack: &mut Vec<Frame>, fr: Frame, res: &mut Reservation) -> bool {
    if fr.pc < COUNT_ALT {
        if let Some(top) = stack.last_mut() {
            if top.pc == fr.pc && top.aux == fr.aux && fr.pos == top.pos + 1 {
                top.pos = fr.pos;
                top.aux2 += 1;
                return true;
            }
        }
    }
    if stack.len() == stack.capacity() {
        let add = stack.capacity().max(256);
        if !res.grow(add * std::mem::size_of::<Frame>()) {
            return false;
        }
        stack.reserve_exact(add);
    }
    stack.push(fr);
    true
}

/// `Ok(Some(matched))` is exact; `Ok(None)` means the step cap or the
/// memory budget aborted the search and the caller must decide another
/// way. `caps` receives slot positions on a match (pass an empty slice
/// for plain is-match). `byte_cap` is [`MAX_CALL_BYTES`] or
/// [`SMALL_CALL_BYTES`].
pub fn search(prog: &Program, input: &[u8], caps: &mut [u32], byte_cap: usize) -> Result<Option<bool>, Timeout> {
    search_capped(prog, input, caps, MAX_STEPS, byte_cap)
}

/// Like [`search`] with an explicit step cap: a cheap first attempt for
/// large programs, where a greedy match is found in few steps but a
/// no-match proof belongs to the DFA.
pub fn search_capped(
    prog: &Program,
    input: &[u8],
    caps: &mut [u32],
    step_cap: u64,
    byte_cap: usize,
) -> Result<Option<bool>, Timeout> {
    search_range(prog, input, caps, step_cap, byte_cap, None)
}

/// Anchored search at exactly `start` (assertions still see the full
/// input context). Used after the DFA has proven the earliest match
/// start: extraction then costs one DFS from that start instead of
/// restarting at every position. Step-capped and sparse-visited;
/// abort (`Ok(None)`) falls back to the exact unanchored search.
pub fn search_anchored(
    prog: &Program,
    input: &[u8],
    start: usize,
    caps: &mut [u32],
    step_cap: u64,
    byte_cap: usize,
) -> Result<Option<bool>, Timeout> {
    search_range(prog, input, caps, step_cap, byte_cap, Some(start))
}

fn search_range(
    prog: &Program,
    input: &[u8],
    caps: &mut [u32],
    step_cap: u64,
    byte_cap: usize,
    anchored_start: Option<usize>,
) -> Result<Option<bool>, Timeout> {
    let npos = input.len() + 1;
    let entries = prog.insts.len() * npos;
    let mut res = Reservation {
        bytes: 0,
        cap: byte_cap.min(MAX_CALL_BYTES),
    };
    let Some(mut visited) = Visited::with_hint(entries, step_cap, &mut res, anchored_start.is_some()) else {
        return Ok(None);
    };
    let nslots = caps.len().min(prog.nslots);
    if !res.grow(nslots * 4) {
        return Ok(None);
    }
    let mut cur_caps = vec![NONE; nslots];
    let mut stack: Vec<Frame> = Vec::new();
    let mut steps: u64 = 0;
    // Count support, allocated only for compact programs.
    let mut dsus: Vec<Option<Dsu>> = Vec::new();
    let mut runs: Vec<Option<Vec<u32>>> = Vec::new();
    let mut run_bytes: usize = 0;
    if prog.has_count {
        if !res.grow(
            prog.insts.len() * 2 * std::mem::size_of::<Option<Dsu>>()
                + prog.sets.len() * std::mem::size_of::<Option<Vec<u32>>>(),
        ) {
            return Ok(None);
        }
        dsus = (0..prog.insts.len() * 2).map(|_| None).collect();
        runs = (0..prog.sets.len()).map(|_| None).collect();
    }
    let (first_start, last_start) = match anchored_start {
        Some(s) => (s.min(input.len()), s.min(input.len())),
        None if prog.anchored => (0, 0),
        None => (0, input.len()),
    };
    for start in first_start..=last_start {
        for c in cur_caps.iter_mut() {
            *c = NONE;
        }
        stack.clear();
        if !push(
            &mut stack,
            Frame {
                pc: prog.start,
                pos: start as u32,
                aux: 0,
                aux2: 0,
            },
            &mut res,
        ) {
            return Ok(None);
        }
        while let Some(fr) = stack.pop() {
            if fr.pc < COUNT_ALT && fr.aux2 > 0 {
                // Compressed run: the positions below stay on the stack,
                // explored after this branch, exactly as uncompressed.
                stack.push(Frame {
                    pc: fr.pc,
                    pos: fr.pos - 1,
                    aux: fr.aux,
                    aux2: fr.aux2 - 1,
                });
            }
            if fr.pc == RESTORE {
                if (fr.aux as usize) < nslots {
                    cur_caps[fr.aux as usize] = fr.pos;
                }
                continue;
            }
            let (mut pc, mut pos) = if fr.pc == COUNT_ALT {
                // Resume count enumeration for Count inst fr.aux entered at fr.pos.
                steps += 1;
                if steps > step_cap {
                    return Ok(None);
                }
                let (set, min, max, greedy, next) = match prog.insts[fr.aux as usize] {
                    Inst::Count {
                        set,
                        min,
                        max,
                        greedy,
                        next,
                    } => (set, min, max, greedy, next),
                    _ => return Ok(None),
                };
                let entry = fr.pos as usize;
                let Some(run) = run_len(prog, input, set, entry, max, &mut runs, &mut run_bytes, &mut res)? else {
                    return Ok(None);
                };
                let hi = run.min(max);
                if hi < min {
                    continue;
                }
                let mut k = fr.aux2 as i64;
                // DSU is created lazily here, not on Count entry: a greedy
                // match pushes alt frames it never pops, and seeding a DSU
                // per Count copy (O(positions) each) dominated that path.
                // Step-capped first attempts (cap <= 1<<12, the compact
                // capped attempt) skip seeding entirely: seeding ~100
                // copies over 4,001 positions cost ~320 us, more than the
                // whole attempt budget. Enumeration without the DSU is
                // still exact -- the visited set prunes the same
                // continuations, just one step later -- and the step cap
                // bounds the extra work before the exact fallback.
                if step_cap > (1 << 12) && dsus[next as usize * 2 + greedy as usize].is_none() {
                    if !res.grow((npos + 2) * 4) {
                        return Ok(None);
                    }
                    dsus[next as usize * 2 + greedy as usize] = Some(Dsu::new(npos, greedy));
                }
                // Skip counts whose continuation (next, entry+k) is visited.
                if let Some(dsu) = &mut dsus[next as usize * 2 + greedy as usize] {
                    if greedy {
                        let want = entry + k as usize;
                        match dsu.nearest(want, &visited, next as usize, npos) {
                            Some(p) if p >= entry + min as usize => k = (p - entry) as i64,
                            _ => continue,
                        }
                    } else {
                        let want = entry + k as usize;
                        match dsu.nearest(want, &visited, next as usize, npos) {
                            Some(p) if p <= entry + hi as usize => k = (p - entry) as i64,
                            _ => continue,
                        }
                    }
                }
                if k < min as i64 || k > hi as i64 {
                    continue;
                }
                let next_k = if greedy { k - 1 } else { k + 1 };
                if next_k >= min as i64
                    && next_k <= hi as i64
                    && !push(
                        &mut stack,
                        Frame {
                            pc: COUNT_ALT,
                            pos: fr.pos,
                            aux: fr.aux,
                            aux2: next_k as u32,
                        },
                        &mut res,
                    )
                {
                    return Ok(None);
                }
                (next, entry + k as usize)
            } else {
                (fr.pc, fr.pos as usize)
            };
            loop {
                steps += 1;
                if steps > step_cap {
                    return Ok(None);
                }
                if steps & 4095 == 0 && expired() {
                    return Err(Timeout);
                }
                let idx = pc as usize * npos + pos;
                match visited.insert(idx, &mut res) {
                    Some(true) => {}
                    Some(false) => break,
                    None => return Ok(None),
                }
                if prog.has_count {
                    for g in 0..2 {
                        if let Some(dsu) = dsus.get_mut(pc as usize * 2 + g).and_then(|d| d.as_mut()) {
                            dsu.remove(pos);
                        }
                    }
                }
                match prog.insts[pc as usize] {
                    Inst::Match => {
                        caps[..nslots].copy_from_slice(&cur_caps);
                        return Ok(Some(true));
                    }
                    Inst::Byte { b, next } => {
                        if input.get(pos) == Some(&b) {
                            pc = next;
                            pos += 1;
                        } else {
                            break;
                        }
                    }
                    Inst::Set { set, next } => {
                        if input.get(pos).is_some_and(|&x| prog.sets[set as usize].contains(x)) {
                            pc = next;
                            pos += 1;
                        } else {
                            break;
                        }
                    }
                    Inst::Count {
                        set,
                        min,
                        max,
                        greedy,
                        next,
                    } => {
                        let Some(run) = run_len(prog, input, set, pos, max, &mut runs, &mut run_bytes, &mut res)?
                        else {
                            return Ok(None);
                        };
                        let hi = run.min(max);
                        if hi < min {
                            break;
                        }
                        let first = if greedy { hi } else { min };
                        let next_k = if greedy { first as i64 - 1 } else { first as i64 + 1 };
                        if next_k >= min as i64
                            && next_k <= hi as i64
                            && !push(
                                &mut stack,
                                Frame {
                                    pc: COUNT_ALT,
                                    pos: pos as u32,
                                    aux: pc,
                                    aux2: next_k as u32,
                                },
                                &mut res,
                            )
                        {
                            return Ok(None);
                        }
                        pc = next;
                        pos += first as usize;
                    }
                    Inst::Split { x, y } => {
                        if !push(
                            &mut stack,
                            Frame {
                                pc: y,
                                pos: pos as u32,
                                aux: 0,
                                aux2: 0,
                            },
                            &mut res,
                        ) {
                            return Ok(None);
                        }
                        pc = x;
                    }
                    Inst::Save { slot, next } => {
                        let s = slot as usize;
                        if s < nslots {
                            if !push(
                                &mut stack,
                                Frame {
                                    pc: RESTORE,
                                    pos: cur_caps[s],
                                    aux: slot,
                                    aux2: 0,
                                },
                                &mut res,
                            ) {
                                return Ok(None);
                            }
                            cur_caps[s] = pos as u32;
                        }
                        pc = next;
                    }
                    Inst::Look { look, next } => {
                        if look_ok(look, input, pos) {
                            pc = next;
                        } else {
                            break;
                        }
                    }
                    Inst::Nop { next } => pc = next,
                }
            }
        }
    }
    Ok(Some(false))
}

/// Length of the run of `set` bytes starting at `pos`, capped at `max`.
/// Suffix-run arrays are cached per set (bounded total memory); beyond
/// the bound, scan forward (at most `max` <= 1000 bytes for bounded
/// counts, but unbounded counts only reach here with min >= 16 and the
/// scan is then bounded by the remaining input: still O(input) per
/// entry in the worst case, so unbounded sets always get a cache slot
/// if the budget allows, else the caller falls back via the step cap).
#[allow(clippy::too_many_arguments)]
fn run_len(
    prog: &Program,
    input: &[u8],
    set: u32,
    pos: usize,
    max: u32,
    runs: &mut [Option<Vec<u32>>],
    run_bytes: &mut usize,
    res: &mut Reservation,
) -> Result<Option<u32>, Timeout> {
    if let Some(r) = &runs[set as usize] {
        return Ok(Some(r[pos]));
    }
    let need = (input.len() + 1) * 4;
    if *run_bytes + need <= (8 << 20) {
        if !res.grow(need) {
            return Ok(None);
        }
        let s = &prog.sets[set as usize];
        let mut r = vec![0u32; input.len() + 1];
        for i in (0..input.len()).rev() {
            if i & 0xFFFF == 0 && expired() {
                return Err(Timeout);
            }
            if s.contains(input[i]) {
                r[i] = r[i + 1] + 1;
            }
        }
        let v = r[pos];
        *run_bytes += need;
        runs[set as usize] = Some(r);
        return Ok(Some(v));
    }
    // No cache slot: scan forward. The scan is not step-counted, so it
    // checks the deadline itself -- repeated resumes cannot turn it
    // into unbounded work past the transaction budget.
    let s = &prog.sets[set as usize];
    let mut n = 0u32;
    while n < max && input.get(pos + n as usize).is_some_and(|&b| s.contains(b)) {
        n += 1;
        if n & 0xFFFF == 0 && expired() {
            return Err(Timeout);
        }
    }
    Ok(Some(n))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::regex::{compile, parse, pikevm};

    #[test]
    fn visited_representation_by_cap() {
        let mut res = Reservation {
            bytes: 0,
            cap: MAX_CALL_BYTES,
        };
        // Huge entry space: sparse, tiny until touched.
        let v = Visited::new(80_000_000, 1 << 16, &mut res).unwrap();
        assert!(matches!(v, Visited::Sparse { .. }));
        assert!(v.bytes() <= 1 << 15);
        // Small spaces: bitmap.
        assert!(matches!(
            Visited::new(1 << 20, MAX_STEPS, &mut res).unwrap(),
            Visited::Bitmap(_)
        ));
        // Sparse insert/contains round-trip incl. growth.
        let mut v = Visited::new(80_000_000, 1 << 16, &mut res).unwrap();
        for i in (0..50_000usize).step_by(7) {
            assert_eq!(v.insert(i * 977 % 80_000_000, &mut res), Some(true));
            assert_eq!(v.insert(i * 977 % 80_000_000, &mut res), Some(false));
            assert!(v.contains(i * 977 % 80_000_000));
        }
        assert!(!v.contains(79_999_999));
        // A refused reservation is reported, never allocated past.
        let mut tiny = Reservation { bytes: 0, cap: 1024 };
        assert!(Visited::new(80_000_000, 1 << 16, &mut tiny).is_none());
        let mut v = Visited::new(1 << 20, MAX_STEPS, &mut res).unwrap();
        let mut tiny = Reservation { bytes: 0, cap: 0 };
        // bitmap insert needs no growth: still answers under a zero cap
        assert_eq!(v.insert(3, &mut tiny), Some(true));
    }

    /// The backtracker must agree with the Pike VM on verdict and on
    /// every capture slot, for patterns exercising priority, empty
    /// loops, assertions and counted repetition.
    #[test]
    fn agrees_with_pikevm() {
        let pats = [
            "a+",
            "(a|ab)(c|bcd)",
            "(a+)+$",
            "(a|aa)+$",
            "(a|a?)+$",
            "(.*a){3}",
            "x*",
            "(x*)*",
            "(x*)+y",
            "\\bor\\b",
            "(?m)^b$",
            "^a{2,3}$",
            "(a{1,5}){1,5}$",
            "(\\w+)@(\\w+)",
            "(?i)(union\\s+(all\\s+)?select)",
            "a|ab",
            "ab|a",
            "(a|b)*a(a|b){4}c",
            "((a)(b))",
            "(a)|(b)",
            "z{0,3}a",
            "(a+?)(a*)$",
            "[^a-z]+",
            "\\d+\\.\\d+",
        ];
        let inputs: &[&[u8]] = &[
            b"",
            b"a",
            b"aaaa",
            b"abcd",
            b"baaa",
            b"xyz",
            b"1 or 1",
            b"a\nb\nc",
            b"mail: bob@example",
            b"1 UNION ALL SELECT 2",
            b"abababac",
            b"123.45",
            b"aaaaaaaaaaaaaaaaaaaa!",
        ];
        for p in pats {
            let parsed = parse::parse(p.as_bytes()).unwrap();
            let prog = compile::compile(&parsed.hir, 400_000).unwrap();
            for input in inputs {
                let mut cache = pikevm::PikeCache::new(&prog);
                let mut want = vec![NONE; prog.nslots];
                let wm = pikevm::search(&prog, &mut cache, input, &mut want).unwrap();
                let mut got = vec![NONE; prog.nslots];
                let gm = search(&prog, input, &mut got, MAX_CALL_BYTES).unwrap();
                assert_eq!(gm, Some(wm), "{p} vs {input:?}");
                if wm {
                    assert_eq!(got, want, "caps {p} vs {input:?}");
                }
            }
        }
    }
}
