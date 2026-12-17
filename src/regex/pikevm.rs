//! Pike VM: NFA simulation with capture groups. O(n * m) worst case, no recursion
//! (explicit stack), no backtracking.

use super::compile::{Inst, Program};
use super::hir::{is_word, Look};
use crate::budget::{Ticker, Timeout};

pub const NONE: u32 = u32::MAX;

pub struct SparseSet {
    dense: Vec<u32>,
    sparse: Vec<u32>,
    len: usize,
}

impl SparseSet {
    pub fn new(n: usize) -> Self {
        SparseSet {
            dense: vec![0; n],
            sparse: vec![0; n],
            len: 0,
        }
    }
    #[inline]
    pub fn contains(&self, v: u32) -> bool {
        let i = self.sparse[v as usize] as usize;
        i < self.len && self.dense[i] == v
    }
    #[inline]
    pub fn insert(&mut self, v: u32) {
        self.dense[self.len] = v;
        self.sparse[v as usize] = self.len as u32;
        self.len += 1;
    }
    pub fn ensure(&mut self, n: usize) {
        if self.dense.len() < n {
            self.dense.resize(n, 0);
            self.sparse.resize(n, 0);
        }
    }
    #[inline]
    pub fn clear(&mut self) {
        self.len = 0;
    }
    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }
    #[inline]
    pub fn get(&self, i: usize) -> u32 {
        self.dense[i]
    }
}

struct Threads {
    set: SparseSet,
    slots: Vec<u32>,
}

enum Frame {
    Explore(u32),
    Restore(usize, u32),
}

pub struct PikeCache {
    clist: Threads,
    nlist: Threads,
    stack: Vec<Frame>,
    scratch: Vec<u32>,
}

impl PikeCache {
    pub fn new(prog: &Program) -> Self {
        let n = prog.insts.len();
        PikeCache {
            clist: Threads {
                set: SparseSet::new(n),
                slots: Vec::new(),
            },
            nlist: Threads {
                set: SparseSet::new(n),
                slots: Vec::new(),
            },
            stack: Vec::new(),
            scratch: vec![NONE; prog.nslots],
        }
    }
}

#[inline]
pub fn look_ok(look: Look, input: &[u8], at: usize) -> bool {
    let prev = if at > 0 { input.get(at - 1).copied() } else { None };
    let next = input.get(at).copied();
    match look {
        Look::StartText => at == 0,
        Look::EndText => at >= input.len(),
        Look::StartLine => at == 0 || prev == Some(b'\n'),
        Look::EndLine => at >= input.len() || next == Some(b'\n'),
        Look::WordB => prev.is_some_and(is_word) != next.is_some_and(is_word),
        Look::NotWordB => prev.is_some_and(is_word) == next.is_some_and(is_word),
    }
}

#[allow(clippy::too_many_arguments)]
fn add(
    prog: &Program,
    list: &mut Threads,
    stack: &mut Vec<Frame>,
    slots: &mut [u32],
    pc0: u32,
    at: usize,
    input: &[u8],
) {
    let nslots = slots.len();
    stack.push(Frame::Explore(pc0));
    while let Some(fr) = stack.pop() {
        match fr {
            Frame::Restore(i, v) => slots[i] = v,
            Frame::Explore(mut pc) => loop {
                if list.set.contains(pc) {
                    break;
                }
                list.set.insert(pc);
                match prog.insts[pc as usize] {
                    Inst::Nop { next } => pc = next,
                    Inst::Split { x, y } => {
                        stack.push(Frame::Explore(y));
                        pc = x;
                    }
                    Inst::Save { slot, next } => {
                        let s = slot as usize;
                        if s < nslots {
                            stack.push(Frame::Restore(s, slots[s]));
                            slots[s] = at as u32;
                        }
                        pc = next;
                    }
                    Inst::Look { look, next } => {
                        if look_ok(look, input, at) {
                            pc = next;
                        } else {
                            break;
                        }
                    }
                    Inst::Match | Inst::Byte { .. } | Inst::Set { .. } | Inst::Count { .. } => {
                        if nslots > 0 {
                            let base = pc as usize * nslots;
                            list.slots[base..base + nslots].copy_from_slice(slots);
                        }
                        break;
                    }
                }
            },
        }
    }
}

/// Leftmost-first search. `caps` receives slot positions (NONE = unset); pass an
/// empty slice for a plain is-match. Checks the transaction deadline every
/// few input positions (each position costs at most O(program size)).
pub fn search(prog: &Program, cache: &mut PikeCache, input: &[u8], caps: &mut [u32]) -> Result<bool, Timeout> {
    // Check the clock roughly every 2^20 thread steps.
    let every = ((1usize << 20) / prog.insts.len().max(1)).clamp(1, 4096) as u32;
    let mut ticker = Ticker::new(every);
    let nslots = caps.len().min(prog.nslots);
    let need = prog.insts.len() * nslots;
    if nslots > 0 && cache.clist.slots.len() < need {
        cache.clist.slots.resize(need, NONE);
        cache.nlist.slots.resize(need, NONE);
    }
    cache.clist.set.clear();
    cache.nlist.set.clear();
    let mut matched = false;
    let mut at = 0usize;
    loop {
        ticker.tick()?;
        if !matched && (at == 0 || !prog.anchored) {
            for s in cache.scratch[..nslots].iter_mut() {
                *s = NONE;
            }
            add(
                prog,
                &mut cache.clist,
                &mut cache.stack,
                &mut cache.scratch[..nslots],
                prog.start,
                at,
                input,
            );
        }
        if cache.clist.set.len() == 0 {
            break;
        }
        let byte = input.get(at).copied();
        let mut i = 0;
        while i < cache.clist.set.len() {
            let pc = cache.clist.set.get(i);
            i += 1;
            let next = match prog.insts[pc as usize] {
                Inst::Match => {
                    if nslots == 0 {
                        return Ok(true);
                    }
                    let base = pc as usize * nslots;
                    caps[..nslots].copy_from_slice(&cache.clist.slots[base..base + nslots]);
                    matched = true;
                    break;
                }
                Inst::Byte { b, next } if byte == Some(b) => next,
                Inst::Set { set, next } if byte.is_some_and(|x| prog.sets[set as usize].contains(x)) => next,
                _ => continue,
            };
            if nslots > 0 {
                let base = pc as usize * nslots;
                cache.scratch[..nslots].copy_from_slice(&cache.clist.slots[base..base + nslots]);
            }
            add(
                prog,
                &mut cache.nlist,
                &mut cache.stack,
                &mut cache.scratch[..nslots],
                next,
                at + 1,
                input,
            );
        }
        if at >= input.len() {
            break;
        }
        std::mem::swap(&mut cache.clist, &mut cache.nlist);
        cache.nlist.set.clear();
        at += 1;
    }
    Ok(matched)
}
