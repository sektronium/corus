//! Bit-parallel NFA simulation for is-match when the lazy DFA thrashes
//! (state-explosion alternations like `(a|b)*a(a|b){23}c`).
//!
//! The active set of consuming instructions is a bitmask. Transitions are
//! precomputed per byte class in blocks of 8 instructions: for every
//! block, every possible 8-bit submask and every byte class, the union of
//! epsilon closures reachable by consuming one byte of that class. One
//! input byte then costs one table lookup per block instead of one
//! epsilon-closure walk per active thread (Pike VM) or per explored
//! (instruction, position) pair (backtracker).
//!
//! Only for programs without look-around assertions (epsilon closure is
//! then context-free) and only when the table fits the byte budget;
//! otherwise the caller uses the Pike VM. Exact same verdict.
//!
//! The table depends only on the program: it is built once per regex,
//! shared by every thread, and its bytes are reserved from the
//! process-wide DFA budget (`CorusDfaMemoryLimit`) for as long as it
//! lives. Each thread only owns two small masks ([`Scratch`]).

use super::compile::{Inst, Program};
use super::dfa;
use super::hir::Look;
use crate::budget::{expired, Timeout};

const MAX_PROG: usize = 512;
const MAX_TABLE_BYTES: usize = 2 << 20;
const BLOCK: usize = 8;

/// Why no table was built.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// Look-arounds other than ^/$ of the text, or too large: never.
    NotApplicable,
    /// The memory budget is exhausted right now: retry later.
    Budget,
}

pub struct Table {
    words: usize,
    blocks: usize,
    nclass: usize,
    /// [block][class][submask][word] -> next active mask.
    table: Vec<u64>,
    start: Vec<u64>,
    start_empty: Vec<u64>,
    inject: Vec<u64>,
    accept: Vec<u64>,
    match_word: usize,
    match_bit: u64,
    anchored: bool,
    /// Bytes reserved from the DFA budget (released on drop).
    reserved: usize,
}

impl Drop for Table {
    fn drop(&mut self) {
        dfa::release(self.reserved);
    }
}

/// Per-thread active/next masks.
#[derive(Default)]
pub struct Scratch {
    active: Vec<u64>,
    next: Vec<u64>,
}

/// Epsilon closure collecting consuming / Match / EndText pcs.
/// StartText passes only at position 0; EndText is collected as a
/// pseudo-consuming pc (it can only be satisfied at the end, checked
/// against the accept mask) unless `at_end`. Other assertions are
/// refused by the caller.
fn closure_mask(prog: &Program, pc0: u32, at_start: bool, at_end: bool, out: &mut [u64]) {
    let mut seen = vec![false; prog.insts.len()];
    let mut stack = vec![pc0];
    while let Some(mut pc) = stack.pop() {
        loop {
            if seen[pc as usize] {
                break;
            }
            seen[pc as usize] = true;
            match prog.insts[pc as usize] {
                Inst::Nop { next } | Inst::Save { next, .. } => pc = next,
                Inst::Split { x, y } => {
                    stack.push(y);
                    pc = x;
                }
                Inst::Look { look, next } => match look {
                    Look::StartText if at_start => pc = next,
                    Look::EndText if at_end => pc = next,
                    Look::EndText => {
                        out[pc as usize / 64] |= 1u64 << (pc % 64);
                        break;
                    }
                    _ => break,
                },
                Inst::Match | Inst::Byte { .. } | Inst::Set { .. } | Inst::Count { .. } => {
                    out[pc as usize / 64] |= 1u64 << (pc % 64);
                    break;
                }
            }
        }
    }
}

impl Table {
    pub fn new(prog: &Program) -> Result<Table, Refused> {
        let n = prog.insts.len();
        if n > MAX_PROG
            || prog
                .insts
                .iter()
                .any(|i| matches!(i, Inst::Look { look, .. } if !matches!(look, Look::StartText | Look::EndText)))
        {
            return Err(Refused::NotApplicable);
        }
        let Some(match_pc) = prog.insts.iter().position(|i| matches!(i, Inst::Match)) else {
            return Err(Refused::NotApplicable);
        };
        let match_pc = match_pc as u32;
        let words = n.div_ceil(64);
        let blocks = n.div_ceil(BLOCK);
        let nclass = prog.classes.n;
        let table_bytes = blocks
            .checked_mul(nclass)
            .and_then(|x| x.checked_mul(256))
            .and_then(|x| x.checked_mul(words))
            .and_then(|x| x.checked_mul(8))
            .filter(|&b| b <= MAX_TABLE_BYTES)
            .ok_or(Refused::NotApplicable)?;
        let table_words = table_bytes / 8;
        // Whole footprint while building: the table, the transient
        // per-pc transitions and the four masks. The transient part is
        // released once built; the rest stays reserved until drop.
        let transient = n * nclass * words * 8;
        let mut reserved = table_bytes + transient + 4 * words * 8;
        if !dfa::try_reserve(reserved) {
            return Err(Refused::Budget);
        }
        // Released on panic during the build; disarmed on success,
        // when the Table's own Drop takes over the accounting.
        struct Guard(usize);
        impl Drop for Guard {
            fn drop(&mut self) {
                dfa::release(self.0);
            }
        }
        let mut guard = Guard(reserved);
        // Representative byte per byte class.
        let mut rep = vec![0u8; nclass];
        let mut have = vec![false; nclass];
        for b in 0..=255u8 {
            let c = prog.classes.map[b as usize] as usize;
            if !have[c] {
                have[c] = true;
                rep[c] = b;
            }
        }
        // trans[pc][class] = closure mask after consuming, or zero.
        let mut trans = vec![0u64; n * nclass * words];
        for pc in 0..n {
            for (class, &b) in rep.iter().enumerate().take(nclass) {
                let next = match prog.insts[pc] {
                    Inst::Byte { b: x, next } if x == b => Some(next),
                    Inst::Set { set, next } if prog.sets[set as usize].contains(b) => Some(next),
                    _ => None,
                };
                if let Some(next) = next {
                    let base = (pc * nclass + class) * words;
                    closure_mask(prog, next, false, false, &mut trans[base..base + words]);
                }
            }
        }
        // Block table by DP over submasks.
        let mut table = vec![0u64; table_words];
        for block in 0..blocks {
            for class in 0..nclass {
                for mask in 1..256usize {
                    let lsb = mask.trailing_zeros() as usize;
                    let pc = block * BLOCK + lsb;
                    let dst = ((block * nclass + class) * 256 + mask) * words;
                    let prev = ((block * nclass + class) * 256 + (mask & (mask - 1))) * words;
                    for w in 0..words {
                        table[dst + w] = table[prev + w];
                    }
                    if pc < n {
                        let src = (pc * nclass + class) * words;
                        for w in 0..words {
                            table[dst + w] |= trans[src + w];
                        }
                    }
                }
            }
        }
        let mut start = vec![0u64; words];
        closure_mask(prog, prog.start, true, false, &mut start);
        let mut start_empty = vec![0u64; words];
        closure_mask(prog, prog.start, true, true, &mut start_empty);
        let mut inject = vec![0u64; words];
        closure_mask(prog, prog.start, false, false, &mut inject);
        // Pcs that can reach Match at end of input (through EndText).
        let mut accept = vec![0u64; words];
        let mut m = vec![0u64; words];
        for pc in 0..n {
            m.iter_mut().for_each(|w| *w = 0);
            closure_mask(prog, pc as u32, false, true, &mut m);
            if m[match_pc as usize / 64] >> (match_pc % 64) & 1 == 1 {
                accept[pc / 64] |= 1u64 << (pc % 64);
            }
        }
        drop(trans);
        dfa::release(transient);
        reserved -= transient;
        guard.0 = 0;
        Ok(Table {
            words,
            blocks,
            nclass,
            table,
            start,
            start_empty,
            inject,
            accept,
            match_word: match_pc as usize / 64,
            match_bit: 1u64 << (match_pc % 64),
            anchored: prog.anchored,
            reserved,
        })
    }

    pub fn is_match(&self, prog: &Program, input: &[u8], scratch: &mut Scratch) -> Result<bool, Timeout> {
        if scratch.active.len() != self.words {
            scratch.active = vec![0; self.words];
            scratch.next = vec![0; self.words];
        }
        if input.is_empty() {
            scratch.active.copy_from_slice(&self.start_empty);
        } else {
            scratch.active.copy_from_slice(&self.start);
        }
        if scratch.active[self.match_word] & self.match_bit != 0 {
            return Ok(true);
        }
        for (i, &b) in input.iter().enumerate() {
            if i & 4095 == 0 && i > 0 && expired() {
                return Err(Timeout);
            }
            for w in scratch.next.iter_mut() {
                *w = 0;
            }
            let class = prog.classes.map[b as usize] as usize;
            for block in 0..self.blocks {
                let pc0 = block * BLOCK;
                let sub = ((scratch.active[pc0 / 64] >> (pc0 % 64)) & 0xFF) as usize;
                if sub == 0 {
                    continue;
                }
                let base = ((block * self.nclass + class) * 256 + sub) * self.words;
                for w in 0..self.words {
                    scratch.next[w] |= self.table[base + w];
                }
            }
            if !self.anchored {
                for w in 0..self.words {
                    scratch.next[w] |= self.inject[w];
                }
            }
            std::mem::swap(&mut scratch.active, &mut scratch.next);
            if scratch.active[self.match_word] & self.match_bit != 0 {
                return Ok(true);
            }
            if scratch.active.iter().all(|&w| w == 0) {
                return Ok(false);
            }
        }
        Ok(scratch.active.iter().zip(self.accept.iter()).any(|(a, m)| a & m != 0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::regex::{compile, parse, pikevm};

    #[test]
    fn agrees_with_pikevm_is_match() {
        let pats = [
            "a+",
            "(a|ab)(c|bcd)",
            "(a+)+$",
            "(a|b)*a(a|b){4}c",
            "(a|b)*a(a|b){10}c",
            "x*",
            "[^a-z]+",
            "\\d+\\.\\d+",
            "(?i)union\\s+select",
            "^abc",
            "abc$",
            "(a{1,5}){1,5}",
            "z{0,3}a",
        ];
        let inputs: &[&[u8]] = &[
            b"",
            b"a",
            b"aaaa",
            b"abcd",
            b"abababac",
            b"xyz",
            b"123.45",
            b"1 UNION SELECT 2",
            b"xxabc",
            b"abcxx",
            b"aaaaaaaaaaaaaaaaaaaa",
        ];
        for p in pats {
            let parsed = parse::parse(p.as_bytes()).unwrap();
            let prog = compile::compile(&parsed.hir, 400_000).unwrap();
            let bp = Table::new(&prog).expect("bitpar applicable");
            let mut scratch = Scratch::default();
            for input in inputs {
                let mut cache = pikevm::PikeCache::new(&prog);
                let want = pikevm::search(&prog, &mut cache, input, &mut []).unwrap();
                assert_eq!(
                    bp.is_match(&prog, input, &mut scratch).unwrap(),
                    want,
                    "{p} vs {input:?}"
                );
            }
        }
        // Look assertions and huge programs are refused, not approximated.
        let parsed = parse::parse(br"\bor\b").unwrap();
        let prog = compile::compile(&parsed.hir, 400_000).unwrap();
        assert_eq!(Table::new(&prog).err(), Some(Refused::NotApplicable));
    }
}
