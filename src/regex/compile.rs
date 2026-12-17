//! Thompson construction: HIR -> NFA program with an explicit, bounded size.

use super::hir::{is_word, Hir, Look};
use super::RegexError;
use crate::byteset::ByteSet;
use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy, Debug)]
pub enum Inst {
    Match,
    Byte {
        b: u8,
        next: u32,
    },
    Set {
        set: u32,
        next: u32,
    },
    Split {
        x: u32,
        y: u32,
    },
    Save {
        slot: u32,
        next: u32,
    },
    Look {
        look: Look,
        next: u32,
    },
    Nop {
        next: u32,
    },
    /// Native counted repetition of a single-byte set (compact program only;
    /// the expanded program never contains it). max == u32::MAX means unbounded.
    Count {
        set: u32,
        min: u32,
        max: u32,
        greedy: bool,
        next: u32,
    },
}

/// Byte equivalence classes: bytes that no instruction (or assertion) can tell apart share a class.
pub struct ByteClasses {
    pub map: [u8; 256],
    pub n: usize,
}

pub struct Program {
    pub insts: Vec<Inst>,
    pub sets: Vec<ByteSet>,
    pub start: u32,
    pub nslots: usize,
    pub anchored: bool,
    pub classes: ByteClasses,
    pub has_count: bool,
    /// Instructions emitted for repetition copies beyond the first
    /// (counted repetition expansion). A large program with a high
    /// `expanded` share is inflated by copies -- the lazy DFA builds a
    /// huge state per position there and the bounded backtracker goes
    /// first; a large alternation of literals has `expanded == 0` and
    /// the DFA decides it far faster.
    pub expanded: usize,
    /// Maximum match length in bytes, when bounded. With the DFA's
    /// earliest match end `e`, no match can start before
    /// `e - max_len`, which bounds the anchored-extraction search.
    pub max_len: Option<usize>,
}

/// Only groups 0..=9 are tracked (TX.0 .. TX.9, ModSecurity semantics).
pub const MAX_GROUPS: u32 = 10;

type Hole = (u32, bool);

struct Frag {
    start: u32,
    holes: Vec<Hole>,
}

struct Compiler {
    insts: Vec<Inst>,
    sets: Vec<ByteSet>,
    set_ids: HashMap<ByteSet, u32>,
    limit: usize,
    max_slot: u32,
    compact: bool,
    copy_depth: u32,
    expanded: usize,
    /// Collapse nested counted repetition to one Count. Language-equal
    /// but NOT capture-order-equal when the continuation can consume
    /// the same atom (DFS explores partitions lexicographically, not
    /// totals descending), so only the is-match compact program uses it.
    collapse: bool,
    used_count: bool,
    /// Nonzero while compiling the body of an unbounded loop (star/plus). A
    /// Count there can be re-entered through the loop's back edge while
    /// its first enumeration is still on the DFS path; the expanded
    /// program prunes that re-entry at the inner loop state, which a Count
    /// does not have, so the capture program (whose DFS order must equal
    /// the expanded one) never emits Count inside a loop.
    loop_depth: u32,
}

pub fn compile(hir: &Hir, limit: usize) -> Result<Program, RegexError> {
    compile_inner(hir, limit, false, false)
}

/// Compact variant: large counted repetitions of a single-byte atom become
/// one Count instruction instead of an expanded quest chain. Returns None
/// when no Count was emitted (compact would not differ). Only the bounded
/// backtracker executes Count; DFA/Pike/BitPar keep using the expanded
/// program, so their semantics are untouched.
pub fn compile_compact(hir: &Hir, limit: usize, collapse: bool) -> Option<Program> {
    let prog = compile_inner(hir, limit, true, collapse).ok()?;
    if prog.has_count {
        Some(prog)
    } else {
        None
    }
}

/// Highest tracked group index anywhere in the HIR, including groups
/// that emit no Save (under a {0} repeat, or dropped by the is-match
/// collapse): capture arity must still count them ((a){0}b has group 1).
fn max_group(h: &Hir) -> u32 {
    match h {
        Hir::Seq(items) | Hir::Alt(items) => items.iter().map(max_group).max().unwrap_or(0),
        Hir::Repeat { hir, .. } => max_group(hir),
        Hir::Group { hir, index } => max_group(hir).max(index.filter(|i| *i < MAX_GROUPS).unwrap_or(0)),
        _ => 0,
    }
}

fn compile_inner(hir: &Hir, limit: usize, compact: bool, collapse: bool) -> Result<Program, RegexError> {
    let mut c = Compiler {
        insts: Vec::new(),
        sets: Vec::new(),
        set_ids: HashMap::new(),
        limit,
        max_slot: (2 * max_group(hir) + 1).max(1),
        compact,
        collapse,
        copy_depth: 0,
        expanded: 0,
        used_count: false,
        loop_depth: 0,
    };
    let s0 = c.push(Inst::Save { slot: 0, next: 0 })?;
    let f = c.c(hir)?;
    c.patch(&[(s0, false)], f.start);
    let s1 = c.push(Inst::Save { slot: 1, next: 0 })?;
    c.patch(&f.holes, s1);
    let m = c.push(Inst::Match)?;
    c.patch(&[(s1, false)], m);
    let classes = ByteClasses::new(&c.insts, &c.sets);
    Ok(Program {
        nslots: c.max_slot as usize + 1,
        insts: c.insts,
        sets: c.sets,
        start: s0,
        anchored: is_anchored(hir),
        classes,
        has_count: c.used_count,
        expanded: c.expanded,
        max_len: max_len(hir),
    })
}

/// Maximum match length in bytes (`None` = unbounded).
fn max_len(h: &Hir) -> Option<usize> {
    match h {
        Hir::Empty | Hir::Look(_) => Some(0),
        Hir::Class(_) => Some(1),
        // Fold s/k also match the multi-byte U+017F / U+212A.
        Hir::Fold(b's') => Some(2),
        Hir::Fold(b'k') => Some(3),
        Hir::Fold(_) => Some(1),
        Hir::Literal(b) => Some(b.len()),
        Hir::Seq(items) => items
            .iter()
            .try_fold(0usize, |acc, i| max_len(i).map(|m| acc.saturating_add(m))),
        Hir::Alt(items) => items
            .iter()
            .map(max_len)
            .collect::<Option<Vec<_>>>()
            .map(|v| v.into_iter().max().unwrap_or(0)),
        Hir::Repeat { hir, max, .. } => match (max_len(hir), max) {
            (Some(0), _) => Some(0),
            (Some(m), Some(q)) => Some(m.saturating_mul(*q as usize)),
            _ => None,
        },
        Hir::Group { hir, .. } => max_len(hir),
    }
}

fn nullable(h: &Hir) -> bool {
    match h {
        Hir::Empty | Hir::Look(_) => true,
        Hir::Class(_) | Hir::Fold(_) => false,
        Hir::Literal(b) => b.is_empty(),
        Hir::Seq(items) => items.iter().all(nullable),
        Hir::Alt(items) => items.iter().any(nullable),
        Hir::Repeat { hir, min, .. } => *min == 0 || nullable(hir),
        Hir::Group { hir, .. } => nullable(hir),
    }
}

fn is_anchored(h: &Hir) -> bool {
    match h {
        Hir::Look(Look::StartText) => true,
        Hir::Seq(items) => items.first().is_some_and(is_anchored),
        Hir::Alt(items) => !items.is_empty() && items.iter().all(is_anchored),
        Hir::Group { hir, .. } => is_anchored(hir),
        Hir::Repeat { hir, min, .. } => *min >= 1 && is_anchored(hir),
        _ => false,
    }
}

impl Compiler {
    fn push(&mut self, i: Inst) -> Result<u32, RegexError> {
        if self.insts.len() >= self.limit {
            return Err(RegexError::TooBig(self.limit));
        }
        if self.copy_depth > 0 {
            self.expanded += 1;
        }
        self.insts.push(i);
        Ok((self.insts.len() - 1) as u32)
    }

    fn patch(&mut self, holes: &[Hole], to: u32) {
        for &(pc, second) in holes {
            match &mut self.insts[pc as usize] {
                Inst::Byte { next, .. }
                | Inst::Set { next, .. }
                | Inst::Save { next, .. }
                | Inst::Look { next, .. }
                | Inst::Count { next, .. }
                | Inst::Nop { next } => *next = to,
                Inst::Split { x, y } => {
                    if second {
                        *y = to
                    } else {
                        *x = to
                    }
                }
                Inst::Match => {}
            }
        }
    }

    fn set_split(&mut self, pc: u32, x: Option<u32>, y: Option<u32>) {
        if let Inst::Split { x: a, y: b } = &mut self.insts[pc as usize] {
            if let Some(v) = x {
                *a = v;
            }
            if let Some(v) = y {
                *b = v;
            }
        }
    }

    fn nop(&mut self) -> Result<Frag, RegexError> {
        let pc = self.push(Inst::Nop { next: 0 })?;
        Ok(Frag {
            start: pc,
            holes: vec![(pc, false)],
        })
    }

    fn class(&mut self, s: ByteSet) -> Result<Frag, RegexError> {
        let pc = if let Some(b) = if s.len() == 1 { s.iter().next() } else { None } {
            self.push(Inst::Byte { b, next: 0 })?
        } else {
            let id = match self.set_ids.get(&s) {
                Some(&id) => id,
                None => {
                    let id = self.sets.len() as u32;
                    self.sets.push(s);
                    self.set_ids.insert(s, id);
                    id
                }
            };
            self.push(Inst::Set { set: id, next: 0 })?
        };
        Ok(Frag {
            start: pc,
            holes: vec![(pc, false)],
        })
    }

    fn literal(&mut self, bytes: &[u8]) -> Result<Frag, RegexError> {
        if bytes.is_empty() {
            return self.nop();
        }
        let mut start = None;
        let mut prev: Option<u32> = None;
        for &b in bytes {
            let pc = self.push(Inst::Byte { b, next: 0 })?;
            if let Some(p) = prev {
                self.patch(&[(p, false)], pc);
            }
            if start.is_none() {
                start = Some(pc);
            }
            prev = Some(pc);
        }
        match (start, prev) {
            (Some(s), Some(p)) => Ok(Frag {
                start: s,
                holes: vec![(p, false)],
            }),
            _ => self.nop(),
        }
    }

    fn c(&mut self, h: &Hir) -> Result<Frag, RegexError> {
        match h {
            Hir::Empty => self.nop(),
            Hir::Class(s) => self.class(*s),
            Hir::Fold(b) => {
                let mut s = ByteSet::new();
                s.insert(*b);
                s.insert(b.to_ascii_uppercase());
                let exotic: &[u8] = match b {
                    b's' => &[0xC5, 0xBF],
                    b'k' => &[0xE2, 0x84, 0xAA],
                    _ => &[],
                };
                if exotic.is_empty() {
                    self.class(s)
                } else {
                    self.alt(&[Hir::Class(s), Hir::Literal(exotic.to_vec())])
                }
            }
            Hir::Literal(bytes) => self.literal(bytes),
            Hir::Seq(items) => {
                let mut it = items.iter();
                let first = match it.next() {
                    Some(x) => x,
                    None => return self.nop(),
                };
                let f = self.c(first)?;
                let start = f.start;
                let mut holes = f.holes;
                for x in it {
                    let g = self.c(x)?;
                    self.patch(&holes, g.start);
                    holes = g.holes;
                }
                Ok(Frag { start, holes })
            }
            Hir::Alt(items) => self.alt(items),
            Hir::Repeat { hir, min, max, greedy } => self.repeat(hir, *min, *max, *greedy),
            Hir::Group { hir, index } => match index {
                Some(i) if *i < MAX_GROUPS => {
                    let s0 = self.push(Inst::Save { slot: 2 * i, next: 0 })?;
                    let f = self.c(hir)?;
                    self.patch(&[(s0, false)], f.start);
                    let s1 = self.push(Inst::Save {
                        slot: 2 * i + 1,
                        next: 0,
                    })?;
                    self.patch(&f.holes, s1);
                    self.max_slot = self.max_slot.max(2 * i + 1);
                    Ok(Frag {
                        start: s0,
                        holes: vec![(s1, false)],
                    })
                }
                _ => self.c(hir),
            },
            Hir::Look(l) => {
                let pc = self.push(Inst::Look { look: *l, next: 0 })?;
                Ok(Frag {
                    start: pc,
                    holes: vec![(pc, false)],
                })
            }
        }
    }

    fn alt(&mut self, items: &[Hir]) -> Result<Frag, RegexError> {
        if items.is_empty() {
            return self.nop();
        }
        if items.len() == 1 {
            return self.c(&items[0]);
        }
        let mut holes = Vec::new();
        let mut splits = Vec::new();
        let mut starts = Vec::new();
        for (i, it) in items.iter().enumerate() {
            if i + 1 < items.len() {
                splits.push(self.push(Inst::Split { x: 0, y: 0 })?);
            }
            let f = self.c(it)?;
            starts.push(f.start);
            holes.extend(f.holes);
        }
        for i in 0..splits.len() {
            let y = if i + 1 < splits.len() {
                splits[i + 1]
            } else {
                starts[i + 1]
            };
            self.set_split(splits[i], Some(starts[i]), Some(y));
        }
        Ok(Frag {
            start: splits[0],
            holes,
        })
    }

    fn chain(&mut self, frags: Vec<Frag>) -> Result<Frag, RegexError> {
        let mut it = frags.into_iter();
        let first = match it.next() {
            Some(f) => f,
            None => return self.nop(),
        };
        let start = first.start;
        let mut holes = first.holes;
        for f in it {
            self.patch(&holes, f.start);
            holes = f.holes;
        }
        Ok(Frag { start, holes })
    }

    fn repeat(&mut self, h: &Hir, min: u32, max: Option<u32>, greedy: bool) -> Result<Frag, RegexError> {
        if self.compact {
            // Unbounded repetition of a single-byte atom also becomes
            // one Count: `(a+)` captures over a multi-MiB value then
            // enumerate counts lazily instead of stacking one frame
            // (and one visited pair) per byte. Routing only tries the
            // compact program before the DFA when it is much smaller
            // than the expanded one, so ordinary `\s+`-style patterns
            // keep the DFA-first path.
            let big = match max {
                Some(m) => m >= 16,
                None => true,
            };
            // Capturing collapse (is-match program only): (atom{m,M}){p,q}
            // with m,p >= 1, finite bounds, contiguous totals. Greediness
            // need not be uniform: it only orders the search, and this
            // program decides the verdict, never captures, so mixed
            // greedy/lazy levels collapse to the same language. The group
            // Save pair is dropped, which is sound only because this
            // program never extracts captures (no backreferences exist);
            // capture arity still counts the group via max_group. The
            // capture program uses no collapse.
            if self.collapse {
                if let Hir::Group {
                    hir: inner,
                    index: Some(idx),
                } = h
                {
                    if *idx < MAX_GROUPS && min >= 1 {
                        if let Hir::Repeat {
                            hir: atom,
                            min: m,
                            max: Some(big_m),
                            greedy: _,
                        } = &**inner
                        {
                            if *m >= 1 {
                                if let (Some(set), Some(q)) = (atom_set(atom), max) {
                                    let contiguous = if q == min {
                                        true
                                    } else if *big_m == *m {
                                        *m <= 1
                                    } else {
                                        (min as u64 + 1) * *m as u64 <= min as u64 * *big_m as u64 + 1
                                    };
                                    if contiguous && q as u64 * *big_m as u64 >= 16 {
                                        let id = match self.set_ids.get(&set) {
                                            Some(&id) => id,
                                            None => {
                                                let id = self.sets.len() as u32;
                                                self.sets.push(set);
                                                self.set_ids.insert(set, id);
                                                id
                                            }
                                        };
                                        self.used_count = true;
                                        let pc = self.push(Inst::Count {
                                            set: id,
                                            min: min * *m,
                                            max: q * *big_m,
                                            greedy,
                                            next: 0,
                                        })?;
                                        return Ok(Frag {
                                            start: pc,
                                            holes: vec![(pc, false)],
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
            }
            // Nested counted repetition of a single-byte atom with no
            // capturing group in between collapses to one Count over the
            // total count, when the achievable totals form a contiguous
            // interval (see flatten_counted; verdict program only, so
            // greediness order does not matter).
            if self.collapse {
                if let Some((set, tmin, tmax)) = flatten_counted(h, min, max) {
                    if tmax.map_or(true, |m| m >= 16) || tmin >= 16 {
                        let id = match self.set_ids.get(&set) {
                            Some(&id) => id,
                            None => {
                                let id = self.sets.len() as u32;
                                self.sets.push(set);
                                self.set_ids.insert(set, id);
                                id
                            }
                        };
                        self.used_count = true;
                        let pc = self.push(Inst::Count {
                            set: id,
                            min: tmin,
                            max: tmax.unwrap_or(u32::MAX),
                            greedy,
                            next: 0,
                        })?;
                        return Ok(Frag {
                            start: pc,
                            holes: vec![(pc, false)],
                        });
                    }
                }
            }
            // Capture program: never inside a loop (see `loop_depth`);
            // `(.*?)*x` would otherwise report a longer span than Go.
            if big && (self.collapse || self.loop_depth == 0) {
                if let Some(set) = atom_set(h) {
                    let id = match self.set_ids.get(&set) {
                        Some(&id) => id,
                        None => {
                            let id = self.sets.len() as u32;
                            self.sets.push(set);
                            self.set_ids.insert(set, id);
                            id
                        }
                    };
                    self.used_count = true;
                    let pc = self.push(Inst::Count {
                        set: id,
                        min,
                        max: max.unwrap_or(u32::MAX),
                        greedy,
                        next: 0,
                    })?;
                    return Ok(Frag {
                        start: pc,
                        holes: vec![(pc, false)],
                    });
                }
            }
        }
        match (min, max) {
            (0, None) => self.star(h, greedy),
            (_, None) => {
                let mut frags = Vec::new();
                for i in 0..min - 1 {
                    frags.push(self.copy(i > 0, |c| c.c(h))?);
                }
                frags.push(self.copy(min > 1, |c| c.plus(h, greedy))?);
                self.chain(frags)
            }
            (_, Some(m)) => {
                if m == 0 {
                    return self.nop();
                }
                let mut frags = Vec::new();
                for i in 0..min {
                    frags.push(self.copy(i > 0, |c| c.c(h))?);
                }
                if m > min {
                    frags.push(self.nested_quest(h, m - min, greedy, min > 0)?);
                }
                self.chain(frags)
            }
        }
    }

    fn star(&mut self, h: &Hir, greedy: bool) -> Result<Frag, RegexError> {
        if nullable(h) {
            // Go/RE2 semantics (golang.org/issue/46123): x* with nullable x is (x+)?
            let sp = self.push(Inst::Split { x: 0, y: 0 })?;
            let f = self.plus(h, greedy)?;
            let mut holes = f.holes;
            if greedy {
                self.set_split(sp, Some(f.start), None);
                holes.push((sp, true));
            } else {
                self.set_split(sp, None, Some(f.start));
                holes.push((sp, false));
            }
            return Ok(Frag { start: sp, holes });
        }
        let sp = self.push(Inst::Split { x: 0, y: 0 })?;
        self.loop_depth += 1;
        let f = self.c(h);
        self.loop_depth -= 1;
        let f = f?;
        self.patch(&f.holes, sp);
        if greedy {
            self.set_split(sp, Some(f.start), None);
            Ok(Frag {
                start: sp,
                holes: vec![(sp, true)],
            })
        } else {
            self.set_split(sp, None, Some(f.start));
            Ok(Frag {
                start: sp,
                holes: vec![(sp, false)],
            })
        }
    }

    fn plus(&mut self, h: &Hir, greedy: bool) -> Result<Frag, RegexError> {
        self.loop_depth += 1;
        let f = self.c(h);
        self.loop_depth -= 1;
        let f = f?;
        let sp = self.push(Inst::Split { x: 0, y: 0 })?;
        self.patch(&f.holes, sp);
        if greedy {
            self.set_split(sp, Some(f.start), None);
            Ok(Frag {
                start: f.start,
                holes: vec![(sp, true)],
            })
        } else {
            self.set_split(sp, None, Some(f.start));
            Ok(Frag {
                start: f.start,
                holes: vec![(sp, false)],
            })
        }
    }

    /// Compiles one copy of a repetition body; copies other than the
    /// first count as expansion (see [`Program::expanded`]).
    fn copy(&mut self, extra: bool, f: impl FnOnce(&mut Self) -> Result<Frag, RegexError>) -> Result<Frag, RegexError> {
        let d = u32::from(extra);
        self.copy_depth += d;
        let r = f(self);
        self.copy_depth -= d;
        r
    }

    /// (h(h(h)?)?)? with `k` levels, built iteratively.
    fn nested_quest(&mut self, h: &Hir, k: u32, greedy: bool, after_copies: bool) -> Result<Frag, RegexError> {
        let mut start = None;
        let mut out: Vec<Hole> = Vec::new();
        let mut prev: Vec<Hole> = Vec::new();
        for i in 0..k {
            // An error aborts the whole compilation, so the depth needs no
            // restoring on the `?` paths.
            let extra = u32::from(after_copies || i > 0);
            self.copy_depth += extra;
            let sp = self.push(Inst::Split { x: 0, y: 0 })?;
            if start.is_none() {
                start = Some(sp);
            } else {
                self.patch(&prev, sp);
            }
            let f = self.c(h)?;
            self.copy_depth -= extra;
            if greedy {
                self.set_split(sp, Some(f.start), None);
                out.push((sp, true));
            } else {
                self.set_split(sp, None, Some(f.start));
                out.push((sp, false));
            }
            prev = f.holes;
        }
        out.extend(prev);
        match start {
            Some(s) => Ok(Frag { start: s, holes: out }),
            None => self.nop(),
        }
    }
}

/// Single-byte consuming atom (no captures, no assertions), if `h` is one.
fn atom_set(h: &Hir) -> Option<ByteSet> {
    match h {
        Hir::Class(s) => Some(*s),
        Hir::Literal(b) if b.len() == 1 => Some(ByteSet::single(b[0])),
        Hir::Group { hir, index: None } => atom_set(hir),
        _ => None,
    }
}

/// If `h` is a counted repetition (possibly nested, possibly through
/// non-capturing groups) of a single-byte atom, and repeating it
/// `min..=max` times achieves a contiguous interval of total counts,
/// return (set, total_min, total_max).
///
/// Achievable totals are unions over outer iteration counts t of
/// [t*m, t*M] (inner bounds m..=M). Finite case: intervals for
/// consecutive t overlap/touch iff (t+1)*m <= t*M + 1; the left side
/// minus right is m + t*(m-M), decreasing in t when M > m, so checking
/// t = min suffices; when M == m it reduces to m <= 1 (exact multiples
/// are otherwise not contiguous). Unbounded inner (M = inf): the t = min
/// interval already covers [min*m, inf). Unbounded outer, finite inner:
/// same overlap condition at t = min, then intervals only get closer.
/// Greediness is ignored: this flattening feeds only the verdict
/// (is-match) program, where search order cannot change the answer --
/// the achievable totals are the same set under any greedy/lazy mix.
/// It must never feed capture extraction, where partition order is
/// observable.
fn flatten_counted(h: &Hir, min: u32, max: Option<u32>) -> Option<(ByteSet, u32, Option<u32>)> {
    let (set, m, big_m) = match h {
        Hir::Group { hir, index: None } => return flatten_counted(hir, min, max),
        Hir::Repeat {
            hir,
            min: m0,
            max: m1,
            greedy: _,
        } => {
            // Inner level as a counted atom: either a plain atom repeated
            // m0..=m1, or a deeper flattening with those outer bounds.
            if let Some(set) = atom_set(hir) {
                (set, *m0, *m1)
            } else {
                flatten_counted(hir, *m0, *m1)?
            }
        }
        _ => return None,
    };
    // Contiguity of union over t in [min, max] of [t*m, t*M].
    let contiguous = match big_m {
        // t = min interval [min*m, inf) covers everything above it;
        // with min = 0 the t = 0 point {0} must touch [m, inf).
        None => min >= 1 || m <= 1,
        Some(mm) => {
            if max == Some(min) {
                true // single t: one interval
            } else if mm == m {
                m <= 1
            } else {
                // (min+1)*m <= min*mm + 1, in u64 to avoid overflow.
                (min as u64 + 1) * m as u64 <= min as u64 * mm as u64 + 1
            }
        }
    };
    if !contiguous {
        return None;
    }
    let tmin = (min as u64 * m as u64).min(u32::MAX as u64 - 1) as u32;
    let tmax = match (max, big_m) {
        (Some(q), Some(mm)) => Some((q as u64 * mm as u64).min(u32::MAX as u64 - 1) as u32),
        _ => None,
    };
    Some((set, tmin, tmax))
}

impl ByteClasses {
    fn new(insts: &[Inst], sets: &[ByteSet]) -> ByteClasses {
        let mut uniq: HashSet<ByteSet> = sets.iter().copied().collect();
        for i in insts {
            if let Inst::Byte { b, .. } = i {
                uniq.insert(ByteSet::single(*b));
            }
        }
        let mut word = ByteSet::new();
        for b in 0..=255u8 {
            if is_word(b) {
                word.insert(b);
            }
        }
        uniq.insert(word);
        uniq.insert(ByteSet::single(b'\n'));
        let mut map = [0u8; 256];
        let mut n = 1usize;
        let mut all: Vec<ByteSet> = uniq.into_iter().collect();
        all.sort_by_key(|s| s.len());
        for s in &all {
            let mut ids: Vec<[i32; 2]> = vec![[-1, -1]; n];
            let mut next = 0usize;
            let mut out = [0u8; 256];
            for b in 0..256usize {
                let c = map[b] as usize;
                let k = s.contains(b as u8) as usize;
                if ids[c][k] < 0 {
                    ids[c][k] = next as i32;
                    next += 1;
                }
                out[b] = ids[c][k] as u8;
            }
            map = out;
            n = next;
            if n >= 256 {
                break;
            }
        }
        ByteClasses { map, n }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::regex::parse;

    fn prog(p: &str) -> Program {
        compile(&parse::parse(p.as_bytes()).unwrap().hir, 400_000).unwrap()
    }

    /// Repetition copies are counted; alternations and single loops are not.
    #[test]
    fn expansion_counter() {
        let nested = prog("(a{1,100}){1,100}$");
        assert!(nested.insts.len() > 20_000);
        assert!(nested.expanded * 10 > nested.insts.len() * 9, "{}", nested.expanded);
        let alt = prog(&(0..2000).map(|i| format!("w{i}x")).collect::<Vec<_>>().join("|"));
        assert!(alt.insts.len() > 2048, "{}", alt.insts.len());
        assert_eq!(alt.expanded, 0);
        assert_eq!(prog("a+b*c?(de)*").expanded, 0);
        // x{3} = three copies, two of them expansion
        let three = prog("(?:xy){3}");
        assert!(three.expanded >= 4, "{}", three.expanded);
    }
}
