//! ASCII case-insensitive Aho-Corasick automaton (full DFA over byte classes).
//! Used by @pm / @pmFromFile and as the regex literal prefilter.

pub struct AhoCorasick {
    classes: [u8; 256],
    nclasses: usize,
    /// Transition table with the next row's base offset precomputed
    /// (`next_state * nclasses`), states renumbered so the root is 0
    /// and every state with output comes last: a state has output iff
    /// its offset is `>= match_start`. The scan loop is one dependent
    /// table load and one compare per byte -- no multiply, no flag to
    /// mask off the load chain (the pattern index is read from `out`
    /// only on a match, the cold path). Construction falls back to
    /// plain state ids -- flagged by `encoded == false` -- only if the
    /// table would not fit in 31 bits, which needs >2^31 entries.
    trans: Vec<u32>,
    encoded: bool,
    match_start: usize,
    /// Pattern index + 1 per state (encoded numbering when `encoded`),
    /// 0 = no output.
    out: Vec<u32>,
    patterns: Vec<Vec<u8>>,
    /// Bytes whose transition out of the root state leaves the root or
    /// produces output. Every other byte is a root self-loop with no
    /// output (computed from the finished table, so byte-class
    /// collisions are accounted for exactly), so a scan sitting in the
    /// root can skip runs of non-starter bytes without touching the
    /// dependent transition-table load chain that dominates the
    /// byte-at-a-time loop. `starters` lists them when there are few
    /// enough for a SWAR multi-byte search; `starter_map` covers the
    /// many-starter case (@pm word lists) with a scalar bitmap skip.
    starters: [u8; 8],
    nstarters: usize,
    starter_map: [bool; 256],
    /// Some byte is a non-starter (otherwise no probe can ever skip).
    skippable: bool,
    /// Every starter is outside `[A-Za-z0-9 ]`: probes skip even short
    /// values (`<`, `%`, `'`, `\0` prefilters).
    rare_starters: bool,
}

/// A root-skip probe shorter than this is a miss (see `find_checked`).
const SKIP_MIN: usize = 16;
/// Misses in a row before the rest of a chunk runs the plain loop.
const SKIP_MISSES: u32 = 4;

impl AhoCorasick {
    /// Builds the automaton. Empty patterns are ignored.
    pub fn new<P: AsRef<[u8]>>(patterns: &[P]) -> AhoCorasick {
        let pats: Vec<Vec<u8>> = patterns
            .iter()
            .map(|p| p.as_ref().to_ascii_lowercase())
            .filter(|p| !p.is_empty())
            .collect();
        let mut classes = [0u8; 256];
        let mut nclasses = 1usize;
        let mut seen = [false; 256];
        for p in &pats {
            for &b in p {
                seen[b as usize] = true;
            }
        }
        for b in 0..256usize {
            if seen[b] && nclasses < 256 {
                classes[b] = nclasses as u8;
                nclasses += 1;
            }
        }
        for b in b'A'..=b'Z' {
            classes[b as usize] = classes[(b + 32) as usize];
        }
        // Trie.
        let mut children: Vec<Vec<(u8, u32)>> = vec![Vec::new()];
        let mut out: Vec<u32> = vec![0];
        for (idx, p) in pats.iter().enumerate() {
            let mut s = 0usize;
            for &b in p {
                let c = classes[b as usize];
                s = match children[s].iter().find(|(k, _)| *k == c) {
                    Some(&(_, n)) => n as usize,
                    None => {
                        let n = children.len();
                        children.push(Vec::new());
                        out.push(0);
                        children[s].push((c, n as u32));
                        n
                    }
                };
            }
            if out[s] == 0 {
                out[s] = idx as u32 + 1;
            }
        }
        // BFS: failure links folded directly into a complete transition table.
        let n = children.len();
        let mut trans = vec![0u32; n * nclasses];
        let mut fail = vec![0u32; n];
        let mut queue = std::collections::VecDeque::new();
        for &(c, child) in &children[0] {
            trans[c as usize] = child;
            queue.push_back(child);
        }
        while let Some(u) = queue.pop_front() {
            let u = u as usize;
            let f = fail[u] as usize;
            if out[u] == 0 {
                out[u] = out[f];
            }
            for c in 0..nclasses {
                trans[u * nclasses + c] = trans[f * nclasses + c];
            }
            for &(c, v) in &children[u] {
                fail[v as usize] = trans[f * nclasses + c as usize];
                trans[u * nclasses + c as usize] = v;
                queue.push_back(v);
            }
        }
        // Root starters, from the plain table before encoding.
        let mut starters = [0u8; 8];
        let mut nstarters = 0usize;
        let mut starter_map = [false; 256];
        for b in 0..256usize {
            let st = trans[classes[b] as usize] as usize;
            if st != 0 || out[st] != 0 {
                starter_map[b] = true;
                if nstarters < starters.len() {
                    starters[nstarters] = b as u8;
                }
                nstarters += 1;
            }
        }
        let encoded = (n as u64) * (nclasses as u64) < (1u64 << 31);
        let mut match_start = usize::MAX;
        if encoded {
            // Renumber: states without output first (the root has none,
            // empty patterns being dropped, so it stays 0), then the
            // match states; premultiply.
            let mut order: Vec<usize> = (0..n).filter(|&u| out[u] == 0).collect();
            let nonmatch = order.len();
            order.extend((0..n).filter(|&u| out[u] != 0));
            let mut new_id = vec![0usize; n];
            for (i, &u) in order.iter().enumerate() {
                new_id[u] = i;
            }
            let mut ptrans = vec![0u32; n * nclasses];
            let mut pout = vec![0u32; n];
            for (i, &u) in order.iter().enumerate() {
                for c in 0..nclasses {
                    ptrans[i * nclasses + c] = (new_id[trans[u * nclasses + c] as usize] * nclasses) as u32;
                }
                pout[i] = out[u];
            }
            trans = ptrans;
            out = pout;
            match_start = nonmatch * nclasses;
        }
        AhoCorasick {
            classes,
            nclasses,
            trans,
            encoded,
            match_start,
            out,
            patterns: pats,
            starters,
            nstarters,
            skippable: nstarters < 256,
            rare_starters: nstarters > 0
                && (0..=255u8).all(|b| !starter_map[b as usize] || !(b.is_ascii_alphanumeric() || b == b' ')),
            starter_map,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    /// First match (earliest end). Returns (pattern index, end offset).
    #[inline]
    pub fn find(&self, hay: &[u8]) -> Option<(usize, usize)> {
        self.find_checked(hay).ok().flatten()
    }

    /// Like [`AhoCorasick::find`], but reports an exhausted transaction
    /// time budget instead of scanning unbounded (checked every 8 KiB).
    pub fn find_checked(&self, hay: &[u8]) -> Result<Option<(usize, usize)>, crate::budget::Timeout> {
        if self.patterns.is_empty() {
            return Ok(None);
        }
        if !self.encoded {
            return self.find_checked_plain(hay);
        }
        // Premultiplied offset of the current state.
        let mut s = 0usize;
        // Typical arguments are short: one tight loop, no chunking and no
        // skip probe (no budget check is due before byte 8191 anyway) --
        // unless every starter is a byte ordinary text rarely holds, where
        // even a short value is mostly skipped.
        if hay.len() < 64 && !self.rare_starters {
            return Ok(self.step(&mut s, hay));
        }
        // Budget checked per chunk, not per byte; chunking does not
        // change which match is reported (first end wins, scanned
        // left to right either way). The first chunk is 8191 bytes so
        // checks land exactly where the old per-byte ticker put them:
        // before bytes 8191, 16383, ... -- never one byte later.
        let ms = self.match_start;
        let mut off = 0usize;
        let (first, rest) = hay.split_at(8191.min(hay.len()));
        for chunk in std::iter::once(first).chain(rest.chunks(8192)) {
            if off > 0 {
                crate::budget::check()?;
            }
            // Root skipping pays off only where starter bytes are rare.
            // A probe that skips fewer than SKIP_MIN bytes is a miss;
            // after SKIP_MISSES misses in a row the rest of the chunk
            // runs the plain loop (dense text pays at most a few probes
            // per chunk). Semantics are identical either way: only root
            // self-loops without output are skipped.
            let mut j = 0usize;
            let mut misses = if self.skippable { 0 } else { SKIP_MISSES };
            'probe: while misses < SKIP_MISSES && j < chunk.len() {
                if s == 0 {
                    let k = self.skip_non_starters(&chunk[j..]);
                    j += k;
                    misses = if k < SKIP_MIN { misses + 1 } else { 0 };
                    if j >= chunk.len() {
                        break;
                    }
                }
                // Step until the scan is back in the root.
                let start = j;
                for (k, &b) in chunk[start..].iter().enumerate() {
                    s = self.trans[s + self.classes[b as usize] as usize] as usize;
                    if s >= ms {
                        return Ok(Some(((self.out[s / self.nclasses] - 1) as usize, off + start + k + 1)));
                    }
                    if s == 0 {
                        j = start + k + 1;
                        continue 'probe;
                    }
                }
                j = chunk.len();
            }
            if let Some((p, e)) = self.step(&mut s, &chunk[j..]) {
                return Ok(Some((p, off + j + e)));
            }
            off += chunk.len();
        }
        Ok(None)
    }

    /// Plain encoded loop over `bytes` from state offset `s`: the first
    /// match as (pattern index, end offset within `bytes`).
    #[inline(always)]
    fn step(&self, s: &mut usize, bytes: &[u8]) -> Option<(usize, usize)> {
        let ms = self.match_start;
        let mut st = *s;
        for (k, &b) in bytes.iter().enumerate() {
            st = self.trans[st + self.classes[b as usize] as usize] as usize;
            if st >= ms {
                *s = st;
                return Some(((self.out[st / self.nclasses] - 1) as usize, k + 1));
            }
        }
        *s = st;
        None
    }

    /// Fallback for tables too large to encode (plain state ids).
    fn find_checked_plain(&self, hay: &[u8]) -> Result<Option<(usize, usize)>, crate::budget::Timeout> {
        let mut st = 0usize;
        let mut off = 0usize;
        let (first, rest) = hay.split_at(8191.min(hay.len()));
        for chunk in std::iter::once(first).chain(rest.chunks(8192)) {
            if off > 0 {
                crate::budget::check()?;
            }
            for (j, &b) in chunk.iter().enumerate() {
                st = self.trans[st * self.nclasses + self.classes[b as usize] as usize] as usize;
                let o = self.out[st];
                if o != 0 {
                    return Ok(Some(((o - 1) as usize, off + j + 1)));
                }
            }
            off += chunk.len();
        }
        Ok(None)
    }

    /// Length of the leading run of non-starter bytes in `s` (bytes
    /// that keep the automaton in the root with no output).
    #[inline]
    fn skip_non_starters(&self, s: &[u8]) -> usize {
        if self.nstarters <= self.starters.len() {
            // SWAR search for any starter byte: exact zero-byte masks
            // (the `+0x7f` form has no false positives, unlike the
            // subtract-ones form), one per starter, ORed together.
            const ONES: u64 = 0x0101_0101_0101_0101;
            const LOW7: u64 = 0x7f7f_7f7f_7f7f_7f7f;
            const HIGH: u64 = 0x8080_8080_8080_8080;
            let mut i = 0usize;
            while i + 8 <= s.len() {
                let Ok(arr) = <[u8; 8]>::try_from(&s[i..i + 8]) else {
                    break;
                };
                let x = u64::from_le_bytes(arr);
                let mut mask = 0u64;
                for &sb in &self.starters[..self.nstarters] {
                    let y = x ^ ONES.wrapping_mul(sb as u64);
                    mask |= !((y & LOW7).wrapping_add(LOW7) | y) & HIGH;
                }
                if mask != 0 {
                    return i + (mask.trailing_zeros() / 8) as usize;
                }
                i += 8;
            }
            while i < s.len() && !self.starter_map[s[i] as usize] {
                i += 1;
            }
            i
        } else {
            let mut i = 0usize;
            while i < s.len() && !self.starter_map[s[i] as usize] {
                i += 1;
            }
            i
        }
    }

    #[inline]
    pub fn is_match(&self, hay: &[u8]) -> bool {
        self.find(hay).is_some()
    }

    pub fn pattern(&self, i: usize) -> &[u8] {
        &self.patterns[i]
    }

    /// All patterns, lowercased as matched.
    pub fn patterns(&self) -> &[Vec<u8>] {
        &self.patterns
    }
}

/// Several literal sets in one automaton. One pass over the haystack tells,
/// for every set, whether any of its literals occurs (ASCII
/// case-insensitive, exactly like [`AhoCorasick::find`] per set).
///
/// Used to share regex prefilters: the rules that read the same value
/// through the same transformation chain each ran their own literal scan
/// over it (~190 scans of a 64 KiB argument per transaction under the
/// full CRS); one shared scan answers all of them.
pub struct MultiSet {
    classes: [u8; 256],
    stride: usize,
    /// Premultiplied next-state offsets; match states are numbered last.
    trans: Vec<u32>,
    match_start: usize,
    /// u64 words per result bitset.
    words: usize,
    /// Per match state (in order), the bitset of sets with a literal
    /// ending there (including through failure links).
    outs: Vec<u64>,
    nsets: usize,
}

impl MultiSet {
    /// `sets[i]` is the literal set `i`. Empty literals are ignored; a set
    /// with no non-empty literal never reports.
    pub fn new(sets: &[Vec<Vec<u8>>]) -> MultiSet {
        let nsets = sets.len();
        let words = nsets.div_ceil(64).max(1);
        let mut classes = [0u8; 256];
        let mut nclasses = 1usize;
        let mut seen = [false; 256];
        for set in sets {
            for p in set {
                for &b in p {
                    seen[b.to_ascii_lowercase() as usize] = true;
                }
            }
        }
        for b in 0..256usize {
            if seen[b] && nclasses < 256 {
                classes[b] = nclasses as u8;
                nclasses += 1;
            }
        }
        for b in b'A'..=b'Z' {
            classes[b as usize] = classes[(b + 32) as usize];
        }
        let mut children: Vec<Vec<(u8, u32)>> = vec![Vec::new()];
        let mut own: Vec<Vec<u32>> = vec![Vec::new()];
        for (si, set) in sets.iter().enumerate() {
            for p in set {
                if p.is_empty() {
                    continue;
                }
                let mut st = 0usize;
                for &b in p {
                    let c = classes[b.to_ascii_lowercase() as usize];
                    st = match children[st].iter().find(|(k, _)| *k == c) {
                        Some(&(_, n)) => n as usize,
                        None => {
                            let n = children.len();
                            children.push(Vec::new());
                            own.push(Vec::new());
                            children[st].push((c, n as u32));
                            n
                        }
                    };
                }
                own[st].push(si as u32);
            }
        }
        let n = children.len();
        let mut trans = vec![0u32; n * nclasses];
        let mut fail = vec![0u32; n];
        let mut out = vec![0u64; n * words];
        let mut queue = std::collections::VecDeque::new();
        for &(c, child) in &children[0] {
            trans[c as usize] = child;
            queue.push_back(child);
        }
        let mut order = Vec::with_capacity(n);
        while let Some(u) = queue.pop_front() {
            let u = u as usize;
            order.push(u);
            let f = fail[u] as usize;
            for w in 0..words {
                out[u * words + w] = out[f * words + w];
            }
            for &si in &own[u] {
                out[u * words + si as usize / 64] |= 1u64 << (si % 64);
            }
            for c in 0..nclasses {
                trans[u * nclasses + c] = trans[f * nclasses + c];
            }
            for &(c, v) in &children[u] {
                fail[v as usize] = trans[f * nclasses + c as usize];
                trans[u * nclasses + c as usize] = v;
                queue.push_back(v);
            }
        }
        let is_match = |u: usize| out[u * words..(u + 1) * words].iter().any(|&w| w != 0);
        let mut ord: Vec<usize> = (0..n).filter(|&u| !is_match(u)).collect();
        let nonmatch = ord.len();
        ord.extend((0..n).filter(|&u| is_match(u)));
        let mut new_id = vec![0usize; n];
        for (i, &u) in ord.iter().enumerate() {
            new_id[u] = i;
        }
        let stride = nclasses;
        let mut ptrans = vec![0u32; n * stride];
        let mut outs = Vec::with_capacity((n - nonmatch) * words);
        for (i, &u) in ord.iter().enumerate() {
            for c in 0..stride {
                ptrans[i * stride + c] = (new_id[trans[u * stride + c] as usize] * stride) as u32;
            }
            if i >= nonmatch {
                outs.extend_from_slice(&out[u * words..(u + 1) * words]);
            }
        }
        MultiSet {
            classes,
            stride,
            trans: ptrans,
            match_start: nonmatch * stride,
            words,
            outs,
            nsets,
        }
    }

    pub fn nsets(&self) -> usize {
        self.nsets
    }

    /// Bytes held by the automaton (for limits and diagnostics).
    pub fn heap_bytes(&self) -> usize {
        self.trans.len() * 4 + self.outs.len() * 8
    }

    /// Bitset (`nsets` bits) of the sets with a literal in `hay`. The
    /// transaction budget is checked between 8 KiB blocks.
    pub fn scan(&self, hay: &[u8]) -> Result<Vec<u64>, crate::budget::Timeout> {
        let mut res = vec![0u64; self.words];
        let mut s = 0usize;
        for (k, block) in hay.chunks(8192).enumerate() {
            if k > 0 {
                crate::budget::check()?;
            }
            for &b in block {
                s = self.trans[s + self.classes[b as usize] as usize] as usize;
                if s >= self.match_start {
                    let o = (s - self.match_start) / self.stride * self.words;
                    for (r, &w) in res.iter_mut().zip(&self.outs[o..o + self.words]) {
                        *r |= w;
                    }
                }
            }
        }
        Ok(res)
    }
}

#[cfg(test)]
mod multiset_tests {
    use super::AhoCorasick;

    /// One shared pass agrees with one AhoCorasick per set.
    #[test]
    fn multiset_agrees_with_one_automaton_per_set() {
        use super::MultiSet;
        let mut x: u64 = 0x2545F4914F6CDD1D;
        let mut rnd = |m: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % m
        };
        let alpha = b"abcAB(-' \xc5";
        for _ in 0..300 {
            let nsets = 1 + rnd(130) as usize;
            let sets: Vec<Vec<Vec<u8>>> = (0..nsets)
                .map(|_| {
                    (0..1 + rnd(4))
                        .map(|_| {
                            (0..1 + rnd(4))
                                .map(|_| alpha[rnd(alpha.len() as u64) as usize])
                                .collect()
                        })
                        .collect()
                })
                .collect();
            let ms = MultiSet::new(&sets);
            let singles: Vec<AhoCorasick> = sets.iter().map(|s| AhoCorasick::new(s)).collect();
            for _ in 0..20 {
                let cap = if rnd(10) == 0 { 20_000 } else { 40 };
                let len = rnd(cap) as usize;
                let hay: Vec<u8> = (0..len).map(|_| alpha[rnd(alpha.len() as u64) as usize]).collect();
                let bits = ms.scan(&hay).unwrap();
                for (i, ac) in singles.iter().enumerate() {
                    let got = bits[i / 64] >> (i % 64) & 1 == 1;
                    assert_eq!(
                        got,
                        ac.is_match(&hay),
                        "set {i} {:?} on {:?}",
                        sets[i],
                        String::from_utf8_lossy(&hay)
                    );
                }
            }
        }
    }
}
