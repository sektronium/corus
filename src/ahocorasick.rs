//! ASCII case-insensitive Aho-Corasick automaton (full DFA over byte classes).
//! Used by @pm / @pmFromFile and as the regex literal prefilter.

pub struct AhoCorasick {
    classes: [u8; 256],
    nclasses: usize,
    /// Transition table with the next row's base offset precomputed
    /// (`next_state * nclasses`), so the scan loop needs no multiply
    /// and no separate output load per byte: bit 31 marks a row whose
    /// state has output (pattern index recovered from `out` on match,
    /// the cold path). Construction falls back to plain state ids --
    /// flagged by `encoded == false` -- only if the table would not
    /// fit under bit 31, which needs >2^31 entries.
    trans: Vec<u32>,
    encoded: bool,
    out: Vec<u32>,
    patterns: Vec<Vec<u8>>,
}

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
        let encoded = (n as u64) * (nclasses as u64) < (1u64 << 31);
        if encoded {
            for v in trans.iter_mut() {
                let st = *v as usize;
                *v = (st * nclasses) as u32 | if out[st] != 0 { 1 << 31 } else { 0 };
            }
        }
        AhoCorasick {
            classes,
            nclasses,
            trans,
            encoded,
            out,
            patterns: pats,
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
        // Budget checked per chunk, not per byte; chunking does not
        // change which match is reported (first end wins, scanned
        // left to right either way). The first chunk is 8191 bytes so
        // checks land exactly where the old per-byte ticker put them:
        // before bytes 8191, 16383, ... -- never one byte later.
        let mut base = 0usize; // row base (encoded) or state id (fallback)
        let mut off = 0usize;
        let (first, rest) = hay.split_at(8191.min(hay.len()));
        for chunk in std::iter::once(first).chain(rest.chunks(8192)) {
            if off > 0 {
                crate::budget::check()?;
            }
            if self.encoded {
                for (j, &b) in chunk.iter().enumerate() {
                    let v = self.trans[base + self.classes[b as usize] as usize];
                    base = (v & !(1 << 31)) as usize;
                    if v >> 31 != 0 {
                        let o = self.out[base / self.nclasses];
                        return Ok(Some(((o - 1) as usize, off + j + 1)));
                    }
                }
            } else {
                for (j, &b) in chunk.iter().enumerate() {
                    base = self.trans[base * self.nclasses + self.classes[b as usize] as usize] as usize;
                    let o = self.out[base];
                    if o != 0 {
                        return Ok(Some(((o - 1) as usize, off + j + 1)));
                    }
                }
            }
            off += chunk.len();
        }
        Ok(None)
    }

    #[inline]
    pub fn is_match(&self, hay: &[u8]) -> bool {
        self.find(hay).is_some()
    }

    pub fn pattern(&self, i: usize) -> &[u8] {
        &self.patterns[i]
    }
}
