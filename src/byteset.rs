//! A compact 256-bit set of bytes.

#[derive(Clone, Copy, PartialEq, Eq, Hash, Default, Debug)]
pub struct ByteSet([u64; 4]);

impl ByteSet {
    pub const fn new() -> Self {
        ByteSet([0; 4])
    }
    pub const fn full() -> Self {
        ByteSet([u64::MAX; 4])
    }
    pub fn single(b: u8) -> Self {
        let mut s = ByteSet::new();
        s.insert(b);
        s
    }
    pub fn from_bytes(bytes: &[u8]) -> Self {
        let mut s = ByteSet::new();
        for &b in bytes {
            s.insert(b);
        }
        s
    }
    #[inline]
    pub fn contains(&self, b: u8) -> bool {
        (self.0[(b >> 6) as usize] >> (b & 63)) & 1 == 1
    }
    #[inline]
    pub fn insert(&mut self, b: u8) {
        self.0[(b >> 6) as usize] |= 1u64 << (b & 63);
    }
    #[inline]
    pub fn remove(&mut self, b: u8) {
        self.0[(b >> 6) as usize] &= !(1u64 << (b & 63));
    }
    pub fn insert_range(&mut self, lo: u8, hi: u8) {
        for b in lo..=hi {
            self.insert(b);
        }
    }
    pub fn negate(&mut self) {
        for w in &mut self.0 {
            *w = !*w;
        }
    }
    pub fn negated(mut self) -> Self {
        self.negate();
        self
    }
    pub fn union(&mut self, o: &ByteSet) {
        for i in 0..4 {
            self.0[i] |= o.0[i];
        }
    }
    pub fn len(&self) -> u32 {
        self.0.iter().map(|w| w.count_ones()).sum()
    }
    pub fn is_empty(&self) -> bool {
        self.0 == [0; 4]
    }
    pub fn iter(&self) -> impl Iterator<Item = u8> + '_ {
        (0u16..256).map(|b| b as u8).filter(move |&b| self.contains(b))
    }
}

/// SWAR mask: 0x80 in each byte lane of `word` equal to `b`, 0 elsewhere.
/// Safe (no SIMD intrinsics, no unsafe); the classic has-zero-byte trick
/// applied to `word ^ broadcast(b)`.
#[inline]
pub(crate) fn byte_eq_mask(word: u64, b: u8) -> u64 {
    // Exact per-lane zero mask (the subtractive has-zero trick can
    // false-positive on a 0x01 lane after a zero lane, which would
    // corrupt candidate positions): the high bit of
    // ((x & 0x7f..) + 0x7f..) | x is clear iff the lane is zero, and
    // the addition never carries between lanes (max 0x7f + 0x7f).
    let x = word ^ u64::from_ne_bytes([b; 8]);
    !(((x & 0x7f7f_7f7f_7f7f_7f7f).wrapping_add(0x7f7f_7f7f_7f7f_7f7f)) | x) & 0x8080_8080_8080_8080
}

/// Length of the leading run of byte `b` in `s` (SWAR, 32 bytes/iter).
pub(crate) fn leading_run(s: &[u8], b: u8) -> usize {
    let mut i = 0;
    while i + 32 <= s.len() {
        let mut any = 0u64;
        for k in 0..4 {
            let w = u64::from_le_bytes(s[i + k * 8..i + k * 8 + 8].try_into().unwrap());
            any |= !byte_eq_mask(w, b);
        }
        if any != 0 {
            break;
        }
        i += 32;
    }
    while i + 8 <= s.len() {
        let w = u64::from_le_bytes(s[i..i + 8].try_into().unwrap());
        let m = byte_eq_mask(w, b);
        if m != 0x8080_8080_8080_8080 {
            // First lane without the 0x80 bit. Lanes are little-endian:
            // lane j occupies bits 8j..8j+8, its mask bit is 8j+7.
            let bad = !m & 0x8080_8080_8080_8080;
            return i + (bad.trailing_zeros() as usize) / 8;
        }
        i += 8;
    }
    while i < s.len() && s[i] == b {
        i += 1;
    }
    i
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn swar_helpers() {
        for b in [0u8, 1, b'a', 0x80, 0xFF] {
            for pos in 0..8 {
                let mut w = [b ^ 0xFF; 8];
                w[pos] = b;
                let m = byte_eq_mask(u64::from_le_bytes(w), b);
                assert_eq!(m, 0x80u64 << (pos * 8), "b={b} pos={pos}");
            }
            assert_eq!(byte_eq_mask(u64::from_le_bytes([b; 8]), b), 0x8080_8080_8080_8080);
            assert_eq!(byte_eq_mask(u64::from_le_bytes([b ^ 1; 8]), b), 0);
        }
        for n in [0usize, 1, 7, 8, 9, 31, 32, 33, 100] {
            let mut s = vec![b'x'; n];
            assert_eq!(leading_run(&s, b'x'), n);
            s.push(b'y');
            assert_eq!(leading_run(&s, b'x'), n);
            assert_eq!(leading_run(&s, b'y'), usize::from(n == 0));
        }
    }
}
