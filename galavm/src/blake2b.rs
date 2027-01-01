//! BLAKE2b-512 (RFC 7693): the hash limine.conf puts after each path
//! (`#<128 hex digits>`), which galavm checks as Limine does
//! (`hash_mismatch_panic`), so the chain of trust (ARCHITECTURE "Chain of
//! trust") starts at galavm as it does at Limine.

const IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

fn mix(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

/// A round, its schedule (the RFC's SIGMA row) written out: a table's
/// indices are looked up and checked for each word, which takes twice as
/// long, and an image is hundreds of megabytes.
macro_rules! round {
    ($v:ident, $m:ident, $a:literal, $b:literal, $c:literal, $d:literal, $e:literal, $f:literal,
     $g:literal, $h:literal, $i:literal, $j:literal, $k:literal, $l:literal, $n:literal,
     $o:literal, $p:literal, $q:literal) => {
        mix(&mut $v, 0, 4, 8, 12, $m[$a], $m[$b]);
        mix(&mut $v, 1, 5, 9, 13, $m[$c], $m[$d]);
        mix(&mut $v, 2, 6, 10, 14, $m[$e], $m[$f]);
        mix(&mut $v, 3, 7, 11, 15, $m[$g], $m[$h]);
        mix(&mut $v, 0, 5, 10, 15, $m[$i], $m[$j]);
        mix(&mut $v, 1, 6, 11, 12, $m[$k], $m[$l]);
        mix(&mut $v, 2, 7, 8, 13, $m[$n], $m[$o]);
        mix(&mut $v, 3, 4, 9, 14, $m[$p], $m[$q]);
    };
}

fn compress(h: &mut [u64; 8], block: &[u8; 128], t: u128, last: bool) {
    let mut m = [0u64; 16];
    for (w, b) in m.iter_mut().zip(block.as_chunks().0) {
        *w = u64::from_le_bytes(*b);
    }
    let mut v = [0u64; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&IV);
    v[12] ^= t as u64;
    v[13] ^= (t >> 64) as u64;
    if last {
        v[14] = !v[14];
    }
    round!(v, m, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
    round!(v, m, 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3);
    round!(v, m, 11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4);
    round!(v, m, 7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8);
    round!(v, m, 9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13);
    round!(v, m, 2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9);
    round!(v, m, 12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11);
    round!(v, m, 13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10);
    round!(v, m, 6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5);
    round!(v, m, 10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0);
    round!(v, m, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
    round!(v, m, 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3);
    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

/// BLAKE2b with a 64-byte digest and no key, of data that comes in pieces.
pub struct Blake2b {
    h: [u64; 8],
    /// Bytes compressed.
    t: u128,
    /// What came after them: at least a byte once any came, as the last
    /// block, full or not, is compressed as the last.
    block: [u8; 128],
    len: usize,
}

impl Default for Blake2b {
    fn default() -> Self {
        let mut h = IV;
        // Parameter block: digest length 64, no key, fanout 1, depth 1.
        h[0] ^= 0x0101_0040;
        Blake2b { h, t: 0, block: [0; 128], len: 0 }
    }
}

impl Blake2b {
    pub fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.len == self.block.len() {
                self.t += 128;
                compress(&mut self.h, &self.block, self.t, false);
                self.len = 0;
            }
            // Whole blocks straight from the data, but the last.
            while self.len == 0 && data.len() > 128 {
                let Some((block, rest)) = data.split_first_chunk::<128>() else { break };
                self.t += 128;
                compress(&mut self.h, block, self.t, false);
                data = rest;
            }
            let n = data.len().min(128 - self.len);
            self.block[self.len..self.len + n].copy_from_slice(&data[..n]);
            self.len += n;
            data = &data[n..];
        }
    }

    /// The digest as lowercase hex, as b2sum and limine.conf write it.
    pub fn hex(mut self) -> String {
        self.block[self.len..].fill(0);
        compress(&mut self.h, &self.block, self.t + self.len as u128, true);
        self.h.iter().flat_map(|w| w.to_le_bytes()).map(|b| format!("{b:02x}")).collect()
    }
}

/// The digest of `data`, in hex.
pub fn hex(data: &[u8]) -> String {
    let mut b = Blake2b::default();
    b.update(data);
    b.hex()
}

#[cfg(test)]
mod tests {
    use super::{Blake2b, hex};

    // RFC 7693 Appendix A ("abc"), and b2sum's answers.
    #[test]
    fn known_digests() {
        assert_eq!(
            hex(b"abc"),
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1\
             7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        );
        assert_eq!(
            hex(b""),
            "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419\
             d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce"
        );
        // Three blocks, the last partial (the counter across blocks):
        // b2sum's answer for 300 'a's.
        assert_eq!(
            hex(&[0x61u8; 300]),
            "a2ff3040eda405b929c2fc2fd93e8add6ac3bb5369b679bae170ac6956863ca0\
             06285f132a868000fc3fae5bc696e5d17fe3fddfb4a342876c40451184742986"
        );
    }

    #[test]
    fn pieces_make_the_digest_of_the_whole() {
        let data: Vec<u8> = (0..1000u32).map(|i| (i * 7) as u8).collect();
        for len in [0, 1, 127, 128, 129, 256, 257, 1000] {
            let whole = hex(&data[..len]);
            for piece in [1, 63, 128, 200, 256] {
                let mut b = Blake2b::default();
                data[..len].chunks(piece).for_each(|c| b.update(c));
                assert_eq!(b.hex(), whole, "{len} bytes in pieces of {piece}");
            }
        }
    }
}
