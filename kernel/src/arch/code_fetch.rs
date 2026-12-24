//! Program code as the x86-64 interpreter fetches it (`x64_interp`'s
//! `SpaceBus::fetch`), while other threads may be writing it.
//!
//! x86 sees a naturally aligned store of 1, 2, 4 or 8 bytes whole: the
//! processor that runs code another one patches (a JIT rewriting an
//! instruction's immediate, xmodify_test's phase 3) executes either the
//! old instruction or the new one. The interpreter's stores of such a
//! value are one atomic access (`write_host`), and the translated code's
//! are too; a fetch read byte by byte would still take some of the
//! store's bytes from before it and some from after, and run an
//! instruction no one wrote (0x12ff then 0x1300 read as 0x13ff). So the
//! bytes are read here by the naturally aligned 8-byte words that hold
//! them, each one atomic load: every such store lies inside one word.

use core::sync::atomic::{AtomicU64, Ordering};

/// Reads `buf.len()` bytes at host address `at`, all inside one page of
/// memory this thread may read (`x64_interp`'s `read_host` says why the
/// frame stays), by the aligned 8-byte words that hold them, each one
/// atomic load (acquire, as `read_host`'s). A word may hold bytes before
/// `at` or after the end: they are in the same page (a page is a whole
/// number of words) and only read.
pub fn read(at: usize, buf: &mut [u8]) {
    let end = at + buf.len();
    let mut word = at & !7;
    while word < end {
        // SAFETY: an aligned word of the page that `at..end` lies in, which
        // the caller may read; other threads access it only atomically or
        // byte-wise.
        let w =
            unsafe { AtomicU64::from_ptr(word as *mut u64).load(Ordering::Acquire) }.to_le_bytes();
        let (from, to) = (word.max(at), (word + 8).min(end));
        buf[from - at..to - at].copy_from_slice(&w[from - word..to - word]);
        word += 8;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicBool, AtomicU32};
    use std::sync::Arc;

    /// Every length at every offset of a word reads the bytes there.
    #[test]
    fn reads_the_bytes_asked_for() {
        let words: alloc::vec::Vec<u64> =
            (0..8u64).map(|k| 0x0807_0605_0403_0201 + k * 0x0808_0808_0808_0808).collect();
        let base = words.as_ptr() as usize;
        for at in 0..17 {
            for len in 0..=15 {
                let mut buf = [0u8; 15];
                read(base + at, &mut buf[..len]);
                let want: alloc::vec::Vec<u8> = (0..len).map(|k| (at + k + 1) as u8).collect();
                assert_eq!(&buf[..len], &want[..], "at {at}, {len} bytes");
            }
        }
    }

    /// A fetch of `mov eax, imm32` while another thread rewrites its
    /// aligned immediate between two values that differ in every byte
    /// sees one value or the other, never a mix (byte by byte it does
    /// within a few thousand reads on a host with two processors).
    #[test]
    fn a_patched_immediate_is_read_whole() {
        let code = Arc::new([const { AtomicU64::new(0) }; 2]);
        let base = code.as_ptr() as usize;
        let (old, new) = (0x00ff_00ffu32, 0xff00_ff00u32);
        // nop, nop, nop, mov eax, imm32 (at offset 4), ret
        let mut bytes = [0x90u8, 0x90, 0x90, 0xb8, 0, 0, 0, 0, 0xc3, 0, 0, 0, 0, 0, 0, 0];
        bytes[4..8].copy_from_slice(&old.to_le_bytes());
        code[0].store(u64::from_le_bytes(bytes[..8].try_into().unwrap()), Ordering::Relaxed);
        code[1].store(u64::from_le_bytes(bytes[8..].try_into().unwrap()), Ordering::Relaxed);
        let stop = Arc::new(AtomicBool::new(false));
        let writer = {
            let (code, stop) = (code.clone(), stop.clone());
            std::thread::spawn(move || {
                let imm = (code.as_ptr() as usize + 4) as *const AtomicU32;
                let mut k = 0u32;
                while !stop.load(Ordering::Relaxed) {
                    // SAFETY: the aligned immediate inside `code`.
                    unsafe { (*imm).store(if k & 1 == 0 { new } else { old }, Ordering::Release) };
                    k = k.wrapping_add(1);
                }
            })
        };
        let mut seen = [0usize; 2];
        for _ in 0..2_000_000 {
            let mut buf = [0u8; 15];
            read(base, &mut buf[..15]);
            let imm = u32::from_le_bytes(buf[4..8].try_into().unwrap());
            assert!(imm == old || imm == new, "a mix of two stores: {imm:#010x}");
            assert_eq!(&buf[..4], &[0x90, 0x90, 0x90, 0xb8]);
            assert_eq!(buf[8], 0xc3);
            seen[usize::from(imm == new)] += 1;
        }
        stop.store(true, Ordering::Relaxed);
        writer.join().unwrap();
        assert!(seen[0] > 0 || seen[1] > 0);
    }
}
