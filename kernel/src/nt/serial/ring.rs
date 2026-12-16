//! A port's input queue: a ring of bytes whose room is allocated once
//! (at the port's first open, and again by IOCTL_SERIAL_SET_QUEUE_SIZE),
//! so that taking bytes from the UART never allocates. A byte that finds
//! it full is refused, which the port counts as a queue overrun
//! (SERIAL_ERROR_QUEUEOVERRUN, ClearCommError's CE_RXOVER).

use alloc::vec::Vec;

use crate::nt::status::NtStatus;

pub struct Ring {
    buf: Vec<u8>,
    /// Where the oldest byte is.
    head: usize,
    len: usize,
}

impl Ring {
    /// An empty ring with room for `capacity` bytes (at least 1).
    pub fn new(capacity: usize) -> Result<Ring, NtStatus> {
        let capacity = capacity.max(1);
        let mut buf = Vec::new();
        buf.try_reserve_exact(capacity).map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
        buf.resize(capacity, 0);
        Ok(Ring { buf, head: 0, len: 0 })
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn capacity(&self) -> usize {
        self.buf.len()
    }

    /// Room left.
    pub fn free(&self) -> usize {
        self.buf.len() - self.len
    }

    /// Queues `byte`; false (and nothing queued) when the ring is full.
    pub fn push(&mut self, byte: u8) -> bool {
        if self.len == self.buf.len() {
            return false;
        }
        let at = (self.head + self.len) % self.buf.len();
        self.buf[at] = byte;
        self.len += 1;
        true
    }

    /// Moves the oldest bytes into `out`, as many as fit: how many.
    pub fn take(&mut self, out: &mut [u8]) -> usize {
        let n = out.len().min(self.len);
        for o in &mut out[..n] {
            *o = self.buf[self.head];
            self.head = (self.head + 1) % self.buf.len();
        }
        self.len -= n;
        if self.len == 0 {
            self.head = 0;
        }
        n
    }

    pub fn clear(&mut self) {
        self.head = 0;
        self.len = 0;
    }

    /// Gives the ring room for `capacity` bytes, keeping what it holds
    /// (never less than that). The old room is kept if the new cannot be
    /// had.
    pub fn resize(&mut self, capacity: usize) -> Result<(), NtStatus> {
        let mut bigger = Ring::new(capacity.max(self.len))?;
        let mut chunk = [0u8; 256];
        loop {
            let n = self.take(&mut chunk);
            if n == 0 {
                break;
            }
            for &b in &chunk[..n] {
                bigger.push(b);
            }
        }
        *self = bigger;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_come_out_in_the_order_they_went_in_across_the_wrap() {
        let mut r = Ring::new(4).unwrap();
        let mut out = [0u8; 4];
        for round in 0..10u8 {
            assert!(r.push(round));
            assert!(r.push(round + 100));
            assert_eq!(r.take(&mut out[..1]), 1);
            assert_eq!(out[0], round);
            assert_eq!(r.take(&mut out), 1);
            assert_eq!(out[0], round + 100);
        }
        assert_eq!(r.len(), 0);
    }

    #[test]
    fn a_full_ring_refuses_the_next_byte_and_keeps_the_others() {
        let mut r = Ring::new(3).unwrap();
        assert!(r.push(1) && r.push(2) && r.push(3));
        assert!(!r.push(4));
        assert_eq!(r.free(), 0);
        let mut out = [0u8; 8];
        assert_eq!(r.take(&mut out), 3);
        assert_eq!(&out[..3], &[1, 2, 3]);
    }

    #[test]
    fn resizing_keeps_what_is_queued() {
        let mut r = Ring::new(4).unwrap();
        r.push(9);
        r.take(&mut [0u8; 1]);
        for b in 1..=4 {
            r.push(b);
        }
        r.resize(16).unwrap();
        assert_eq!((r.capacity(), r.len()), (16, 4));
        // Never smaller than what it holds.
        r.resize(2).unwrap();
        assert_eq!(r.capacity(), 4);
        let mut out = [0u8; 8];
        assert_eq!(r.take(&mut out), 4);
        assert_eq!(&out[..4], &[1, 2, 3, 4]);
    }
}
