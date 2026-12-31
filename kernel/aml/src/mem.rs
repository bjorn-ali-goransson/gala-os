//! Fallible allocation (kernel/clippy.toml bans the infallible kind): a
//! push after its room is reserved, a value alone in a vector of its own,
//! a copy of a slice. Each failure is `Error::OutOfMemory`.

use crate::error::ErrorKind;
use alloc::vec::Vec;

pub type MemResult<T> = Result<T, ErrorKind>;

pub trait TryPush<T> {
    fn try_push(&mut self, value: T) -> MemResult<()>;
}

#[allow(clippy::disallowed_methods)] // room is reserved first, so push cannot allocate
impl<T> TryPush<T> for Vec<T> {
    fn try_push(&mut self, value: T) -> MemResult<()> {
        self.try_reserve(1).map_err(|_| ErrorKind::OutOfMemory)?;
        self.push(value);
        Ok(())
    }
}

/// `bytes` copied into a new vector.
#[allow(clippy::disallowed_methods)] // room is reserved first
pub fn copy_bytes(bytes: &[u8]) -> MemResult<Vec<u8>> {
    let mut v = Vec::new();
    v.try_reserve_exact(bytes.len()).map_err(|_| ErrorKind::OutOfMemory)?;
    v.extend_from_slice(bytes);
    Ok(v)
}

/// `len` zero bytes.
pub fn zeroes(len: usize) -> MemResult<Vec<u8>> {
    let mut v = Vec::new();
    v.try_reserve_exact(len).map_err(|_| ErrorKind::OutOfMemory)?;
    v.resize(len, 0);
    Ok(v)
}

/// `value` on the heap: a vector holding it alone. Not a `Box`: turning a
/// vector into one (`into_boxed_slice`) may reallocate and abort, and a
/// fallible `Box::new` needs `unsafe` or an unstable API (`cargo xtask
/// alloc-audit` follows this crate's calls).
pub fn try_box<T>(value: T) -> MemResult<Vec<T>> {
    let mut v = Vec::new();
    v.try_reserve_exact(1).map_err(|_| ErrorKind::OutOfMemory)?;
    v.try_push(value)?;
    Ok(v)
}
