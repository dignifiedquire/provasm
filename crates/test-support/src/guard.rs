//! Values with inaccessible memory directly before or after them.
#![allow(
    clippy::integer_division_remainder_used,
    reason = "sizes of public test values"
)]

use core::{
    ops::{Deref, DerefMut},
    ptr::NonNull,
};

use proptest::{collection::vec, prelude::*};
use provasm_core::Aligned32;

/// The side of a value where the inaccessible memory starts.
#[derive(Clone, Copy, Debug)]
pub enum Edge {
    /// The value starts where the accessible memory starts.
    Start,
    /// The value ends where the accessible memory ends.
    End,
}

/// Marks types every byte pattern is a value of.
///
/// # Safety
///
/// The type holds only integers and has no niche.
pub unsafe trait Plain {}

// SAFETY: every bit pattern of an integer is a value.
unsafe impl Plain for u8 {}
// SAFETY: as for `u8`.
unsafe impl Plain for u16 {}
// SAFETY: as for `u8`.
unsafe impl Plain for u32 {}
// SAFETY: as for `u8`.
unsafe impl Plain for u64 {}
// SAFETY: as for `u8`.
unsafe impl Plain for i16 {}
// SAFETY: as for `u8`.
unsafe impl Plain for i32 {}
// SAFETY: as for `u8`.
unsafe impl Plain for i64 {}
// SAFETY: an array adds nothing to its elements.
unsafe impl<T: Plain, const N: usize> Plain for [T; N] {}
// SAFETY: the wrapper adds only padding, which holds no value.
unsafe impl<T: Plain> Plain for Aligned32<T> {}

/// A value with an inaccessible page before and after the pages holding it.
#[derive(Debug)]
pub struct Placed<T> {
    map: NonNull<u8>,
    size: usize,
    value: NonNull<T>,
}

impl<T: Plain> Placed<T> {
    /// Places a value at `edge`, holding `bytes` repeated from `offset`.
    ///
    /// # Panics
    ///
    /// If `bytes` is empty or the system refuses the memory.
    #[must_use]
    pub fn new(edge: Edge, bytes: &[u8], offset: usize) -> Self {
        assert!(!bytes.is_empty());
        let page = pages::size();
        let len = size_of::<T>();
        let span = len.max(1).div_ceil(page) * page;
        let size = span + 2 * page;
        let map = pages::map(size);
        // SAFETY: the mapping has `size` bytes: a page, `span` bytes and a page. The value lies
        // in the span, at its start or its end, and both are multiples of the alignment.
        let value = unsafe {
            pages::forbid(map.as_ptr(), page);
            pages::forbid(map.as_ptr().add(page + span), page);
            let start = match edge {
                Edge::Start => map.add(page),
                Edge::End => map.add(page + span - len),
            };
            for (at, byte) in bytes.iter().cycle().skip(offset % bytes.len()).enumerate() {
                if at == len {
                    break;
                }
                start.add(at).write(*byte);
            }
            start.cast::<T>()
        };
        assert!(value.is_aligned());
        Self { map, size, value }
    }
}

impl<T> Deref for Placed<T> {
    type Target = T;

    fn deref(&self) -> &T {
        // SAFETY: `new` wrote every byte of the value, and `self` owns the mapping.
        unsafe { self.value.as_ref() }
    }
}

impl<T> DerefMut for Placed<T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: as for `deref`, and `self` is borrowed mutably.
        unsafe { self.value.as_mut() }
    }
}

impl<T> Drop for Placed<T> {
    fn drop(&mut self) {
        // SAFETY: `map` is the mapping of `size` bytes `new` made.
        unsafe { pages::unmap(self.map.as_ptr(), self.size) };
    }
}

/// Returns bytes to fill arguments with: all zero, all one, or arbitrary.
pub fn pattern() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        1 => Just(vec![0x00; 64]),
        1 => Just(vec![0xff; 64]),
        6 => vec(any::<u8>(), 257),
    ]
}

/// Returns `N` scalar arguments, each small or arbitrary.
pub fn scalars<const N: usize>() -> impl Strategy<Value = [u64; N]> {
    let scalar = prop_oneof![0..200_u64, any::<u64>()];
    vec(scalar, N).prop_map(|scalars| {
        let mut array = [0; N];
        array.copy_from_slice(&scalars);
        array
    })
}

#[cfg(unix)]
mod pages {
    use core::{ffi::c_void, ptr, ptr::NonNull};

    pub(super) fn size() -> usize {
        // SAFETY: `sysconf` reads a system constant.
        let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        usize::try_from(size).unwrap_or(4096)
    }

    pub(super) fn map(size: usize) -> NonNull<u8> {
        // SAFETY: an anonymous private mapping at an address the system chooses.
        let map = unsafe {
            libc::mmap(
                ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        assert_ne!(map, libc::MAP_FAILED);
        NonNull::new(map.cast()).expect("a mapping is not at address zero")
    }

    pub(super) unsafe fn forbid(page: *mut u8, size: usize) {
        // SAFETY: the caller passes whole pages of a mapping made by `map`.
        let result = unsafe { libc::mprotect(page.cast::<c_void>(), size, libc::PROT_NONE) };
        assert_eq!(result, 0);
    }

    pub(super) unsafe fn unmap(map: *mut u8, size: usize) {
        // SAFETY: the caller passes a mapping made by `map` and its size.
        unsafe { libc::munmap(map.cast::<c_void>(), size) };
    }
}

#[cfg(windows)]
mod pages {
    use core::{ffi::c_void, ptr, ptr::NonNull};

    const MEM_COMMIT_AND_RESERVE: u32 = 0x3000;
    const MEM_RELEASE: u32 = 0x8000;
    const PAGE_NOACCESS: u32 = 0x01;
    const PAGE_READWRITE: u32 = 0x04;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn VirtualAlloc(address: *mut c_void, size: usize, kind: u32, protect: u32) -> *mut c_void;
        fn VirtualProtect(address: *mut c_void, size: usize, protect: u32, old: *mut u32) -> i32;
        fn VirtualFree(address: *mut c_void, size: usize, kind: u32) -> i32;
    }

    pub(super) fn size() -> usize {
        4096
    }

    pub(super) fn map(size: usize) -> NonNull<u8> {
        // SAFETY: a new private region at an address the system chooses.
        let map = unsafe {
            VirtualAlloc(
                ptr::null_mut(),
                size,
                MEM_COMMIT_AND_RESERVE,
                PAGE_READWRITE,
            )
        };
        NonNull::new(map.cast()).expect("the system has memory for a test value")
    }

    pub(super) unsafe fn forbid(page: *mut u8, size: usize) {
        let mut old = 0;
        // SAFETY: the caller passes whole pages of a region made by `map`.
        let result = unsafe { VirtualProtect(page.cast(), size, PAGE_NOACCESS, &raw mut old) };
        assert_ne!(result, 0);
    }

    pub(super) unsafe fn unmap(map: *mut u8, _size: usize) {
        // SAFETY: the caller passes a region made by `map`.
        unsafe { VirtualFree(map.cast(), 0, MEM_RELEASE) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placed_value_touches_its_edge() {
        let page = pages::size();
        let start = Placed::<[u64; 3]>::new(Edge::Start, &[1, 2, 3], 0);
        let end = Placed::<[u64; 3]>::new(Edge::End, &[1, 2, 3], 0);

        assert_eq!(start.as_ptr().addr() % page, 0);
        assert_eq!(end.as_ptr_range().end.addr() % page, 0);
    }

    #[test]
    fn placed_value_holds_the_bytes_from_the_offset() {
        let value = Placed::<[u8; 5]>::new(Edge::End, &[1, 2, 3], 2);

        assert_eq!(*value, [3, 1, 2, 3, 1]);
    }

    #[test]
    fn placed_value_of_no_size_and_of_32_byte_alignment_are_accepted() {
        let empty = Placed::<[u64; 0]>::new(Edge::End, &[1], 0);
        let aligned = Placed::<Aligned32<[i32; 256]>>::new(Edge::End, &[1], 0);

        assert!(empty.is_empty());
        assert_eq!(aligned.0[255], 0x0101_0101);
    }
}
