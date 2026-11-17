//! A global symbol's name split into a pointer and a separate 32-bit length,
//! so the length can share a word with other narrow fields of the symbol.
use std::marker::PhantomData;
use std::ptr::NonNull;

/// The first byte of a name borrowed for `'link`; the length lives beside it.
#[derive(Clone, Copy)]
pub struct NamePtr<'link> {
    start: NonNull<u8>,
    life: PhantomData<&'link [u8]>,
}

// SAFETY: a NamePtr only ever reads the immutable bytes of a `&'link [u8]`,
// which are themselves Send and Sync.
unsafe impl Send for NamePtr<'_> {}
// SAFETY: as above.
unsafe impl Sync for NamePtr<'_> {}

impl<'link> NamePtr<'link> {
    /// Split `name` into its start and a 32-bit length.
    #[inline]
    pub fn new(name: &'link [u8]) -> (Self, u32) {
        let len = u32::try_from(name.len()).expect("symbol name longer than 4 GiB");
        (Self { start: NonNull::from(name).cast(), life: PhantomData }, len)
    }

    /// The name, given the length `new` returned with this pointer.
    /// # Safety
    /// `len` must be the length returned alongside this pointer.
    #[inline]
    pub unsafe fn get(self, len: u32) -> &'link [u8] {
        // SAFETY: `start` and `len` describe one live `&'link [u8]`.
        unsafe { std::slice::from_raw_parts(self.start.as_ptr(), len as usize) }
    }
}
