//! Keep fuzzer input mmap-aligned without leaking one allocation per
//! execution. The parser normally borrows mapped files, whose base is at
//! least 8-byte aligned; feeding libFuzzer's byte slice directly would spend
//! too much coverage on alignment rejection paths.

pub struct AlignedBytes {
    words: Vec<u64>,
    len: usize,
}

impl AlignedBytes {
    pub fn new(data: &[u8]) -> Self {
        let mut words = vec![0u64; data.len().div_ceil(8).max(1)];
        // SAFETY: `words` owns `words.len() * 8` initialized bytes. Viewing
        // those bytes as u8 preserves the allocation's 8-byte alignment.
        let bytes = unsafe {
            std::slice::from_raw_parts_mut(words.as_mut_ptr().cast::<u8>(), words.len() * 8)
        };
        bytes[..data.len()].copy_from_slice(data);
        Self {
            words,
            len: data.len(),
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: `len` never exceeds the initialized backing allocation and
        // the returned borrow cannot outlive `self`.
        unsafe { std::slice::from_raw_parts(self.words.as_ptr().cast::<u8>(), self.len) }
    }
}
