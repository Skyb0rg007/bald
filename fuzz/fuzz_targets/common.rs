//! Shared harness helper: the parse APIs take `&'static [u8]` (arena/mmap
//! backed in real links) and expect mmap-grade alignment; a Box<[u8]> is
//! 1-aligned and would just exercise the alignment-bail path. Copy into a
//! leaked, 8-aligned buffer instead. The leak per exec is inherent to the
//! arena design — campaigns run in fork mode with an RSS limit.
pub fn leak_aligned(data: &[u8]) -> &'static [u8] {
    let words = data.len().div_ceil(8);
    let mut v: Vec<u64> = vec![0; words.max(1)];
    let bytes = unsafe {
        std::slice::from_raw_parts_mut(v.as_mut_ptr() as *mut u8, words * 8)
    };
    bytes[..data.len()].copy_from_slice(data);
    let leaked: &'static mut [u64] = Vec::leak(v);
    unsafe { std::slice::from_raw_parts(leaked.as_ptr() as *const u8, data.len()) }
}
