//! Hash destination chunks while the exact copied bytes are still hot.

pub(super) fn copy_hash(before: &[u8], source: &[u8], output: &mut [u8], after: &[u8]) -> u128 {
    let mut hash = twox_hash::XxHash3_128::default();
    hash.write(before);
    for (source, destination) in source.chunks(32 << 10).zip(output.chunks_mut(32 << 10)) {
        destination.copy_from_slice(source);
        // Hash the bytes actually placed, avoiding a second source observation
        // if another process changes a mapped input during the copy.
        hash.write(destination);
    }
    hash.write(after);
    hash.finish_128()
}

pub(super) fn hash(before: &[u8], body: &[u8], after: &[u8]) -> u128 {
    let mut hash = twox_hash::XxHash3_128::default();
    hash.write(before);
    hash.write(body);
    hash.write(after);
    hash.finish_128()
}
