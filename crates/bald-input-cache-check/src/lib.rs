//! Checksums that let a link cache damaged on disk be ignored rather than
//! trusted.

/// The checksum an entry keeps of the tables derived from its input and of
/// the keys they were hashed with. None of them is rewritten in place.
pub fn table_check(keys: &[u8], tables: [&[u8]; 5]) -> u32 {
    let mut check = blob_check(keys);
    for table in tables {
        check = check.rotate_left(5) ^ blob_check(table);
    }
    check
}

/// The checksum of one region (a patch blob, or a table).
pub fn blob_check(bytes: &[u8]) -> u32 {
    let wide = twox_hash::XxHash3_128::oneshot(bytes);
    (wide as u32) ^ ((wide >> 32) as u32) ^ ((wide >> 64) as u32) ^ ((wide >> 96) as u32)
}

/// `blob_check` of `blob`, mapped at file offset `blob_offset`, once
/// `writes` (file offset, bytes) land in it: what a patch commit stores
/// beside the fields it rewrites. None when a write falls outside it.
pub fn rewritten_blob_check<'a>(
    blob: &[u8],
    blob_offset: usize,
    writes: impl IntoIterator<Item = (usize, &'a [u8])>,
) -> Option<u32> {
    let mut rewritten = blob.to_vec();
    for (offset, bytes) in writes {
        let start = offset.checked_sub(blob_offset)?;
        rewritten
            .get_mut(start..start.checked_add(bytes.len())?)?
            .copy_from_slice(bytes);
    }
    Some(blob_check(&rewritten))
}
