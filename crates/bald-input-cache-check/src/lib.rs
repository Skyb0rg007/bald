//! Checksums that let a link cache damaged on disk be ignored rather than
//! trusted.

/// The checksum an entry keeps of the tables derived from its input and of
/// the keys they were hashed with. None of them is rewritten in place.
pub fn table_check(keys: &[u8], tables: [&[u8]; 5]) -> u32 {
    table_check_seed(blob_check(keys), tables)
}

/// The same wire check, with immutable name-key material hashed once.
pub fn table_check_seed(mut check: u32, tables: [&[u8]; 5]) -> u32 {
    for table in tables {
        check = check.rotate_left(5) ^ blob_check(table);
    }
    check
}

/// Hash the canonical little-endian encoding of copied/installed name keys.
pub fn key_check<const N: usize>(words: &[u64; N]) -> u32 {
    blob_check((*words).map(u64::to_le_bytes).as_flattened())
}

/// The checksum of one region (a patch blob, or a table).
pub fn blob_check(bytes: &[u8]) -> u32 {
    let wide = twox_hash::XxHash3_128::oneshot(bytes);
    (wide as u32) ^ ((wide >> 32) as u32) ^ ((wide >> 64) as u32) ^ ((wide >> 96) as u32)
}

/// Bind ordered immutable descriptor fields without allocating a concatenation.
pub fn fields_check<const N: usize>(fields: [&[u8]; N]) -> u32 {
    fields.into_iter().fold(0x91e1_0da5, |check, field| {
        check.rotate_left(7) ^ blob_check(field)
    })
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

#[cfg(test)]
mod tests {
    use super::{blob_check, key_check, table_check, table_check_seed};
    #[test]
    fn prehashed_keys_preserve_checks_and_keep_every_table_bound() {
        let words = [0x0123456789abcdef, 0xfedcba9876543210];
        let bytes = words.map(u64::to_le_bytes);
        let seed = key_check(&words);
        assert_eq!(seed, blob_check(bytes.as_flattened()));
        let tables: [&[u8]; 5] = [b"globals", b"signatures", b"lengths", b"gc", b"merges"];
        assert_eq!(
            table_check(bytes.as_flattened(), tables),
            table_check_seed(seed, tables)
        );
        for i in 0..5 {
            let mut changed = tables;
            changed[i] = b"corrupt";
            assert_ne!(
                table_check_seed(seed, changed),
                table_check_seed(seed, tables)
            );
        }
        assert_ne!(
            table_check_seed(seed ^ 1, tables),
            table_check_seed(seed, tables)
        );
    }
}
