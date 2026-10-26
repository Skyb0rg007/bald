const PAGE: u64 = 1 << bald_macho_types::CS_PAGE_SIZE_LOG2;

/// Slots requiring new hashes after a sparse patch, including changed tail
/// extents and absent predecessor slots. Ignore writes outside signed bytes.
pub fn changed_hash_slots(
    old: u64,
    new: u64,
    old_count: usize,
    uuid: usize,
    changed: impl Iterator<Item = usize>,
) -> Vec<usize> {
    let slots = new.div_ceil(PAGE) as usize;
    let boundary = if old == new {
        slots
    } else {
        (old.min(new) / PAGE) as usize
    };
    let mut fresh: Vec<_> = changed
        .filter(|&index| index < slots)
        .chain(boundary.min(old_count)..slots)
        .chain(std::iter::once(uuid))
        .collect();
    fresh.sort_unstable();
    fresh.dedup();
    fresh
}

/// Whole signed pages known to contain zeros. These may remain holes when
/// publishing to an empty inode; partial final pages are never included.
pub fn zero_ranges(hashes: &[[u8; 32]], limit: u64) -> Vec<(u64, u64)> {
    let zero = bald_sha256::sha256(&[0; PAGE as usize]);
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    for (index, hash) in hashes.iter().take((limit / PAGE) as usize).enumerate() {
        if *hash != zero {
            continue;
        }
        let at = index as u64 * PAGE;
        match ranges.last_mut() {
            Some((_, end)) if *end == at => *end += PAGE,
            _ => ranges.push((at, at + PAGE)),
        }
    }
    ranges
}
