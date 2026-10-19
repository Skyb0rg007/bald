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
