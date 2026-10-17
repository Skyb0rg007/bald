//! A saved output can supply independent old fields only when they do not overlap.
/// Most relocation streams are ordered: prove those without allocating. Only
/// out-of-order streams need sorting to distinguish reordering from overlap.
/// Callers have already checked each field's end against its section bounds.
pub fn independent(ranges: impl Iterator<Item = (u64, u64)> + Clone) -> bool {
    let mut end = 0;
    for (start, width) in ranges.clone() {
        if start < end {
            let mut sorted: Vec<_> = ranges.collect();
            sorted.sort_unstable();
            return sorted
                .windows(2)
                .all(|pair| pair[0].0 + pair[0].1 <= pair[1].0);
        }
        end = start + width;
    }
    true
}
