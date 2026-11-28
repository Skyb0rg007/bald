//! The order of WebAssembly's known sections, which their ids do not follow.

/// Where a known non-custom section must come in a module: tags precede
/// globals, and data-count precedes code despite their IDs. None for
/// custom and unknown sections.
#[inline]
pub const fn section_rank(id: u8) -> Option<u8> {
    Some(match id {
        1..=5 => id,
        13 => 6,
        6..=9 => id + 1,
        12 => 11,
        10 => 12,
        11 => 13,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::section_rank;

    #[test]
    fn sections_rank_in_module_order() {
        let order = [1, 2, 3, 4, 5, 13, 6, 7, 8, 9, 12, 10, 11];
        let ranks: Vec<_> = order.iter().map(|&id| section_rank(id).unwrap()).collect();
        assert!(ranks.windows(2).all(|pair| pair[0] < pair[1]), "{ranks:?}");
        assert_eq!(section_rank(0), None);
        assert_eq!(section_rank(14), None);
    }
}
