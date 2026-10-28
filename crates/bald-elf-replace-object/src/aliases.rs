//! Validate alias addresses without indexing already ordered definitions.
use rustc_hash::FxHashMap;

pub fn conflict(mut pins: impl Iterator<Item = (u64, u64)> + Clone) -> bool {
    let mut ordered = pins.clone();
    let Some((mut value, mut address)) = ordered.next() else {
        return false;
    };
    for (next_value, next_address) in ordered {
        if next_value < value {
            let mut seen =
                FxHashMap::with_capacity_and_hasher(pins.size_hint().0, Default::default());
            return pins.any(|(value, address)| {
                seen.insert(value, address)
                    .is_some_and(|old| old != address)
            });
        }
        if next_value == value && next_address != address {
            return true;
        }
        (value, address) = (next_value, next_address);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::conflict;
    #[test]
    fn distinct_previous_addresses_must_never_merge_into_one_new_alias() {
        for pins in [
            vec![],
            vec![(3, 10)],
            vec![(3, 10), (3, 10)],
            vec![(3, 10), (7, 20)],
            vec![(7, 20), (3, 10)],
        ] {
            assert!(!conflict(pins.into_iter()));
        }
        for pins in [
            vec![(3, 10), (3, 20)],
            vec![(7, 9), (3, 10), (3, 20)],
            vec![(3, 10), (7, 9), (3, 20)],
        ] {
            assert!(conflict(pins.into_iter()));
        }
    }
}
