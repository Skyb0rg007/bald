use bald_macho_sign::pages::changed_hash_slots;

#[test]
fn sparse_hash_refresh_matches_page_extent_and_change_proofs() {
    let page = 4096u64;
    for old in [0, 1, page - 1, page, page + 1, page * 2, page * 3 + 47] {
        for new in [1, page - 1, page, page + 1, page * 2, page * 3 + 47] {
            let slots = new.div_ceil(page) as usize;
            for old_count in 0..6 {
                for changed in [vec![], vec![0, 0], vec![1, 3, 1, 99], vec![3, 2, 0, 1]] {
                    for uuid in [0, slots - 1] {
                        let expected: Vec<_> = (0..slots)
                            .filter(|&index| {
                                let start = index as u64 * page;
                                index >= old_count
                                    || index == uuid
                                    || changed.contains(&index)
                                    || old.saturating_sub(start).min(page)
                                        != (new - start).min(page)
                            })
                            .collect();
                        assert_eq!(
                            changed_hash_slots(old, new, old_count, uuid, changed.iter().copied()),
                            expected,
                            "old={old} new={new} count={old_count} changes={changed:?}"
                        );
                    }
                }
            }
        }
    }
}
