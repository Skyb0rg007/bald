use bald_macho_sign::pages::zero_ranges;

#[test]
fn zero_page_ranges_merge_only_whole_equal_hashes() {
    let page = 1 << bald_macho_types::CS_PAGE_SIZE_LOG2;
    let zero = bald_sha256::sha256(&vec![0; page]);
    let live = bald_sha256::sha256(&vec![1; page]);
    let hashes = [zero, zero, live, zero, zero];
    assert_eq!(
        zero_ranges(&hashes, (5 * page) as u64),
        [
            (0, (2 * page) as u64),
            ((3 * page) as u64, (5 * page) as u64)
        ]
    );
    // Even a matching digest cannot authorize skipping a partial final page.
    assert_eq!(
        zero_ranges(&hashes, (4 * page + 17) as u64),
        [
            (0, (2 * page) as u64),
            ((3 * page) as u64, (4 * page) as u64)
        ]
    );
    assert!(zero_ranges(&hashes, 0).is_empty());
    assert!(zero_ranges(&[live], page as u64).is_empty());
}
