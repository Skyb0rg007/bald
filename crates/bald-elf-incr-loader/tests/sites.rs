use bald_elf_incr_loader::{Site, View, encode, repair};
fn site(section: u32, ordinal: u32, address: u64, row: Option<u64>) -> Site {
    Site {
        section,
        ordinal,
        address,
        row,
    }
}
#[test]
fn exact_ordinals_keep_duplicate_addresses_and_unsorted_loader_runs() {
    let rows = [
        site(3, 8, 0x1000, Some(88)),
        site(1, 99, 0x1000, Some(16)),
        site(3, 7, 0x2000, None),
    ];
    let bytes = encode(rows.to_vec()).unwrap();
    let view = View::parse(&bytes).unwrap();
    for row in rows {
        assert_eq!(view.get(row.section, row.ordinal), Some(row));
    }
    assert_eq!(view.get(3, 9), None);
    assert_eq!(view.get(2, 99), None);
    assert!(
        View::parse(&encode(Vec::new()).unwrap())
            .unwrap()
            .get(0, 0)
            .is_none()
    );
    assert!(encode(vec![rows[0], rows[0]]).is_none());
    assert!(encode(vec![site(0, 0, u64::MAX - 6, None)]).is_none());
    assert!(encode(vec![site(0, 0, 0, Some(u64::MAX))]).is_none());
    assert!(encode(vec![site(0, 0, 0, Some(u64::MAX - 1))]).is_none());
}
#[test]
fn framing_order_and_ranges_fail_closed() {
    let bytes = encode(vec![site(0, 0, 0x1000, Some(8)), site(1, 0, 0x2000, None)]).unwrap();
    for end in 0..bytes.len() {
        assert!(View::parse(&bytes[..end]).is_none());
    }
    let mut extra = bytes.clone();
    extra.push(0);
    assert!(View::parse(&extra).is_none());
    let mut magic = bytes.clone();
    magic[0] ^= 1;
    assert!(View::parse(&magic).is_none());
    let mut count = bytes.clone();
    count[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(View::parse(&count).is_none());
    let mut order = bytes.clone();
    order[40..48].copy_from_slice(&bytes[16..24]);
    assert!(View::parse(&order).is_none());
    let mut bad_address = bytes.clone();
    bad_address[24..32].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(View::parse(&bad_address).is_none());
    let mut bad_row = bytes;
    bad_row[32..40].copy_from_slice(&(u64::MAX - 1).to_le_bytes());
    assert!(View::parse(&bad_row).is_none());
}
#[test]
fn rela_checks_exact_current_site_type_and_addend_even_without_static_survivors() {
    let row = site(2, 4, 0x1000, Some(32));
    let mut image = vec![0; 64];
    image[32..40].copy_from_slice(&row.address.to_le_bytes());
    image[40..48].copy_from_slice(&8u64.to_le_bytes());
    image[48..56].copy_from_slice(&u64::MAX.to_le_bytes());
    assert_eq!(
        repair(row, &image, 0x1000, u64::MAX, 0),
        Some(Some((48, 0)))
    );
    assert_eq!(repair(row, &image, 0x1000, u64::MAX, u64::MAX), Some(None));
    assert_eq!(repair(row, &image, 0x1008, u64::MAX, 0), None);
    assert_eq!(repair(row, &image, 0x1000, 0, 1), None);
    for offset in [32, 40, 48] {
        let mut wrong = image.clone();
        wrong[offset] ^= 1;
        assert_eq!(repair(row, &wrong, 0x1000, u64::MAX, 0), None);
    }
    let mut symbolic = image.clone();
    symbolic[44] = 1;
    assert_eq!(repair(row, &symbolic, 0x1000, u64::MAX, 0), None);
    assert_eq!(repair(row, &image[..55], 0x1000, u64::MAX, 0), None);
    let packed = site(2, 4, 0x1000, None);
    assert_eq!(repair(packed, &[], 0x1000, u64::MAX, 0), Some(None));
    assert_eq!(repair(packed, &[], 0x1008, u64::MAX, 0), None);
}
