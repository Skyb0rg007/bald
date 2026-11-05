use bald_cache_codec::Cursor;
use bald_pe_guard_proof::{Proof, Rows};
use bald_pe_incr_synthetic::{Guard, Policies, Table};

fn fixture() -> Guard<'static> {
    let mut guard = Guard {
        active: Policies::new(Some((true, true)), true),
        owned: 2047,
        flags: 0x410500,
        cf_owners: vec![0, 3, 7],
        slots: vec![(0x2000, 0x2020), (0x3000, 0x3010)],
        delay: vec![(0x2000, 0x5000)],
        untyped: vec![5, 0x9999],
        proof: Proof::record(
            [&[(0, 0x1000), (3, 0x1000)][..], &[], &[], &[], &[]],
            [&[(0x1000, 2)][..], &[], &[], &[], &[]],
        ),
        ..Guard::default()
    };
    guard.origins[3] = Some((7, 0x7000, 2));
    guard.tables[0] = Table { rva: 0x6000, count: 2, capacity: 8 };
    guard.owners[0].insert(3, Rows::new(vec![0x1100, 0x1100]));
    guard.counts[0].insert(0x1000, 1);
    guard.counts[0].insert(0x1100, 2);
    guard.counts[1].insert(0x2000, 0);
    guard.pending.insert(0x1234, vec![1, 7]);
    guard
}

#[test]
fn contributor_overlays_and_tombstones_round_trip_with_borrowed_seed() {
    let guard = fixture();
    let mut bytes = Vec::new();
    Guard::encode_option(Some(&guard), &mut bytes);
    let mut cursor = Cursor::new(&bytes);
    let restored = Guard::decode_option(&mut cursor, guard.proof.bytes()).unwrap().unwrap();
    assert!(cursor.is_done());
    assert_eq!(restored, guard);
    assert_eq!(restored.owners[0][&3].values(), Some(vec![0x1100, 0x1100]));
    assert_eq!(restored.counts[1][&0x2000], 0);
    for end in 0..bytes.len() {
        assert!(Guard::decode_option(&mut Cursor::new(&bytes[..end]), guard.proof.bytes()).is_none());
    }
}

#[test]
fn malformed_masks_capacity_and_contributor_order_are_rejected() {
    let mut guard = fixture();
    let encode = |guard: &Guard| {
        let mut bytes = Vec::new();
        Guard::encode_option(Some(guard), &mut bytes);
        bytes
    };
    let valid = encode(&guard);
    for (at, value) in [(8, 128), (10, 255), (15 + 4, 9)] {
        let mut corrupt = valid.clone();
        corrupt[at] = value;
        assert!(Guard::decode_option(&mut Cursor::new(&corrupt), guard.proof.bytes()).is_none());
    }
    guard.pending.insert(0x1234, vec![7, 1]);
    assert!(Guard::decode_option(&mut Cursor::new(&encode(&guard)), guard.proof.bytes()).is_none());
    guard.pending.insert(0x1234, vec![1, 7]);
    guard.cf_owners = vec![0, 0];
    assert!(Guard::decode_option(&mut Cursor::new(&encode(&guard)), guard.proof.bytes()).is_none());
    guard.cf_owners = vec![0];
    guard.untyped = vec![9, 5];
    assert!(Guard::decode_option(&mut Cursor::new(&encode(&guard)), guard.proof.bytes()).is_none());
}

#[test]
fn iat_ranges_merge_without_losing_their_alignment_origin() {
    let mut guard = Guard { slots: vec![(0x2010, 0x2020), (0x3000, 0x3010), (0x2000, 0x2010)], ..Guard::default() };
    guard.merge_slots();
    assert_eq!(guard.slots, vec![(0x2000, 0x2020), (0x3000, 0x3010)]);
}

#[test]
fn retiring_iat_cells_preserves_surviving_ranges_and_rejects_invalid_cells() {
    for width in [4, 8] {
        let mut guard = Guard { slots: vec![(0x2000, 0x2000 + 5 * width)], ..Guard::default() };
        assert_eq!(guard.retire_slot(0x2000 + 2 * width, width), Some(()));
        assert_eq!(guard.slots, [(0x2000, 0x2000 + 2 * width), (0x2000 + 3 * width, 0x2000 + 5 * width)]);
        let old = guard.slots.clone();
        for (at, size) in [(0x2001, width), (0x2000, 0), (0x2000, 16), (0x2000 + 2 * width, width), (u32::MAX, width)] {
            assert_eq!(guard.retire_slot(at, size), None);
            assert_eq!(guard.slots, old);
        }
        for cell in [0, 4, 1, 3] {
            assert_eq!(guard.retire_slot(0x2000 + cell * width, width), Some(()));
        }
        assert!(guard.slots.is_empty());
    }
}

#[test]
fn policies_keep_the_stored_bit_layout() {
    assert_eq!(Policies::new(None, false).bits(), 0);
    assert_eq!(Policies::new(Some((false, false)), false).bits(), 3);
    assert_eq!(Policies::new(Some((true, false)), false).bits(), 7);
    assert_eq!(Policies::new(Some((false, true)), true).bits(), 27);
    assert_eq!(Policies::new(Some((true, true)), true).bits(), 31);
    let mut no_seh = Policies::new(None, true);
    no_seh.force_no_seh();
    assert_eq!(no_seh.bits(), 48);
    assert!(no_seh.no_seh() && no_seh.table(Policies::SAFESEH) && !no_seh.cf());
    assert_eq!(Policies::from_bits(63).map(Policies::bits), Some(63));
    assert_eq!(Policies::from_bits(64), None);
}
