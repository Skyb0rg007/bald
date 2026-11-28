use bald_binary_read::endian::{ByteOrder, Le};
use bald_pe_incr_dependencies::{encode, users};

#[test]
fn compressed_groups_preserve_roots_and_every_owner() {
    let objects: Vec<u32> = (0..7000).collect();
    let bytes = encode(vec![(17, false, objects.clone()), (3, true, vec![41, 7, 41])]);
    let group = users(&bytes, 17, 7000).unwrap();
    assert!(!group.rooted);
    assert_eq!(group.objects, objects);
    let group = users(&bytes, 3, 7000).unwrap();
    assert!(group.rooted);
    assert_eq!(group.objects, [7, 41]);
    assert!(bytes.len() < 7200);
    for absent in [0, 2, 4, 16, 18, u32::MAX] {
        assert!(users(&bytes, absent, 7000).is_none());
    }
}

#[test]
fn empty_groups_cost_nothing_and_root_only_groups_retain_their_obligation() {
    assert!(encode(Vec::new()).is_empty());
    let bytes = encode(vec![(1, true, Vec::new()), (2, true, vec![u32::MAX])]);
    for key in [1, 2] {
        let group = users(&bytes, key, 0).unwrap();
        assert!(group.rooted);
        assert!(group.objects.is_empty());
    }
    assert!(users(&[], 1, 1).is_none());
}

#[test]
fn invalid_directories_payloads_and_owner_ranges_decline() {
    let bytes = encode(vec![(7, false, vec![0, 10, 999])]);
    for n in 0..bytes.len() {
        assert!(users(&bytes[..n], 7, 1000).is_none(), "accepted {n} bytes");
    }
    assert!(users(&bytes, 7, 999).is_none());
    let mut inside_directory = bytes.clone();
    Le::put_at(&mut inside_directory, 16, 12u64);
    assert!(users(&inside_directory, 7, 1000).is_none());
    let mut bad_root = bytes;
    bad_root[32] = 2;
    assert!(users(&bad_root, 7, 1000).is_none());
}
