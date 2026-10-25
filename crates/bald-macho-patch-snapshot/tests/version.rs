use bald_macho_patch_snapshot::Snapshot;

#[test]
fn snapshots_before_coordinate_invalidation_require_a_full_link() {
    let mut bytes = include_bytes!("fixtures/snapshot.bin").to_vec();
    assert!(Snapshot::decode(&bytes).is_some());
    bytes[7] = b'3';
    assert!(Snapshot::decode(&bytes).is_none());
}
