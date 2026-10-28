use bald_temporal_profile::read;

// IndexedInstrProf::Header and OnDiskChainedHashTable layout from LLVM 23.
// V14 adds uniformity bits inside the opaque counter payload, not the name
// table, header or temporal trace section consumed by the linker.
fn fixture(version: u64) -> Vec<u8> {
    let mut bytes = vec![0; 72];
    let hash = 0x5cf8c24cdb18bdacu64; // MD5("foo"), little-endian low word.
    let bucket = bytes.len() as u64;
    bytes.extend_from_slice(&1u16.to_le_bytes());
    for word in [hash, 3, 8] {
        bytes.extend_from_slice(&word.to_le_bytes());
    }
    bytes.extend_from_slice(b"foo");
    bytes.extend_from_slice(&0u64.to_le_bytes());
    let table = bytes.len() as u64;
    for word in [1u64, 1, bucket] {
        bytes.extend_from_slice(&word.to_le_bytes());
    }
    let traces = bytes.len() as u64;
    for word in [1u64, 1, 1, 1, hash] {
        bytes.extend_from_slice(&word.to_le_bytes());
    }
    for (offset, word) in [
        (0, 0x8169666f72706cffu64),
        (8, version | (1 << 63)),
        (32, table),
        (56, traces),
    ] {
        bytes[offset..offset + 8].copy_from_slice(&word.to_le_bytes());
    }
    bytes
}

#[test]
fn indexed_versions_keep_temporal_layout_through_llvm23() {
    for version in 10..=14 {
        let bytes = fixture(version);
        assert_eq!(read(&bytes).unwrap(), vec![vec![b"foo".to_vec()]]);
        for end in 0..bytes.len() {
            assert!(read(&bytes[..end]).is_err(), "v{version} truncated {end}");
        }
    }
    assert!(read(&fixture(15)).is_err());
}
