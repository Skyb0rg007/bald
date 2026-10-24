use bald_pdb_msf::msf::Reader;
use bald_pdb_msf_write::write::build_msf_with_block_size;
use std::collections::BTreeMap;

fn word(bytes: &[u8], at: usize) -> usize {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize
}

#[test]
fn growth_preserves_absent_empty_and_unchanged_streams_when_adding_gaps() {
    for block in [512, 4096, 32768] {
        let initial = vec![vec![7; block + 19], vec![], vec![]];
        let mut file = build_msf_with_block_size(&initial, block).unwrap();
        let map = word(&file, 52) * block;
        let directory = word(&file, map) * block;
        // Stream 1 becomes absent, stream 2 remains present but empty. Neither
        // has pages, so replacing this size field preserves directory bounds.
        file[directory + 8..directory + 12].copy_from_slice(&u32::MAX.to_le_bytes());
        let reader = Reader::new(&file).unwrap();
        let updates = BTreeMap::from([(0, vec![3; block * 3 + 17]), (5, vec![9; block + 1])]);
        let (patch, length) = reader.grow_streams(&updates, None).unwrap().unwrap();
        // Preparing growth must leave the retained reader usable as it was.
        assert_eq!(reader.stream(0).unwrap().unwrap(), initial[0]);
        assert!(reader.stream(1).unwrap().is_none());
        assert_eq!(reader.stream(2).unwrap(), Some(vec![]));
        let mut patched = file.clone();
        patched.resize(length, 0);
        for (at, bytes) in patch.writes {
            patched[at..at + bytes.len()].copy_from_slice(&bytes);
        }
        let grown = Reader::new(&patched).unwrap();
        grown.unaliased().unwrap();
        assert_eq!(grown.stream_count(), 6);
        assert_eq!(grown.stream(0).unwrap().unwrap(), updates[&0]);
        assert!(grown.stream(1).unwrap().is_none());
        for stream in [2, 3, 4] {
            assert_eq!(grown.stream(stream).unwrap(), Some(vec![]));
        }
        assert_eq!(grown.stream(5).unwrap().unwrap(), updates[&5]);
        let invalid = BTreeMap::from([(0, vec![4; block * 4]), (1, vec![1; block])]);
        assert_eq!(
            reader
                .grow_streams(&invalid, None)
                .err()
                .unwrap()
                .to_string(),
            "missing replacement stream"
        );
        assert_eq!(reader.stream(0).unwrap().unwrap(), initial[0]);
    }
}
