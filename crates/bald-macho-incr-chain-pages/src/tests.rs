use super::SegmentStarts;

fn segment(bytes: usize) -> SegmentStarts {
    SegmentStarts {
        offset: 0,
        page_size: 0x4000,
        page_count: 2,
        starts: 0,
        arm64e: true,
        end: bytes,
        root: 0,
        shift: 14,
    }
}
fn bytes(words: &[u16]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_le_bytes()).collect()
}
#[test]
fn single_empty_and_multiple_chain_starts() {
    let blob = bytes(&[0x8002, 0xffff, 4, 0x800c]);
    assert_eq!(
        segment(blob.len())
            .chains(&blob, 0)
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap(),
        vec![4, 12]
    );
    assert_eq!(segment(blob.len()).chains(&blob, 1).unwrap().count(), 0);
    let blob = bytes(&[8, 0xffff]);
    assert_eq!(
        segment(blob.len())
            .chains(&blob, 0)
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap(),
        vec![8]
    );
}
#[test]
fn malformed_overflow_lists_stop_at_the_segment_boundary() {
    let blob = bytes(&[0x8002, 0xffff, 4, 12]);
    assert!(
        segment(blob.len())
            .chains(&blob, 0)
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .is_err()
    );
    let blob = bytes(&[0x8001, 0xffff, 0x8000]);
    assert!(segment(blob.len()).chains(&blob, 0).is_err());
    assert!(segment(blob.len()).chains(&blob, 2).is_err());
}

fn layout(records: &[Option<&[u16]>]) -> Vec<u8> {
    let mut blob = vec![0; (36 + records.len() * 4).next_multiple_of(8)];
    blob[4..8].copy_from_slice(&32u32.to_le_bytes());
    blob[32..36].copy_from_slice(&(records.len() as u32).to_le_bytes());
    for (index, words) in records.iter().enumerate() {
        let Some(words) = words else { continue };
        let at = blob.len();
        blob[36 + index * 4..40 + index * 4].copy_from_slice(&((at - 32) as u32).to_le_bytes());
        blob.extend_from_slice(&((22 + words.len() * 2) as u32).to_le_bytes());
        blob.extend_from_slice(&0x4000u16.to_le_bytes());
        blob.extend_from_slice(&12u16.to_le_bytes());
        blob.extend_from_slice(&0x8000u64.to_le_bytes());
        blob.extend_from_slice(&0u32.to_le_bytes());
        blob.extend_from_slice(&1u16.to_le_bytes());
        blob.extend_from_slice(&bytes(words));
        blob.resize(blob.len().next_multiple_of(8), 0);
    }
    let imports = blob.len() as u32;
    blob[8..12].copy_from_slice(&imports.to_le_bytes());
    blob[12..16].copy_from_slice(&(imports + 4).to_le_bytes());
    blob.extend_from_slice(b"IMPORTS!symbols");
    blob
}
fn word(blob: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(blob[at..at + 2].try_into().unwrap())
}
fn field(blob: &[u8], at: usize) -> usize {
    u32::from_le_bytes(blob[at..at + 4].try_into().unwrap()) as usize
}
#[test]
fn grows_arrays_and_shifts_following_directories_and_payload() {
    let mut blob = layout(&[Some(&[8]), Some(&[16])]);
    let second = field(&blob, 40);
    let imports = field(&blob, 8);
    super::grow::grow(&mut blob, 0, 3, 0x8000, 0x4000, true).unwrap();
    let first = 32 + field(&blob, 36);
    assert_eq!(word(&blob, first + 20), 3);
    assert_eq!(&blob[first + 22..first + 28], bytes(&[8, 0xffff, 0xffff]));
    assert_eq!(field(&blob, 40), second + 8);
    assert_eq!(field(&blob, 8), imports + 8);
    assert_eq!(&blob[field(&blob, 8)..], b"IMPORTS!symbols");
    super::grow::grow(&mut blob, 1, 8, 0x8000, 0x4000, true).unwrap();
    assert_eq!(&blob[field(&blob, 8)..], b"IMPORTS!symbols");
    assert_eq!(field(&blob, 12), field(&blob, 8) + 4);
}
#[test]
fn first_directory_and_overflow_indexes_survive_growth() {
    let mut blob = layout(&[None, Some(&[0x8001, 0x8008])]);
    super::grow::grow(&mut blob, 1, 3, 0x8000, 0x4000, true).unwrap();
    let at = 32 + field(&blob, 40);
    assert_eq!(
        &blob[at + 22..at + 30],
        bytes(&[0x8003, 0xffff, 0xffff, 0x8008])
    );
    super::grow::grow(&mut blob, 0, 2, 0x4000, 0x4000, true).unwrap();
    let at = 32 + field(&blob, 36);
    // The new first record precedes the second segment's, which moved.
    assert!(at < 32 + field(&blob, 40));
    let second = 32 + field(&blob, 40);
    assert_eq!(
        &blob[second + 22..second + 30],
        bytes(&[0x8003, 0xffff, 0xffff, 0x8008])
    );
    assert_eq!(word(&blob, at + 6), 12);
    assert_eq!(word(&blob, at + 20), 2);
    assert_eq!(&blob[at + 22..at + 26], bytes(&[0xffff, 0xffff]));
    assert_eq!(&blob[field(&blob, 8)..], b"IMPORTS!symbols");
}
#[test]
fn invalid_padding_does_not_mutate_the_blob() {
    let mut blob = layout(&[Some(&[8, 0x8008])]);
    let imports = field(&blob, 8);
    blob[imports - 1] = 1;
    let before = blob.clone();
    assert!(super::grow::grow(&mut blob, 0, 3, 0x8000, 0x4000, true).is_err());
    assert_eq!(blob, before);
}
