
use super::*;

#[test]
fn cache_layout_rejects_overflow_and_out_of_plan_writes() {
    let mut layout = CacheLayout::new(usize::MAX);
    assert!(layout.take(1).is_err());

    let mut layout = CacheLayout::new(usize::MAX - 3);
    assert!(layout.align(8).is_err());

    let mut bytes = [0u8; 4];
    assert!(cache_range_mut(&mut bytes, 3, 2).is_err());
}

#[test]
fn failed_cache_replacement_removes_its_temporary() {
    let directory = std::env::temp_dir().join(format!(
        "bald-cache-replace-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let path = directory.join("cache");
    std::fs::create_dir(&directory).unwrap();
    // Renaming a file over a directory fails on every supported platform.
    std::fs::create_dir(&path).unwrap();
    let temporary = cache_temporary_path(&path);

    assert!(replace_cache_atomically(&path, b"cache").is_err());
    assert!(!temporary.exists(), "failed rewrite leaked {temporary:?}");

    std::fs::remove_dir(&path).unwrap();
    std::fs::remove_dir(directory).unwrap();
}

/// An input rewritten in place, even to the same size, no longer
/// vouches for the bytes the link read.
#[test]
fn rewritten_input_moves_its_times() {
    let path = std::env::temp_dir().join(format!(
        "bald-cache-unmoved-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    std::fs::write(&path, b"AAAA").unwrap();
    let time = note_time(&std::fs::metadata(&path).unwrap());
    assert_eq!(time_now(&path, 4), Some(time));
    assert_eq!(time_now(&path, 5), None);
    std::thread::sleep(std::time::Duration::from_millis(10));
    std::fs::write(&path, b"BBBB").unwrap();
    assert!(time_now(&path, 4).is_some_and(|now| now != time));
    std::fs::remove_file(&path).unwrap();
    assert_eq!(time_now(&path, 4), None);
}

#[test]
fn encoded_blob_records_the_offset_table_width() {
    static OFFSETS: [u8; 36] = [0; 36];
    static FRAGS: [u8; 28] = [0; 28];
    for hashed2 in [false, true] {
        let secs = [MergeScanSec {
            shndx: bald_input_types::SectionId::from_u32(7),
            nfrags: 1,
            offsets: &OFFSETS,
            frags: &FRAGS,
            hashed2,
        }];
        let plan = MergeScanEncodePlan::new(&secs).unwrap();
        let mut short = vec![0; plan.encoded_len() - 1];
        assert!(plan.encode_into(&mut short).is_none());
        let mut blob = vec![0; plan.encoded_len()];
        plan.encode_into(&mut blob).unwrap();
        assert_eq!(u32::from_le_bytes(blob[0..4].try_into().unwrap()), 1);
        let flag = if hashed2 { MERGE_SCAN_HASHED2 } else { 0 };
        assert_eq!(
            u32::from_le_bytes(blob[4..8].try_into().unwrap()),
            OFFSETS.len() as u32 | flag
        );
    }
}
