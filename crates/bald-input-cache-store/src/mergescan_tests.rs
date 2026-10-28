use super::*;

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
    let temporary = path.with_extension(format!("bald-cache.tmp.{}", std::process::id()));
    std::fs::write(&temporary, b"unrelated input").unwrap();

    assert!(replace_cache_atomically(&path, b"cache").is_err());
    assert_eq!(std::fs::read(&temporary).unwrap(), b"unrelated input");
    assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 2);
    std::fs::remove_file(&temporary).unwrap();

    std::fs::remove_dir(&path).unwrap();
    std::fs::remove_dir(directory).unwrap();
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
