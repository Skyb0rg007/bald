//! A dense output above the sparse-copy threshold is kept whole: probing its
//! extents moves the shared file offset, and the copy once started there.
#![cfg(target_os = "linux")]
use bald_output_retain::{path_beside, restore, retain};

#[test]
fn a_large_dense_output_is_kept_whole_and_restores() {
    let directory = tempfile::tempdir().unwrap();
    let (output, cache) = (directory.path().join("out"), directory.path().join("out.bald-cache"));
    let bytes: Vec<u8> = (0..(20u32 << 20)).map(|i| (i % 251) as u8).collect();
    std::fs::write(&output, &bytes).unwrap();
    retain(&output, &cache);
    assert_eq!(std::fs::read(path_beside(&cache)).unwrap(), bytes);
    let expected = bald_input_name::metadata_identity(&std::fs::metadata(&output).unwrap());
    std::fs::remove_file(&output).unwrap();
    assert!(restore(&output, &cache, expected));
    assert_eq!(std::fs::read(&output).unwrap(), bytes);
}
