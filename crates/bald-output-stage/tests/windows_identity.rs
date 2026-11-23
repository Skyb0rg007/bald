#![cfg(windows)]
use bald_output_stage::{entry_identity, file_identity, windows_single_link};
#[test]
fn input_and_output_identity_agree_for_hardlinks() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("output");
    let peer = directory.path().join("peer");
    std::fs::write(&path, b"original").unwrap();
    std::fs::hard_link(&path, &peer).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let metadata = file.metadata().unwrap();
    let input = bald_input_name::file_identity(&file, &metadata).unwrap();
    let output = file_identity(&file, &metadata).unwrap();
    let handle = bald_input_name::windows_file_identity(&file).unwrap();
    assert_eq!((handle.device, handle.inode), (input.device, input.inode));
    assert_eq!(entry_identity(&path).unwrap(), output);
    let peer = std::fs::File::open(&peer).unwrap();
    assert_eq!(file_identity(&peer, &peer.metadata().unwrap()), Some(output));
    assert!(!windows_single_link(&file));
    drop(peer);
    std::fs::remove_file(directory.path().join("peer")).unwrap();
    assert!(windows_single_link(&file));
}
