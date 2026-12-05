//! Naming a spare moves the output's ctime: a relink cache that recorded
//! the output just before accepts exactly that move, and nothing after it.
#![cfg(target_os = "linux")]
use bald_input_cache_io::spare_note::moved_by_spare;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

fn recorded(path: &Path) -> [u64; 5] {
    let md = std::fs::metadata(path).unwrap();
    let id = bald_input_name::metadata_identity(&md);
    [id.inode, id.device, id.size, id.mtime_ns, bald_input_name::change_time_ns(&md)]
}

#[test]
fn only_the_ctime_the_spare_moved_is_accepted() {
    let directory = tempfile::tempdir().unwrap();
    let (output, cache) = (directory.path().join("out"), directory.path().join("out.bald-cache"));
    let spare = bald_input_cache_io::side_file(&cache, ".output.spare");
    std::fs::write(&output, b"program").unwrap();
    let before = recorded(&output);
    std::thread::sleep(std::time::Duration::from_millis(20));
    bald_output_spare::name(&output, &spare);
    let md = std::fs::metadata(&output).unwrap();
    assert_ne!(bald_input_name::change_time_ns(&md), before[4], "the new name moved the ctime");
    assert_eq!(md.ino(), std::fs::metadata(&spare).unwrap().ino());
    assert!(moved_by_spare(&cache, before, &md));
    // A cache that recorded another ctime, as after an edit it missed.
    let mut other = before;
    other[4] -= 1;
    assert!(!moved_by_spare(&cache, other, &md));
    // An in-place rewrite that puts the mtime back moves the ctime again.
    std::thread::sleep(std::time::Duration::from_millis(20));
    let modified = md.modified().unwrap();
    std::fs::write(&output, b"PROGRAM").unwrap();
    std::fs::File::options().write(true).open(&output).unwrap().set_modified(modified).unwrap();
    assert!(!moved_by_spare(&cache, before, &std::fs::metadata(&output).unwrap()));
}
