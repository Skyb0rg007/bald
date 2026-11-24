use super::{capture_at, verifies};
use std::fs::File;
use std::os::unix::fs::FileExt as _;

#[test]
fn cargo_uplifts_retain_exact_bytes_but_same_mtime_edits_cannot() {
    let dir = tempfile::tempdir().unwrap();
    for len in [64 << 10, 20 << 20] {
        let source = dir.path().join(format!("out-{len}"));
        let mut bytes = vec![0x53; len];
        let at = 123;
        bytes[at..at + 20].fill(0);
        let digest = bald_output_digest::digest_parts(&[&bytes]);
        bytes[at..at + 20].copy_from_slice(&digest);
        std::fs::write(&source, &bytes).unwrap();
        let seal = capture_at(&source, at as u64).unwrap();
        let before = std::fs::metadata(&source).unwrap();
        let mtime = before.modified().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::hard_link(&source, dir.path().join(format!("cargo-{len}"))).unwrap();
        let cache = dir.path().join(format!("cache-{len}"));
        crate::keep(&source, &crate::path_beside(&cache), Some(seal), &[], false);
        assert_eq!(std::fs::read(crate::path_beside(&cache)).unwrap(), bytes);
        let id_only = dir.path().join(format!("bad-id-{len}"));
        let mut changed_id = bytes.clone();
        changed_id[at] ^= 1;
        std::fs::write(&id_only, changed_id).unwrap();
        assert!(!verifies(
            &before,
            &std::fs::metadata(&source).unwrap(),
            &File::open(id_only).unwrap(),
            Some(seal),
            false
        ));
        let kept = File::open(crate::path_beside(&cache)).unwrap();
        assert!(verifies(&before, &std::fs::metadata(&source).unwrap(), &kept, Some(seal), false));

        // The descriptor stays intact and the mtime is restored: checking
        // only these facts would incorrectly certify changed executable code.
        let writer = File::options().write(true).open(&source).unwrap();
        writer.write_all_at(b"changed code", 4096).unwrap();
        writer.set_modified(mtime).unwrap();
        let corrupt = dir.path().join(format!("corrupt-{len}"));
        std::fs::copy(&source, &corrupt).unwrap();
        assert!(!verifies(&before, &writer.metadata().unwrap(), &File::open(&corrupt).unwrap(), Some(seal), false));
        let rejected = dir.path().join(format!("rejected-{len}"));
        crate::keep(&source, &crate::path_beside(&rejected), Some(seal), &[], false);
        assert!(!crate::path_beside(&rejected).exists());
        assert_eq!(std::fs::read(crate::path_beside(&cache)).unwrap(), bytes);
    }
}

#[test]
fn unsealed_copies_through_links_accept_a_new_hard_link_only() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("out");
    std::fs::write(&source, vec![0x53; 64 << 10]).unwrap();
    let before = std::fs::metadata(&source).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::hard_link(&source, dir.path().join("cargo")).unwrap();
    let after = std::fs::metadata(&source).unwrap();
    let copy = File::open(&source).unwrap();
    assert!(!verifies(&before, &after, &copy, None, false));
    assert!(verifies(&before, &after, &copy, None, true));
    let cache = dir.path().join("cache");
    crate::retain_through_links(&source, &cache);
    assert_eq!(std::fs::read(crate::path_beside(&cache)).unwrap(), std::fs::read(&source).unwrap());
    // A size change is still refused; an in-place write that puts the mtime
    // back is not seen, which is what these copies accept.
    std::fs::OpenOptions::new().append(true).open(&source).unwrap().write_all_at(b"x", 64 << 10).unwrap();
    assert!(!verifies(&before, &std::fs::metadata(&source).unwrap(), &copy, None, true));
}
