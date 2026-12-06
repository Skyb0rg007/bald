use anyhow::bail;
use bald_pe_driver_paths::load_unique_inputs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

#[test]
fn repeated_paths_share_one_read_but_retain_all_occurrences() {
    let paths: Vec<_> = ["a.lib", "b.obj", "a.lib", "b.obj", "a.lib"].into_iter().map(PathBuf::from).collect();
    let calls = [AtomicUsize::new(0), AtomicUsize::new(0)];
    let loaded = load_unique_inputs(&paths, |path| {
        let index = usize::from(path == Path::new("b.obj"));
        assert_eq!(calls[index].fetch_add(1, Ordering::Relaxed), 0);
        Ok(if index == 0 { b"archive" } else { b"object" })
    })
    .unwrap();
    assert_eq!(loaded.data, [b"archive".as_slice(), b"object", b"archive", b"object", b"archive"]);
    assert_eq!(loaded.duplicates, [(0, 2), (1, 3), (0, 4)]);
    assert!(calls.iter().all(|calls| calls.load(Ordering::Relaxed) == 1));
    assert!(load_unique_inputs(&paths, |_| bail!("read failed")).is_err());
}
