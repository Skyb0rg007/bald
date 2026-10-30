use bald_cache_path_policy::{CachePaths, opened::Inputs};
use bald_env::CacheMode;
use bald_input_storage::LinkStorage;
use std::fs;

#[test]
fn mapping_retains_the_opened_generation_only_for_uncached_loads() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("input.o");
    let original = [42; 64];
    fs::write(&path, original).unwrap();
    let storage = LinkStorage::new();
    let mut inputs = Inputs::new(None);
    let (file, metadata) = inputs.inspect(&path).unwrap();
    assert_eq!(
        inputs.header(&path, &file, metadata, &storage).unwrap(),
        [42; 20]
    );
    let retained = inputs.read_cold(&path, None, false).unwrap();
    let replacement = dir.path().join("new.o");
    fs::write(&replacement, [7; 64]).unwrap();
    fs::rename(&replacement, &path).unwrap();
    assert_eq!(inputs.read_cold(&path, None, false).unwrap().data, original);
    assert_eq!(fs::read(&path).unwrap(), [7; 64]);
    assert!(inputs.read_cold(&path, None, true).is_none());
    let policy = CachePaths::explicit(&CacheMode::Path(dir.path().join("cache")));
    assert!(inputs.read_cold(&path, policy.as_ref(), false).is_none());
    drop(inputs);
    assert_eq!(retained.data, original);
}

#[test]
fn renaming_after_inspection_keeps_metadata_and_bytes_of_the_same_generation() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("input.o");
    fs::write(&path, [1; 64]).unwrap();
    let storage = LinkStorage::new();
    let mut inputs = Inputs::new(None);
    let (file, metadata) = inputs.inspect(&path).unwrap();
    let replacement = dir.path().join("new.o");
    fs::write(&replacement, [2; 64]).unwrap();
    fs::rename(&replacement, &path).unwrap();
    assert_eq!(
        inputs.header(&path, &file, metadata, &storage).unwrap(),
        [1; 20]
    );
    assert_eq!(inputs.read_cold(&path, None, false).unwrap().data, [1; 64]);
}

#[test]
fn byte_and_item_caps_leave_the_normal_loader_in_charge() {
    let dir = tempfile::tempdir().unwrap();
    let storage = LinkStorage::new();
    let mut inputs = Inputs::new(None);
    for i in 0..18 {
        let path = dir.path().join(format!("{i}.o"));
        let file = fs::File::create(&path).unwrap();
        file.set_len(4 << 20).unwrap();
        let (file, metadata) = inputs.inspect(&path).unwrap();
        inputs.header(&path, &file, metadata, &storage).unwrap();
        assert_eq!(inputs.read_cold(&path, None, false).is_some(), i < 16);
    }
    let large = dir.path().join("large.o");
    let file = fs::File::create(&large).unwrap();
    file.set_len((4 << 20) + 1).unwrap();
    let mut inputs = Inputs::new(None);
    let (file, metadata) = inputs.inspect(&large).unwrap();
    assert_eq!(
        inputs.header(&large, &file, metadata, &storage).unwrap(),
        [0; 20]
    );
    assert!(inputs.read_cold(&large, None, false).is_none());
}

#[test]
#[cfg(unix)]
fn mapping_cannot_admit_private_cache_names_or_aliases() {
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("cache");
    let private = dir.path().join("cache.relink-policy");
    fs::write(&cache, [1; 64]).unwrap();
    fs::write(&private, [2; 64]).unwrap();
    let hard = dir.path().join("hard.o");
    let sym = dir.path().join("sym.o");
    fs::hard_link(&cache, &hard).unwrap();
    std::os::unix::fs::symlink(&private, &sym).unwrap();
    let policy = CachePaths::explicit(&CacheMode::Path(cache.clone()));
    let inputs = Inputs::new(policy.as_ref());
    for path in [&cache, &private, &hard, &sym] {
        let error = inputs.inspect(path).err().unwrap();
        assert!(
            bald_cache_path_policy::conflict::is(error.as_ref()),
            "{error:#}"
        );
        assert!(inputs.read_cold(path, policy.as_ref(), false).is_none());
    }
}

#[test]
#[cfg(unix)]
fn inspection_rejects_a_fifo_without_waiting_for_its_writer() {
    use std::os::unix::ffi::OsStrExt as _;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pipe.o");
    let name = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    let policy = CachePaths::explicit(&CacheMode::Path(dir.path().join("cache")));
    for paths in [None, policy.as_ref()] {
        assert!(Inputs::new(paths).inspect(&path).is_err());
    }
}
