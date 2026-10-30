use bald_atomic_write::replace_with_exchange;
#[cfg(unix)]
use std::io::Read as _;
use std::io::{self, Write as _};
use std::path::Path;

fn publish(path: &Path, bytes: &[u8]) -> io::Result<()> {
    replace_with_exchange(path, |file| file.write_all(bytes))
}

#[cfg(unix)]
#[test]
fn replacement_preserves_old_readers_and_hard_link_peers() {
    use std::os::unix::fs::MetadataExt as _;
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("cache");
    let peer = directory.path().join("peer");
    std::fs::write(&path, b"previous complete image").unwrap();
    std::fs::hard_link(&path, &peer).unwrap();
    let mut old = std::fs::File::open(&path).unwrap();
    publish(&path, b"next complete cache image").unwrap();
    let mut retained = Vec::new();
    old.read_to_end(&mut retained).unwrap();
    assert_eq!(retained, b"previous complete image");
    assert_eq!(std::fs::read(peer).unwrap(), retained);
    assert_eq!(std::fs::read(&path).unwrap(), b"next complete cache image");
    assert_ne!(
        old.metadata().unwrap().ino(),
        std::fs::metadata(path).unwrap().ino()
    );
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 2);
}

#[test]
fn concurrent_readers_always_observe_complete_images() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("cache");
    publish(&path, &[3; 8192]).unwrap();
    let start = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        let reader = scope.spawn(|| {
            start.wait();
            for _ in 0..1000 {
                let bytes = std::fs::read(&path).unwrap();
                assert_eq!(bytes.len(), 8192);
                assert!(matches!(bytes[0], 3 | 7));
                assert!(bytes.iter().all(|&byte| byte == bytes[0]));
            }
        });
        start.wait();
        for generation in 0..100 {
            publish(&path, &[if generation % 2 == 0 { 7 } else { 3 }; 8192]).unwrap();
        }
        reader.join().unwrap();
    });
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
}

#[test]
fn failed_writers_preserve_the_destination_and_remove_the_temporary() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("cache");
    std::fs::write(&path, b"previous").unwrap();
    let result = replace_with_exchange(&path, |file| {
        file.write_all(b"incomplete")?;
        Err(io::Error::other("failed preparation"))
    });
    assert!(result.is_err());
    assert_eq!(std::fs::read(path).unwrap(), b"previous");
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
}

#[test]
fn a_directory_destination_stays_in_place() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("cache");
    std::fs::create_dir(&path).unwrap();
    std::fs::write(path.join("marker"), b"directory contents").unwrap();
    assert!(publish(&path, b"new image").is_err());
    assert_eq!(
        std::fs::read(path.join("marker")).unwrap(),
        b"directory contents"
    );
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
}
