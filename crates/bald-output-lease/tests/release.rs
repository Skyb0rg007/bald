#![cfg(target_os = "linux")]
use bald_output_lease::ReadLease;
use std::fs::File;
use std::io;
use std::sync::mpsc;
use std::time::Duration;

#[test]
fn hard_links_survive_and_a_waiting_writer_cancels_only_its_lease() {
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("output");
    let peer = dir.path().join("uplift");
    std::fs::write(&output, b"original").unwrap();
    let source = File::open(&output).unwrap();
    let acquire = || ReadLease::acquire(&source);
    let lease = match acquire() {
        Ok(lease) => lease,
        Err(e)
            if e.kind() == io::ErrorKind::Unsupported
                || matches!(e.raw_os_error(), Some(libc::EACCES | libc::EPERM | libc::EINVAL)) =>
        {
            return;
        }
        Err(e) => panic!("{e}"),
    };
    std::fs::hard_link(&output, &peer).unwrap();
    assert_eq!(std::fs::read(&peer).unwrap(), b"original");
    assert!(lease.finish());

    let lease = acquire().unwrap();
    let other = dir.path().join("unrelated");
    std::fs::write(&other, b"other").unwrap();
    let independent = ReadLease::acquire(&File::open(other).unwrap()).unwrap();
    let (done, wait) = mpsc::channel();
    let writer = std::thread::spawn(move || done.send(std::fs::write(peer, b"modified")).unwrap());
    // The copy thread is idle here. It must not have to poll or finish to
    // let the writer proceed. Linux's default lease-break timeout is 45 s.
    wait.recv_timeout(Duration::from_secs(2)).unwrap().unwrap();
    writer.join().unwrap();
    assert!(!lease.finish());
    assert!(independent.finish());
    let writer = File::options().read(true).write(true).open(output).unwrap();
    assert!(acquire().is_err());
    // SAFETY: this test owns both names. The writer thread has already exited.
    let mapping = unsafe { memmap2::MmapMut::map_mut(&writer).unwrap() };
    drop(writer);
    assert!(acquire().is_err(), "a writable mapping alone can still change the bytes");
    drop(mapping);
    assert!(acquire().unwrap().finish());
}
