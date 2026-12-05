//! A mark that a forked link is still tearing down: writing its relink
//! cache and the copy of its output the next link patches. Without it a
//! quick rebuild found neither and linked in full, so an edit loop faster
//! than the teardown never patched; a link that finds the mark waits for
//! about as long as a full link of that output would take.
//!
//! The mark is `<cache>.busy`, locked by the process that made it. One left
//! by a process that died is not locked, and is not waited for.
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;
use std::time::Duration;

/// Smaller outputs tear down faster than a build system starts a link.
pub const MIN_OUTPUT: u64 = 32 << 20;

#[cfg(unix)]
fn path(cache: &Path) -> PathBuf {
    bald_input_cache_io::side_file(cache, ".busy")
}

/// How long a link waits for the teardown of a `bytes`-long output that
/// took `linked` milliseconds to link: what copying it takes at the 1 GiB/s
/// one file is written at, or the link itself if that was longer. A full
/// link beats neither.
#[cfg(unix)]
fn patience(bytes: u64, linked: u64) -> Duration {
    Duration::from_millis((bytes >> 20).max(linked).clamp(50, 5000))
}

/// The teardown's mark, removed when dropped.
pub struct Held {
    #[cfg(unix)]
    file: std::fs::File,
    #[cfg(unix)]
    path: PathBuf,
}

/// Mark that the calling process, which wrote the `bytes`-long output
/// `cache` describes in `linked`, is about to release its build and tear
/// down.
#[cfg(unix)]
pub fn hold(cache: &Path, bytes: u64, linked: Duration) -> Option<Held> {
    use std::io::Write as _;
    use std::os::fd::AsRawFd as _;
    if bytes < MIN_OUTPUT {
        return None;
    }
    let path = path(cache);
    // A new file under its own name first: an earlier teardown still
    // running keeps its lock on the file it made, and tells them apart.
    let mut own = path.clone().into_os_string();
    own.push(format!(".{}", std::process::id()));
    let own = PathBuf::from(own);
    let mut file = std::fs::File::create(&own).ok()?;
    // SAFETY: a lock on a descriptor this process owns.
    let locked = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0;
    let linked = u64::try_from(linked.as_millis()).unwrap_or(u64::MAX);
    let mark = [bytes.to_le_bytes(), linked.to_le_bytes()].concat();
    if !locked || file.write_all(&mark).is_err() || std::fs::rename(&own, &path).is_err() {
        let _ = std::fs::remove_file(&own);
        return None;
    }
    Some(Held { file, path })
}

#[cfg(not(unix))]
pub fn hold(_cache: &Path, _bytes: u64, _linked: Duration) -> Option<Held> {
    None
}

#[cfg(unix)]
fn same_file(file: &std::fs::File, path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    match (file.metadata(), std::fs::metadata(path)) {
        (Ok(ours), Ok(named)) => (ours.dev(), ours.ino()) == (named.dev(), named.ino()),
        _ => false,
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        #[cfg(unix)]
        if same_file(&self.file, &self.path) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Wait for the teardown marked beside `cache`, if one is running, at most
/// as long as its output is worth. Returns how long that took.
#[cfg(unix)]
pub fn wait(cache: &Path) -> Option<Duration> {
    wait_within(cache, None)
}

/// Wait up to `limit` for the teardown marked beside `cache` to end, however
/// little its output is worth: for a caller that must see its cache, such as
/// a test that relinks right after a forked link.
#[cfg(unix)]
pub fn wait_up_to(cache: &Path, limit: Duration) -> Option<Duration> {
    wait_within(cache, Some(limit))
}

#[cfg(unix)]
fn wait_within(cache: &Path, limit: Option<Duration>) -> Option<Duration> {
    use std::io::Read as _;
    use std::os::fd::AsRawFd as _;
    let path = path(cache);
    let mut file = std::fs::File::open(&path).ok()?;
    let mut mark = [0; 16];
    let read = file.read_exact(&mut mark).is_ok();
    let word = |at: usize| if read { u64::from_le_bytes(std::array::from_fn(|i| mark[at + i])) } else { 0 };
    let patience = limit.unwrap_or_else(|| patience(word(0), word(8)));
    let started = std::time::Instant::now();
    loop {
        // SAFETY: a lock on a descriptor this process owns.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } == 0 {
            // Its process is done, or died: the mark of one that died stays.
            if same_file(&file, &path) {
                let _ = std::fs::remove_file(&path);
            }
            break;
        }
        if std::io::Error::last_os_error().raw_os_error() != Some(libc::EWOULDBLOCK) || started.elapsed() >= patience {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    Some(started.elapsed())
}

#[cfg(not(unix))]
pub fn wait(_cache: &Path) -> Option<Duration> {
    None
}

#[cfg(not(unix))]
pub fn wait_up_to(_cache: &Path, _limit: Duration) -> Option<Duration> {
    None
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn a_link_waits_for_a_running_teardown_and_not_for_a_dead_one() {
        let directory = tempfile::tempdir().unwrap();
        let cache = directory.path().join("out.bald-cache");
        assert!(wait(&cache).is_none());
        let brief = Duration::ZERO;
        assert!(hold(&cache, MIN_OUTPUT - 1, brief).is_none());
        let held = hold(&cache, 200 << 20, Duration::from_secs(5)).unwrap();
        let releasing = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(60));
            drop(held);
        });
        let waited = wait(&cache).unwrap();
        assert!(waited < Duration::from_secs(5), "{waited:?}");
        releasing.join().unwrap();
        assert!(!path(&cache).exists());
        // A teardown that outlasts its output's worth is not waited out.
        let held = hold(&cache, MIN_OUTPUT, brief).unwrap();
        let waited = wait(&cache).unwrap();
        assert!(waited >= Duration::from_millis(50) && waited < Duration::from_millis(500), "{waited:?}");
        // A link that took longer than its output's copy is worth that long.
        drop(held);
        let held = hold(&cache, MIN_OUTPUT, Duration::from_millis(300)).unwrap();
        let waited = wait(&cache).unwrap();
        assert!(waited >= Duration::from_millis(300) && waited < Duration::from_millis(900), "{waited:?}");
        // A later link's mark survives the earlier teardown's end.
        let later = hold(&cache, MIN_OUTPUT, brief).unwrap();
        drop(held);
        assert!(path(&cache).exists());
        drop(later);
        assert!(!path(&cache).exists());
        // One nobody holds is stale: no wait, and it goes.
        std::fs::write(path(&cache), [(1u64 << 40).to_le_bytes(), [0; 8]].concat()).unwrap();
        assert!(wait(&cache).unwrap() < Duration::from_millis(40));
        assert!(!path(&cache).exists());
        // An explicit limit outlasts a small output's worth.
        let held = hold(&cache, MIN_OUTPUT, brief).unwrap();
        let releasing = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            drop(held);
        });
        let waited = wait_up_to(&cache, Duration::from_secs(10)).unwrap();
        assert!(waited >= Duration::from_millis(140) && waited < Duration::from_secs(5), "{waited:?}");
        releasing.join().unwrap();
    }
}
