//! The file a build's last output was, written over to keep its next.
//!
//! rustc deletes its output before every link, and the linker keeps a copy
//! of each to relink from. The link moves that copy to where the output
//! goes, so the next copy was a new file every time: 1.5 s to write a
//! 3 GiB program's, after every link, on a file system that cannot share
//! blocks, however many threads wrote it. Writing over a file that has
//! its blocks takes a third of that.
//!
//! There is such a file: the output before this one. cargo names it a
//! second time (`target/debug/<name>`) until it has this link's, and then
//! nothing names it. The linker names each output once more itself, beside
//! its cache, and after the next link that name is the old file's last:
//! what was the program two builds ago is written over to be the copy of
//! this one.
//!
//! It is written only when nobody else can have it: when this name is its
//! only one, so that nobody can open it, and a write lease on it is
//! granted, which the kernel refuses while anybody has it open or mapped
//! (a program still running from it). Otherwise the copy is made as before.
#![cfg(target_os = "linux")]

use std::fs::File;
use std::io;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::{FileExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// The least output whose file is kept to write over: a smaller one's
/// copy costs little.
pub const LEAST: u64 = 64 << 20;

const PIECE: u64 = 4 << 20;

/// Name `output`'s file once more, at `spare`, in place of what was there,
/// noting the ctime the new name gives the output for its next link's proof
/// (`bald_input_cache_io::spare_note`).
pub fn name(output: &Path, spare: &Path) {
    let _ = std::fs::remove_file(spare);
    let _ = std::fs::remove_file(bald_input_cache_io::spare_note::spare_note(spare));
    let Ok(before) = std::fs::metadata(output) else {
        return;
    };
    if std::fs::hard_link(output, spare).is_ok()
        && let Ok(after) = std::fs::metadata(output)
    {
        bald_input_cache_io::spare_note::note_spare_name(spare, &before, &after);
    }
}

/// The file at `spare`, if it is this process's alone to write over and is
/// not `source`'s: one on the same file system, that has no other name by
/// the time `wait` has passed, and that nobody has open or mapped. Who
/// opens it by this name later reads a file being written, as a copy's is.
pub fn claim(spare: &Path, source: &File, wait: Duration) -> Option<File> {
    // Opening a program that is running fails.
    let flags = libc::O_NOFOLLOW | libc::O_NONBLOCK;
    let file = File::options().read(true).write(true).custom_flags(flags).open(spare).ok()?;
    let (found, of) = (file.metadata().ok()?, source.metadata().ok()?);
    if !found.is_file() || found.dev() != of.dev() || found.ino() == of.ino() {
        return None;
    }
    // cargo drops its name for the old output once the compiler is done.
    let until = Instant::now() + wait;
    while file.metadata().ok()?.nlink() != 1 {
        if Instant::now() >= until {
            return None;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    // SAFETY: fstatfs and fcntl on a descriptor this function owns.
    unsafe {
        let mut filesystem = std::mem::MaybeUninit::<libc::statfs>::uninit();
        // An overlay's lease does not see who maps the file under it.
        let overlay = libc::fstatfs(file.as_raw_fd(), filesystem.as_mut_ptr()) != 0
            || filesystem.assume_init().f_type as u64 == 0x794c_7630;
        // The lease is given back at once: while it is held, whoever opens
        // the file waits, and this process is signalled.
        let fd = file.as_raw_fd();
        let leased = !overlay && libc::fcntl(fd, libc::F_SETLEASE, libc::F_WRLCK) == 0;
        if !leased || libc::fcntl(fd, libc::F_SETLEASE, libc::F_UNLCK) != 0 {
            return None;
        }
    }
    (file.metadata().ok()?.nlink() == 1).then_some(file)
}

/// Where the output a copy at `kept` is of is named once more.
pub fn beside(kept: &Path) -> std::path::PathBuf {
    let mut path = kept.as_os_str().to_owned();
    path.push(".spare");
    path.into()
}

/// Make `spare` the `len` bytes `source` is, writing only the pieces of
/// `piece` bytes that `same` does not say are the source's already: the
/// file was the output before this one, and a patch changes little of it.
/// (Reading 3 GiB to tell takes a fifth of what writing them does.)
pub fn mend(
    source: &File,
    spare: &File,
    len: u64,
    piece: u64,
    same: &(dyn Fn(usize, &[u8]) -> bool + Sync),
) -> io::Result<()> {
    spare.set_len(len)?;
    let count = len.div_ceil(piece) as usize;
    let cores = std::thread::available_parallelism().map_or(1, usize::from);
    let (next, threads) = (AtomicUsize::new(0), cores.min(16).min(count).max(1));
    let check = || -> io::Result<()> {
        let mut buffer = vec![0u8; piece as usize];
        loop {
            let k = next.fetch_add(1, Ordering::Relaxed);
            if k >= count {
                return Ok(());
            }
            let start = k as u64 * piece;
            let bytes = &mut buffer[..(len - start).min(piece) as usize];
            spare.read_exact_at(bytes, start)?;
            if !same(k, bytes) {
                source.read_exact_at(bytes, start)?;
                spare.write_all_at(bytes, start)?;
            }
        }
    };
    std::thread::scope(|scope| {
        let workers: Vec<_> = (0..threads).map(|_| scope.spawn(check)).collect();
        workers.into_iter().try_for_each(|worker| worker.join().unwrap_or_else(|_| Err(io::Error::other("copy"))))
    })
}

/// Make `spare` `len` bytes: `source`'s in `extents` (ascending ranges),
/// and zeros, which take no room, everywhere else.
pub fn fill(source: &File, spare: &File, extents: &[(u64, u64)], len: u64) -> io::Result<()> {
    spare.set_len(len)?;
    let mut at = 0;
    for &(start, end) in extents.iter().chain(&[(len, len)]) {
        if start > at {
            let (from, size) = (at as libc::off_t, (start - at) as libc::off_t);
            let mode = libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE;
            // SAFETY: fallocate on a live descriptor, within the file.
            if unsafe { libc::fallocate(spare.as_raw_fd(), mode, from, size) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        at = at.max(end);
    }
    let pieces: Vec<(u64, u64)> = (extents.iter())
        .flat_map(|&(start, end)| (start..end).step_by(PIECE as usize).map(move |at| (at, end.min(at + PIECE))))
        .collect();
    let cores = std::thread::available_parallelism().map_or(1, usize::from);
    let (next, threads) = (AtomicUsize::new(0), cores.min(8).min(pieces.len()).max(1));
    // Writes over a file that has its blocks do not wait for each other
    // as those that give a new one its blocks do.
    let copy = || -> io::Result<()> {
        let mut buffer = vec![0u8; PIECE as usize];
        while let Some(&(start, end)) = pieces.get(next.fetch_add(1, Ordering::Relaxed)) {
            let bytes = &mut buffer[..(end - start) as usize];
            source.read_exact_at(bytes, start)?;
            spare.write_all_at(bytes, start)?;
        }
        Ok(())
    };
    std::thread::scope(|scope| {
        let workers: Vec<_> = (0..threads).map(|_| scope.spawn(copy)).collect();
        workers.into_iter().try_for_each(|worker| worker.join().unwrap_or_else(|_| Err(io::Error::other("copy"))))
    })
}

#[cfg(test)]
mod tests {
    use super::{claim, fill, name};
    use std::fs::File;
    use std::os::unix::fs::{FileExt as _, MetadataExt as _};
    use std::time::Duration;

    #[test]
    fn a_file_with_one_name_that_nobody_has_open_is_written_over() {
        let directory = tempfile::tempdir().unwrap();
        let (old, new, spare) =
            (directory.path().join("old"), directory.path().join("new"), directory.path().join("s"));
        std::fs::write(&old, vec![7u8; 9 << 20]).unwrap();
        name(&old, &spare);
        let len = 6 << 20;
        let source = File::create_new(&new).unwrap();
        source.set_len(len).unwrap();
        source.write_all_at(b"at the start", 0).unwrap();
        source.write_all_at(b"past a hole", (5 << 20) + 17).unwrap();
        let source = File::open(&new).unwrap();
        // Another name, as cargo's: not yet, and not after a wait.
        assert!(claim(&spare, &source, Duration::from_millis(10)).is_none());
        std::fs::remove_file(&old).unwrap();
        // Somebody reads it, or has it mapped: not yet.
        let reader = File::open(&spare).unwrap();
        assert!(claim(&spare, &source, Duration::ZERO).is_none());
        drop(reader);
        // The output's own file is never its copy.
        name(&new, &spare);
        assert!(claim(&spare, &source, Duration::ZERO).is_none());
        std::fs::write(&old, vec![7u8; 9 << 20]).unwrap();
        std::fs::rename(&old, &spare).unwrap();
        let Some(file) = claim(&spare, &source, Duration::ZERO) else {
            // A file system without leases keeps to the copy.
            return;
        };
        let extents = [(0, 4096), (5 << 20, len)];
        fill(&source, &file, &extents, len).unwrap();
        assert_eq!(std::fs::read(&spare).unwrap(), std::fs::read(&new).unwrap());
        assert_ne!(file.metadata().unwrap().ino(), source.metadata().unwrap().ino());
        assert!(file.metadata().unwrap().blocks() * 512 < len);
        // Mended, it is the source again whatever it held, by what is said
        // of each piece: here, that only the second is the source's.
        file.write_all_at(&[9; 3 << 20], 100).unwrap();
        let second = std::fs::read(&new).unwrap()[1 << 20..2 << 20].to_vec();
        file.write_all_at(&second, 1 << 20).unwrap();
        super::mend(&source, &file, len, 1 << 20, &|k, bytes| k == 1 && bytes == second).unwrap();
        assert_eq!(std::fs::read(&spare).unwrap(), std::fs::read(&new).unwrap());
    }
}
