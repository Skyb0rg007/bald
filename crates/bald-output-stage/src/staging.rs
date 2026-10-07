//! One link's staged outputs. Every link owns its own `Staging` (through its
//! output transaction), so links running side by side in one process never
//! see, publish or clean up each other's working files.

use std::borrow::Cow;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

/// Working names claimed by the links alive in this process. The directory
/// beside an output is shared by every link in the process, so a working
/// name must be unique across them: this is the one process-wide part, and
/// each `Staging` releases its claims when its last clone drops.
static CLAIMED: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The outputs one link writes: the working file each is written at until
/// it is published, and whether an existing output may be overwritten in
/// place. Clones share the state; dropping the last one stops cleaning its
/// working files on interrupt and releases their names.
#[derive(Clone, Default)]
pub struct Staging(Arc<State>);

#[derive(Default)]
struct State {
    /// Final path to working file, for every name this link claimed.
    claims: Mutex<Vec<(PathBuf, PathBuf)>>,
    /// Outputs being written, from final path to working file.
    staged: Mutex<Vec<(PathBuf, PathBuf)>>,
    /// See `Staging::reuse_in_place_only_when_unused`.
    only_when_unused: AtomicBool,
}

impl Staging {
    /// The working file for `path` in this link: `working_path_of` this
    /// process, unless another live link in the process holds that name,
    /// then `.<name>.bald-<pid>-<n>`. One link always gets the same name.
    pub fn working_path(&self, path: &Path) -> Option<PathBuf> {
        let mut claims = lock(&self.0.claims);
        if let Some((_, working)) = claims.iter().find(|(claimed, _)| claimed == path) {
            return Some(working.clone());
        }
        let pid = std::process::id();
        let first = crate::working_path_of(path, pid)?;
        let mut taken = lock(&CLAIMED);
        let working = if taken.contains(&first) {
            (1u32..)
                .filter_map(|n| crate::suffixed(path, &format!(".bald-{pid}-{n}")))
                .find(|candidate| !taken.contains(candidate))?
        } else {
            first
        };
        taken.push(working.clone());
        claims.push((path.to_owned(), working.clone()));
        Some(working)
    }

    /// Before writing `path` at `working`, a name from `working_path`: put
    /// back a previous output that an earlier holder of the name, killed
    /// outright, had moved aside, if its place is empty, and remove that
    /// holder's working file. No live link in this process holds the name.
    pub fn clear_leftovers(&self, path: &Path, working: &Path) {
        crate::clear_leftovers_of(path, working);
    }

    /// Record that `path` is being written at `working` until it is published.
    pub fn stage(&self, path: &Path, working: &Path) {
        let mut staged = lock(&self.0.staged);
        staged.retain(|(final_path, previous)| {
            let other = final_path != path;
            if !other {
                crate::cleanup::forget(previous);
            }
            other
        });
        crate::cleanup::remember(working);
        staged.push((path.to_owned(), working.to_owned()));
    }

    pub fn unstage(&self, path: &Path) {
        lock(&self.0.staged).retain(|(final_path, working)| {
            let other = final_path != path;
            if !other {
                crate::cleanup::forget(working);
            }
            other
        });
    }

    /// The file to open for `path` now: its working file while it is staged.
    /// Steps that reopen an output by name between writing and publishing
    /// (debug indexes, binary conversion, permissions, recorded identities)
    /// go through this.
    pub fn resolve<'p>(&self, path: &'p Path) -> Cow<'p, Path> {
        match lock(&self.0.staged)
            .iter()
            .find(|(final_path, _)| final_path == path)
        {
            Some((_, working)) => Cow::Owned(working.clone()),
            None => Cow::Borrowed(path),
        }
    }

    /// Overwrite an existing output in place only while no other process has
    /// it open or mapped (shared libraries); call before the output is
    /// opened. Overwriting keeps its page-cache storage, but every process
    /// with the old file mapped sees the new bytes: a running executable is
    /// protected (writing to it fails with ETXTBSY), a loaded shared library
    /// is not.
    pub fn reuse_in_place_only_when_unused(&self) {
        self.0.only_when_unused.store(true, Ordering::Relaxed);
    }

    /// Whether the opened existing output `file` may be overwritten in place.
    /// A write lease is refused while any other process has the file open,
    /// and a mapping (a loaded library, its descriptor long closed) keeps it
    /// open; the lease is released at once, so it is only this probe.
    pub fn may_overwrite(&self, file: &std::fs::File) -> bool {
        if !self.0.only_when_unused.load(Ordering::Relaxed) {
            return true;
        }
        #[cfg(target_os = "linux")]
        // SAFETY: fcntl on a descriptor this file owns.
        unsafe {
            use std::os::fd::AsRawFd as _;
            let fd = file.as_raw_fd();
            libc::fcntl(fd, libc::F_SETLEASE, libc::F_WRLCK) == 0
                && libc::fcntl(fd, libc::F_SETLEASE, libc::F_UNLCK) == 0
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = file;
            false
        }
    }
}

impl Drop for State {
    fn drop(&mut self) {
        for (_, working) in lock(&self.staged).drain(..) {
            crate::cleanup::forget(&working);
        }
        let claims = std::mem::take(&mut *lock(&self.claims));
        if !claims.is_empty() {
            lock(&CLAIMED).retain(|name| !claims.iter().any(|(_, working)| working == name));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_links_of_one_output_get_their_own_working_files() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("out");
        let (first, second) = (Staging::default(), Staging::default());
        let a = first.working_path(&path).unwrap();
        let b = second.working_path(&path).unwrap();
        assert_ne!(a, b);
        assert_eq!(first.working_path(&path).unwrap(), a);
        let pid = std::process::id();
        assert_eq!(b, directory.path().join(format!(".out.bald-{pid}-1")));

        // Each link resolves only its own staged outputs.
        first.stage(&path, &a);
        assert_eq!(first.resolve(&path), a.as_path());
        assert_eq!(second.resolve(&path), path.as_path());
        second.reuse_in_place_only_when_unused();
        assert!(second.0.only_when_unused.load(Ordering::Relaxed));
        assert!(!first.0.only_when_unused.load(Ordering::Relaxed));

        // A finished link releases its name for the next one.
        drop(first);
        let third = Staging::default();
        assert_eq!(third.working_path(&path).unwrap(), a);
    }
}
