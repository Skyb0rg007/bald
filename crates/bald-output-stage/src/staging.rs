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
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The outputs one link writes: the working file each is written at until
/// it is published, and whether an existing output may be overwritten in
/// place. Clones share the state; dropping the last one stops cleaning its
/// working files on interrupt and releases their names.
#[derive(Clone, Default)]
pub struct Staging(Arc<State>);

#[derive(Default)]
struct State {
    /// Final spelling to canonical working-file key, for every claimed name.
    claims: Mutex<Vec<(PathBuf, PathBuf)>>,
    /// Outputs being written, from final path to working file.
    staged: Mutex<Vec<(PathBuf, PathBuf)>>,
    /// See `Staging::reuse_in_place_only_when_unused`.
    only_when_unused: AtomicBool,
    fresh_sparse: AtomicBool,
}

/// Why an existing inode cannot safely be reused for this output.
#[derive(Debug)]
pub enum ReuseRefusal {
    FreshSparse,
    Filesystem(std::io::Error),
    OverlayFs,
    ExclusiveLease(std::io::Error),
}

impl std::fmt::Display for ReuseRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::FreshSparse => f.write_str("requires a fresh output inode"),
            Self::Filesystem(error) => write!(f, "cannot identify the output filesystem: {error}"),
            Self::OverlayFs => f.write_str("cannot safely reuse an OverlayFS output in place"),
            Self::ExclusiveLease(error) => write!(f, "exclusive output lease check failed: {error}"),
        }
    }
}

impl std::error::Error for ReuseRefusal {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Filesystem(error) | Self::ExclusiveLease(error) => Some(error),
            Self::FreshSparse | Self::OverlayFs => None,
        }
    }
}

impl Staging {
    /// The working file for `path` in this link: `working_path_of` this
    /// process, unless another live link in the process holds that name,
    /// then `.<name>.bald-<pid>-<n>`. One link always gets the same name.
    pub fn working_path(&self, path: &Path) -> Option<PathBuf> {
        let mut claims = lock(&self.0.claims);
        if let Some((_, working)) = claims.iter().find(|(claimed, _)| claimed == path) {
            return Some(path.with_file_name(working.file_name()?));
        }
        let pid = std::process::id();
        // Claims identify directory entries, not the spelling of a path:
        // relative paths and symlinked parents can name the same working file.
        // Canonicalize only the parent, since the working file may not exist.
        let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
        let parent = std::fs::canonicalize(parent.unwrap_or_else(|| Path::new("."))).ok()?;
        let path_key = parent.join(path.file_name()?);
        let first = crate::working_path_of(&path_key, pid)?;
        let mut taken = lock(&CLAIMED);
        let working = if taken.contains(&first) {
            (1u32..)
                .filter_map(|n| crate::suffixed(&path_key, &format!(".bald-{pid}-{n}")))
                .find(|candidate| !taken.contains(candidate))?
        } else {
            first
        };
        taken.push(working.clone());
        claims.push((path.to_owned(), working.clone()));
        Some(path.with_file_name(working.file_name()?))
    }

    /// The canonical final path established when this link claimed a working
    /// name. Output tracking can reuse it without resolving the parent again.
    pub fn claimed_path(&self, path: &Path) -> Option<PathBuf> {
        let claims = lock(&self.0.claims);
        let (_, working) = claims.iter().find(|(claimed, _)| claimed == path)?;
        Some(working.with_file_name(path.file_name()?))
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
        match lock(&self.0.staged).iter().find(|(final_path, _)| final_path == path) {
            Some((_, working)) => Cow::Owned(working.clone()),
            None => Cow::Borrowed(path),
        }
    }

    /// Overwrite an existing output in place only while no other process has
    /// it open or mapped; call before the output is
    /// opened. Overwriting keeps its page-cache storage, but every process
    /// with the old file mapped sees the new bytes. ETXTBSY protects only
    /// execve images; loaders and emulators map executables without it.
    pub fn reuse_in_place_only_when_unused(&self) {
        self.0.only_when_unused.store(true, Ordering::Relaxed);
    }

    /// Build the remaining outputs on fresh inodes without reserving padding.
    /// Call before preparation or opening begins, after relink refusal.
    pub fn prefer_fresh_sparse(&self) {
        self.0.fresh_sparse.store(true, Ordering::Relaxed);
    }

    pub fn prefers_fresh_sparse(&self) -> bool {
        self.0.fresh_sparse.load(Ordering::Relaxed)
    }

    /// Whether the opened existing output `file` may be overwritten in place.
    /// A write lease is refused while any other process has the file open,
    /// and a mapping (a loaded library, its descriptor long closed) keeps it
    /// open; the lease is released at once, so it is only this probe.
    pub fn may_overwrite(&self, file: &std::fs::File) -> bool {
        self.check_overwrite(file).is_ok()
    }

    /// Apply the reuse policy, retaining the reason for a patch refusal.
    pub fn check_overwrite(&self, file: &std::fs::File) -> Result<(), ReuseRefusal> {
        if self.prefers_fresh_sparse() {
            return Err(ReuseRefusal::FreshSparse);
        }
        if !self.0.only_when_unused.load(Ordering::Relaxed) {
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        // SAFETY: fcntl on a descriptor this file owns.
        unsafe {
            use std::os::fd::AsRawFd as _;
            let fd = file.as_raw_fd();
            // OverlayFS mappings retain a backing file rather than the
            // overlay descriptor. Its lease can succeed while the backing
            // inode is still mapped, so it cannot prove in-place reuse safe.
            let mut filesystem = std::mem::MaybeUninit::<libc::statfs>::uninit();
            if libc::fstatfs(fd, filesystem.as_mut_ptr()) != 0 {
                return Err(ReuseRefusal::Filesystem(std::io::Error::last_os_error()));
            }
            if filesystem.assume_init().f_type as u64 == 0x794c7630 {
                return Err(ReuseRefusal::OverlayFs);
            }
            if libc::fcntl(fd, libc::F_SETLEASE, libc::F_WRLCK) != 0
                || libc::fcntl(fd, libc::F_SETLEASE, libc::F_UNLCK) != 0
            {
                return Err(ReuseRefusal::ExclusiveLease(std::io::Error::last_os_error()));
            }
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = file;
            Err(ReuseRefusal::ExclusiveLease(std::io::ErrorKind::Unsupported.into()))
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
mod tests;
