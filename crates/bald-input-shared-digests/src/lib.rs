//! Content digests of input files, shared between links.
//!
//! A relink cache notes a digest of every file its link read, so that a
//! later link can tell a rebuilt but identical object from a changed one.
//! The links of one build mostly read the same objects (a test suite's
//! hundreds of binaries each take the same library objects), and each link
//! hashed them all again: in Firedancer's 497 links, a third of what the
//! cache cost. A digest is a property of a file's generation (its device,
//! inode, size and nanosecond modification and change times, which any
//! write moves), so one link's digest serves every later link that finds
//! the file at that generation.
//!
//! The digests live in one append-only file in the user's cache directory
//! (`$XDG_CACHE_HOME/bald/digests`): fixed-size records, each with its own
//! check, appended in one write per link, and compacted to the most recent
//! when the file grows past [`COMPACT_AT`]. Only generations
//! [`Generation::opened`] trusts are kept: regular files on nanosecond
//! clocks, not changed within a timestamp tick of being read.
use bald_input_probe_digests::Generation;
use rustc_hash::FxHashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const MAGIC: &[u8; 8] = b"BALDDG01";
/// Seven words of generation, the digest and a check.
const RECORD: usize = 9 * 8;
/// A file this long is rewritten with only its last [`KEEP`] records.
pub const COMPACT_AT: u64 = 4 << 20;
#[cfg(unix)]
const KEEP: usize = 16 << 10;

/// The digests earlier links stored, and those this one adds.
pub struct Store {
    path: PathBuf,
    known: FxHashMap<Generation, u64>,
    added: Mutex<Vec<(Generation, u64)>>,
}

impl Store {
    /// The store in the user's cache directory, made if missing; `None`
    /// where there is none (no `HOME`), or off Linux.
    pub fn open_default() -> Option<Self> {
        if !cfg!(target_os = "linux") {
            return None;
        }
        Self::open(&directory()?)
    }

    /// The store kept in `directory`, which must exist.
    pub fn open(directory: &Path) -> Option<Self> {
        let path = directory.join("digests");
        let bytes = std::fs::read(&path).unwrap_or_default();
        let mut known = FxHashMap::default();
        let records = records(&bytes);
        for (generation, digest) in records.iter().copied() {
            known
                .entry(generation)
                .and_modify(|old| {
                    // Two digests for one generation: trust neither.
                    if *old != digest {
                        *old = 0;
                    }
                })
                .or_insert(digest);
        }
        if bytes.len() as u64 >= COMPACT_AT {
            compact(&path, &records);
        }
        Some(Self { path, known, added: Mutex::new(Vec::new()) })
    }

    /// The digest of the file at `path`, `size` bytes long and of `time`,
    /// from the store, or else from `compute` (over the bytes a link read
    /// of it), which the store then keeps if the file stayed at one
    /// generation throughout. `None` where its generation cannot be
    /// trusted: the caller hashes the bytes itself.
    pub fn digest(
        &self,
        path: &Path,
        size: u64,
        time: bald_input_name::NoteTime,
        compute: impl FnOnce() -> u64,
    ) -> Option<u64> {
        let generation = |path: &Path| {
            let metadata = std::fs::metadata(path).ok()?;
            let current = metadata.len() == size && bald_input_name::note_time(&metadata) == time;
            current.then(|| Generation::opened(&metadata)).flatten()
        };
        let before = generation(path)?;
        if let Some(&digest) = self.known.get(&before).filter(|&&digest| digest != 0) {
            return Some(digest);
        }
        let digest = compute();
        if digest != 0 && generation(path) == Some(before) {
            self.added.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push((before, digest));
        }
        Some(digest)
    }

    /// Append the digests this link added, in one write. Best effort.
    pub fn publish(self) {
        let added = self.added.into_inner().unwrap_or_else(std::sync::PoisonError::into_inner);
        if added.is_empty() {
            return;
        }
        let mut bytes = Vec::with_capacity(added.len() * RECORD);
        for (generation, digest) in added {
            bytes.extend_from_slice(&encode(generation, digest));
        }
        let _ = append(&self.path, &bytes);
    }
}

/// `$XDG_CACHE_HOME/bald` (or `~/.cache/bald`), private to this user,
/// made if missing.
fn directory() -> Option<PathBuf> {
    let root = bald_env::get(bald_env::Var::XdgCacheHome)
        .filter(|root| !root.is_empty())
        .map(PathBuf::from)
        .or_else(|| bald_env::get(bald_env::Var::Home).map(|home| PathBuf::from(home).join(".cache")))?;
    let directory = root.join("bald");
    if std::fs::symlink_metadata(&directory).is_err() {
        std::fs::create_dir_all(&root).ok()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            let _ = std::fs::DirBuilder::new().mode(0o700).create(&directory);
        }
    }
    std::fs::metadata(&directory).ok().filter(std::fs::Metadata::is_dir).map(|_| directory)
}

fn check(words: &[u64; 8]) -> u64 {
    let mut hash = 0x9e37_79b9_7f4a_7c15_u64;
    for &word in words {
        hash = (hash ^ word).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        hash ^= hash >> 31;
    }
    hash | 1
}

fn encode(generation: Generation, digest: u64) -> [u8; RECORD] {
    let mut words = [0u64; 8];
    words[..7].copy_from_slice(&generation.words());
    words[7] = digest;
    let mut record = [0u8; RECORD];
    for (slot, word) in record.as_chunks_mut::<8>().0.iter_mut().zip(words.iter().chain([&check(&words)])) {
        *slot = word.to_le_bytes();
    }
    record
}

/// The records of a store file, in the order they were appended; any whose
/// check fails (a torn write) is left out.
fn records(bytes: &[u8]) -> Vec<(Generation, u64)> {
    let Some(body) = bytes.strip_prefix(MAGIC) else {
        return Vec::new();
    };
    body.as_chunks::<RECORD>()
        .0
        .iter()
        .filter_map(|record| {
            let mut words = [0u64; 9];
            for (word, bytes) in words.iter_mut().zip(record.as_chunks::<8>().0) {
                *word = u64::from_le_bytes(*bytes);
            }
            let (data, stored) = words.split_at(8);
            let data: [u64; 8] = data.try_into().ok()?;
            (check(&data) == stored[0]).then(|| {
                let generation: [u64; 7] = data[..7].try_into().expect("seven words");
                (Generation::from_words(generation), data[7])
            })
        })
        .collect()
}

#[cfg(unix)]
fn append(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    if std::fs::symlink_metadata(path).is_err() {
        // Made whole under another name and linked into place: a second
        // link making it at once keeps its own, and appends to that.
        replace(path, &[], false)?;
    }
    let mut file = std::fs::OpenOptions::new().append(true).mode(0o600).open(path)?;
    // One write: appends to a regular file are serialized, so the records
    // of concurrent links never interleave.
    file.write_all(bytes)
}

#[cfg(not(unix))]
fn append(_path: &Path, _bytes: &[u8]) -> std::io::Result<()> {
    Ok(())
}

/// Write `MAGIC` and `records` under a temporary name, then put it at
/// `path`: over what is there with `over`, else only where nothing is.
#[cfg(unix)]
fn replace(path: &Path, records: &[u8], over: bool) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut temporary = path.as_os_str().to_owned();
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let next = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    temporary.push(format!(".{}.{next}", std::process::id()));
    let temporary = PathBuf::from(temporary);
    let result = (|| {
        let mut file = std::fs::File::create(&temporary)?;
        file.write_all(MAGIC)?;
        file.write_all(records)?;
        if over { std::fs::rename(&temporary, path) } else { std::fs::hard_link(&temporary, path) }
    })();
    let _ = std::fs::remove_file(&temporary);
    match result {
        Err(error) if !over && error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        result => result,
    }
}

/// Rewrite the store with its last [`KEEP`] distinct records, if no other
/// link is doing so. Appends that land on the old file meanwhile are lost,
/// which costs only their hashing again.
fn compact(path: &Path, records: &[(Generation, u64)]) {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd as _;
        let Ok(file) = std::fs::File::open(path) else {
            return;
        };
        // SAFETY: a lock on a descriptor this function owns.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return;
        }
        let mut seen = rustc_hash::FxHashSet::default();
        let mut kept: Vec<&(Generation, u64)> =
            records.iter().rev().filter(|(generation, _)| seen.insert(*generation)).take(KEEP).collect();
        kept.reverse();
        let bytes: Vec<u8> = kept.into_iter().flat_map(|&(generation, digest)| encode(generation, digest)).collect();
        let _ = replace(path, &bytes, true);
    }
    #[cfg(not(unix))]
    let _ = (path, records);
}

#[cfg(test)]
mod tests;
