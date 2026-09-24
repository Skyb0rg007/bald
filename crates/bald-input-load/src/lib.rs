use std::fs::File;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use memmap2::Mmap;

use bald_input_cache_state as cache;
use bald_input_name::metadata_identity;
use bald_input_storage::LinkStorage;

pub type Remap = Box<dyn Fn(&Path) -> Option<PathBuf> + Send + Sync>;

#[cfg(target_os = "linux")]
type MappingKey = (u64, u64, u64, i64, i64, i64, i64);
#[cfg(target_os = "linux")]
type SharedMapping<'a> = std::sync::Arc<std::sync::Mutex<Option<&'a [u8]>>>;

#[cfg(target_os = "linux")]
const LOAD_SHARDS: usize = 64;

#[cfg(target_os = "linux")]
fn load_shard(key: &impl std::hash::Hash) -> usize {
    use std::hash::{BuildHasher, BuildHasherDefault};
    BuildHasherDefault::<rustc_hash::FxHasher>::default().hash_one(key) as usize % LOAD_SHARDS
}

/// Per-invocation state needed specifically while opening inputs.
pub struct InputContext<'a> {
    storage: &'a LinkStorage,
    cache: cache::CacheRecorder<'a>,
    dependencies: std::sync::Mutex<Vec<PathBuf>>,
    record_dependencies: bool,
    verbose: bool,
    remap: Option<Remap>,
    sysroot: Option<PathBuf>,
    random_mmap_input: std::sync::atomic::AtomicBool,
    cleanup_pool: std::sync::Mutex<Option<&'a rayon::ThreadPool>>,
    // Both tables are touched once per mapped input by every loading worker;
    // shard them so a debug link's thousands of large inputs do not queue on
    // one mutex.
    #[cfg(target_os = "linux")]
    mapped_inputs: [std::sync::Mutex<Vec<&'a Mmap>>; LOAD_SHARDS],
    #[cfg(target_os = "linux")]
    shared_mappings:
        [std::sync::Mutex<rustc_hash::FxHashMap<MappingKey, SharedMapping<'a>>>; LOAD_SHARDS],
    read_medium_windows_inputs: std::sync::atomic::AtomicBool,
    /// Known-length inputs up to this size are read instead of mapped.
    read_cutoff: usize,
}

impl<'a> InputContext<'a> {
    #[inline]
    pub fn new(
        storage: &'a LinkStorage,
        cache: cache::CacheRecorder<'a>,
        record_dependencies: bool,
        verbose: bool,
        remap: Option<Remap>,
    ) -> Self {
        Self {
            storage,
            cache,
            dependencies: std::sync::Mutex::new(Vec::new()),
            record_dependencies,
            verbose,
            remap,
            sysroot: None,
            random_mmap_input: std::sync::atomic::AtomicBool::new(false),
            cleanup_pool: std::sync::Mutex::new(None),
            #[cfg(target_os = "linux")]
            mapped_inputs: std::array::from_fn(|_| std::sync::Mutex::new(Vec::new())),
            #[cfg(target_os = "linux")]
            shared_mappings: std::array::from_fn(|_| {
                std::sync::Mutex::new(rustc_hash::FxHashMap::default())
            }),
            read_medium_windows_inputs: std::sync::atomic::AtomicBool::new(false),
            read_cutoff: bald_performance_policy::input::PRODUCTION.read_cutoff(None),
        }
    }

    /// Size the read-versus-map cutoff from the link's total input size.
    pub fn with_read_cutoff(mut self, total_input_bytes: Option<u64>) -> Self {
        self.read_cutoff =
            bald_performance_policy::input::PRODUCTION.read_cutoff(total_input_bytes);
        self
    }

    #[inline]
    pub fn cache_read(&self) -> cache::CacheRead<'a> {
        self.cache.read()
    }

    #[inline]
    pub fn cache_recorder(&self) -> cache::CacheRecorder<'a> {
        self.cache
    }

    pub fn storage(&self) -> &'a LinkStorage {
        self.storage
    }

    /// Configure GNU linker-script path resolution without changing direct inputs.
    pub fn with_sysroot(mut self, root: Option<&Path>) -> Self {
        self.sysroot =
            root.map(|root| std::path::absolute(root).unwrap_or_else(|_| root.to_path_buf()));
        self
    }

    /// Resolve a target-system absolute path without consulting host libraries.
    pub fn system_path(&self, path: &Path) -> PathBuf {
        match (&self.sysroot, path.strip_prefix("/")) {
            (Some(root), Ok(relative)) => root.join(relative),
            _ => path.to_path_buf(),
        }
    }

    /// Absolute INPUT/GROUP names in scripts inside the sysroot are rooted there.
    /// Explicit `=` and `$SYSROOT` names request this even in outside scripts.
    pub fn script_input_path(&self, script: &Path, input: &Path) -> PathBuf {
        let text = input.to_string_lossy();
        let forced = text
            .strip_prefix('=')
            .or_else(|| text.strip_prefix("${SYSROOT}"))
            .or_else(|| text.strip_prefix("$SYSROOT"));
        if let Some(tail) = forced {
            return self
                .sysroot
                .as_deref()
                .unwrap_or(Path::new("/"))
                .join(tail.trim_start_matches('/'));
        }
        if input.is_absolute()
            && let Some(root) = &self.sysroot
        {
            let inside = script
                .canonicalize()
                .ok()
                .zip(root.canonicalize().ok())
                .is_some_and(|(script, root)| script.starts_with(root));
            if inside {
                // Retain the configured path (including symlinks) so cache
                // dependency checks observe a changed sysroot target.
                return root.join(text.trim_start_matches('/'));
            }
        }
        input.to_path_buf()
    }

    /// Retain a completed link's executor so input cleanup can reuse its workers.
    pub fn retain_executor(&self, pool: rayon::ThreadPool) -> &'a rayon::ThreadPool {
        let pool = self.storage.retain(pool);
        *self.cleanup_pool.lock().unwrap_or_else(|p| p.into_inner()) = Some(pool);
        pool
    }

    /// Drop read-only input PTEs after reports and cache persistence finish.
    /// File contents and mappings remain intact, so any later read can refault.
    /// This avoids reclaiming every large input serially during process exit.
    pub fn discard_input_pages(&self, requested_workers: usize) {
        #[cfg(not(target_os = "linux"))]
        let _ = requested_workers;
        #[cfg(target_os = "linux")]
        {
            let mappings: Vec<&Mmap> = self
                .mapped_inputs
                .iter()
                .flat_map(|shard| shard.lock().unwrap_or_else(|p| p.into_inner()).clone())
                .collect();
            // Below this scale, extra madvise calls and worker startup can
            // cost more than the ordinary teardown they replace.
            let mapped_bytes = mappings
                .iter()
                .fold(0usize, |n, map| n.saturating_add(map.len()));
            if mapped_bytes < 256 << 20 {
                return;
            }
            // Small enough that a few large archives do not leave one
            // worker discarding their tail alone.
            const CHUNK: usize = 32 << 20;
            let chunks: Vec<_> = mappings
                .iter()
                .flat_map(|map| {
                    (0..map.len()).step_by(CHUNK).map(move |offset| {
                        (
                            map.as_ptr() as usize + offset,
                            (map.len() - offset).min(CHUNK),
                        )
                    })
                })
                .collect();
            let next = std::sync::atomic::AtomicUsize::new(0);
            let limit = if mapped_bytes < 2 << 30 { 4 } else { 16 };
            let workers = requested_workers.clamp(1, limit).min(chunks.len());
            let discard = || loop {
                let index = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some(&(address, len)) = chunks.get(index) else {
                    break;
                };
                // SAFETY: disjoint page-aligned ranges of retained read-only
                // mappings; advice preserves virtual mappings and file bytes.
                unsafe {
                    libc::madvise(address as *mut _, len, libc::MADV_DONTNEED);
                }
            };
            let pool = *self.cleanup_pool.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(pool) = pool {
                use rayon::prelude::*;
                let workers = requested_workers
                    .clamp(1, 32)
                    .min(pool.current_num_threads())
                    .min(chunks.len());
                pool.install(|| (0..workers).into_par_iter().for_each(|_| discard()));
            } else {
                std::thread::scope(|scope| {
                    for _ in 1..workers {
                        scope.spawn(discard);
                    }
                    discard();
                });
            }
        }
    }

    /// Debug-heavy PE links repeatedly scan archive contents. On Windows,
    /// staging medium inputs in owned buffers reduces mapped-page faults and
    /// address-space teardown cost; very large archives remain lazily mapped.
    pub fn read_medium_windows_inputs(&self) {
        self.read_medium_windows_inputs
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    /// Restore dependency reporting when a backend reuses a cached input ledger.
    pub fn record_cached_dependency(&self, path: &Path) {
        if self.record_dependencies {
            self.dependencies
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(path.to_path_buf());
        }
    }

    /// Every path opened by this invocation, first occurrence only.
    pub fn dependencies(&self) -> Vec<PathBuf> {
        let mut seen = rustc_hash::FxHashSet::default();
        self.dependencies
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .iter()
            .filter(|path| seen.insert((*path).clone()))
            .cloned()
            .collect()
    }

    pub fn verbose(&self) -> bool {
        self.verbose
    }

    /// Suppress speculative readahead when a giant link will consume selected
    /// archive members in output order rather than mapping order.
    pub fn set_random_mmap_input(&self, enabled: bool) {
        self.random_mmap_input
            .store(enabled, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Record both present candidates and failed probes during tool discovery.
/// Rejected tools are dependencies too: replacing one may make it compatible.
pub fn record_file_probe(context: &InputContext<'_>, path: &Path) -> Result<()> {
    // A full link may change only its compiler, leaving parsed-object records
    // unchanged. Refresh the ledger rather than retaining the old tool proof.
    cache::mark_cache_stale(context.cache_recorder());
    if path.is_file() {
        mmap_input(context, path)?;
    } else {
        cache::note_miss(context.cache_recorder(), path);
    }
    Ok(())
}

/// `mmap_input` plus the file's mtime in nanoseconds, for the warm-relink
/// cache key. The fstat is on the already-open fd (no path walk) and is
/// skipped on cache-disabled tiny-object-shaped links. Large-file-shaped
/// links deliberately use it as their one size lookup; that size is passed
/// to mmap so it never becomes a second statx.
pub fn mmap_input_meta<'link>(
    context: &InputContext<'link>,
    path: &Path,
) -> Result<(&'link [u8], u64)> {
    mmap_input_meta_mode(context, path, false)
}

/// Like `mmap_input_meta`, with an expected size (a thin archive member's
/// header size) that sizes the stat-free optimistic read. The file's own
/// size still decides: a larger file falls back to the ordinary path.
pub fn mmap_input_meta_hinted<'link>(
    context: &InputContext<'link>,
    path: &Path,
    size_hint: usize,
) -> Result<(&'link [u8], u64)> {
    mmap_input_meta_impl(context, path, false, Some(size_hint))
}

pub fn mmap_input_meta_mode<'link>(
    context: &InputContext<'link>,
    path: &Path,
    prefer_known_len: bool,
) -> Result<(&'link [u8], u64)> {
    mmap_input_meta_impl(context, path, prefer_known_len, None)
}

fn mmap_input_meta_impl<'link>(
    context: &InputContext<'link>,
    path: &Path,
    prefer_known_len: bool,
    size_hint: Option<usize>,
) -> Result<(&'link [u8], u64)> {
    let path = &*remapped(context, path);
    let file = File::open(bald_chroot::resolve(path))
        .with_context(|| format!("cannot open {}", path.display()))?;
    // Cache-enabled links already need metadata for the identity ledger. A
    // large-file-shaped cold link may request it too: one fstat then chooses
    // exact-read vs mmap, and the known mmap length suppresses memmap2's own
    // fstat. Tiny-object links leave this unset and keep the stat-free probe.
    let meta = (context.cache_recorder().is_enabled() || prefer_known_len)
        .then(|| file.metadata().ok())
        .flatten();
    let mtime_ns = if context.cache_recorder().is_enabled() {
        meta.as_ref()
            .map(|metadata| metadata_identity(metadata).mtime_ns)
            .unwrap_or(0)
    } else {
        0
    };
    let known_len = meta.as_ref().and_then(|m| usize::try_from(m.len()).ok());
    let (data, content_hash) =
        mmap_opened_hinted(context, path, &file, known_len, meta.as_ref(), size_hint)?;
    // Null-link ledger: every file the link consumes, with the identity the
    // next invocation will re-check (see cache::try_null_link).
    cache::note_input(
        context.cache_recorder(),
        &path.to_string_lossy(),
        data,
        mtime_ns,
        content_hash,
    );
    Ok((data, mtime_ns))
}

/// `--remap-inputs`: a rule set that rewrites an input path just before it is
/// opened. The result is still a logical path: `--chroot` rebases it only at
/// the open, so dependency records and diagnostics keep the logical name.
fn remapped<'a>(context: &InputContext<'_>, path: &'a Path) -> std::borrow::Cow<'a, Path> {
    match context.remap.as_ref().and_then(|remap| remap(path)) {
        Some(to) => {
            if context.verbose {
                eprintln!("bald: remapping {} to {}", path.display(), to.display());
            }
            std::borrow::Cow::Owned(to)
        }
        None => std::borrow::Cow::Borrowed(path),
    }
}

pub fn mmap_input<'link>(context: &InputContext<'link>, path: &Path) -> Result<&'link [u8]> {
    if context.cache_recorder().is_enabled() {
        return mmap_input_meta(context, path).map(|(data, _)| data);
    }
    let path = &*remapped(context, path);
    let file = File::open(bald_chroot::resolve(path))
        .with_context(|| format!("cannot open {}", path.display()))?;
    mmap_opened(context, path, &file, None, None)
}

fn mmap_opened<'link>(
    context: &InputContext<'link>,
    path: &Path,
    file: &File,
    known_len: Option<usize>,
    metadata: Option<&std::fs::Metadata>,
) -> Result<&'link [u8]> {
    mmap_opened_hinted(context, path, file, known_len, metadata, None).map(|(data, _)| data)
}

/// A big-endian 64-bit object read into the link's own buffer — the latest
/// allocation of this thread's arena — is transcoded right there, sparing
/// the copy of the whole file `bald_input_elf32` otherwise makes; a ppc64
/// object grows into the block's free tail when it has the room. The
/// null-link ledger re-verifies an input by hashing the file, so when it is
/// recording, it is handed the hash of the bytes as they were read.
fn transcode_staged<'link>(
    context: &InputContext<'link>,
    arena: &mut bald_input_storage::LinkArena<'_, 'link>,
    buf: &'link mut [u8],
) -> (&'link [u8], Option<u64>) {
    let Some(job) = bald_input_be64::InPlace::new(buf) else {
        return (buf, None);
    };
    let hash = context
        .cache_recorder()
        .is_enabled()
        .then(|| bald_input_fingerprint::probe_hash(buf));
    let len = buf.len();
    if job.room() == 0 {
        job.apply(buf, len);
        return (buf, hash);
    }
    match arena.grow_last(buf, len + job.room()) {
        Ok(buf) => {
            let used = job.apply(buf, len);
            (arena.shrink_last(buf, used, used), hash)
        }
        Err(buf) => (buf, None),
    }
}

fn mmap_opened_hinted<'link>(
    context: &InputContext<'link>,
    path: &Path,
    file: &File,
    known_len: Option<usize>,
    _metadata: Option<&std::fs::Metadata>,
    size_hint: Option<usize>,
) -> Result<(&'link [u8], Option<u64>)> {
    if context.record_dependencies {
        context
            .dependencies
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(path.to_path_buf());
    }
    if context.verbose {
        eprintln!("bald: attempt to open {} succeeded", path.display());
    }
    #[cfg(windows)]
    if context
        .read_medium_windows_inputs
        .load(std::sync::atomic::Ordering::Relaxed)
    {
        use std::io::Read;
        let len = known_len.or_else(|| {
            file.metadata()
                .ok()
                .and_then(|meta| usize::try_from(meta.len()).ok())
        });
        if let Some(len) = len.filter(|len| (8 * 1024 * 1024..=512 * 1024 * 1024).contains(len)) {
            let mut bytes = Vec::with_capacity(len);
            let mut reader = file;
            reader
                .read_to_end(&mut bytes)
                .with_context(|| format!("cannot read {}", path.display()))?;
            anyhow::ensure!(bytes.len() == len, "input changed size while being read");
            return Ok((context.storage().retain(bytes), None));
        }
    }
    // Small files are read into the arena instead of mmapped. mmap takes the
    // process-wide mmap_lock, while a plain read measured over twice as fast
    // on 2,000 small objects and also avoids later page faults. A known size
    // permits a larger read because no failed probe has to be abandoned.
    let staged = match known_len {
        // Passing a known length to MmapOptions below suppresses its fstat;
        // below the cutoff it also turns the old probe+EOF read into one
        // exact read.
        Some(len) if len <= context.read_cutoff => context.storage().with_arena(|arena| {
            let buf = arena.alloc(len);
            let n = read_full(file, buf)?;
            if n != len {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "input changed size while being read",
                ));
            }
            let buf = arena.shrink_last(buf, n, n);
            Ok(Some(transcode_staged(context, arena, buf)))
        }),
        Some(_) => Ok(None),
        // Tiny-object-shaped links avoid a stat entirely. A failed optimistic
        // read is abandoned: rewinding it would have to zero the bytes pread
        // just dirtied before the arena can safely reuse them.
        None => context.storage().with_arena(|arena| {
            let policy = bald_performance_policy::input::PRODUCTION;
            let probe = size_hint
                .filter(|&hint| hint <= context.read_cutoff)
                .map_or(policy.optimistic_read_bytes(), |hint| {
                    hint.max(policy.optimistic_read_bytes())
                });
            let buf = arena.alloc(probe + 1);
            let n = read_full(file, buf)?;
            if n <= probe {
                let buf = arena.shrink_last(buf, n, n);
                return Ok(Some(transcode_staged(context, arena, buf)));
            }
            Ok(None)
        }),
    };
    match staged {
        Ok(Some(staged)) => return Ok(staged),
        Ok(None) => {}
        Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
    }
    #[cfg(target_os = "linux")]
    let discovered = if _metadata.is_none() {
        file.metadata().ok()
    } else {
        None
    };
    #[cfg(target_os = "linux")]
    let metadata = _metadata.or(discovered.as_ref());
    #[cfg(target_os = "linux")]
    let known_len = known_len.or_else(|| metadata.and_then(|m| usize::try_from(m.len()).ok()));
    #[cfg(target_os = "linux")]
    if let Some(meta) = metadata.filter(|meta| meta.is_file() && meta.len() >= 64 << 10) {
        // Repeated archives still get separate logical input occurrences.
        // Share only their immutable bytes within this invocation, using the
        // opened handle's identity and generation rather than its path. Keep
        // independent files concurrent; only openings of the same file wait.
        use std::os::unix::fs::MetadataExt;
        let key = (
            meta.dev(),
            meta.ino(),
            meta.len(),
            meta.mtime(),
            meta.mtime_nsec(),
            meta.ctime(),
            meta.ctime_nsec(),
        );
        let slot = context.shared_mappings[load_shard(&key)]
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entry(key)
            .or_default()
            .clone();
        let mut mapped = slot.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(bytes) = *mapped {
            return Ok((bytes, None));
        }
        let bytes = map_large(context, path, file, known_len)?;
        *mapped = Some(bytes);
        return Ok((bytes, None));
    }
    map_large(context, path, file, known_len).map(|bytes| (bytes, None))
}

fn map_large<'link>(
    context: &InputContext<'link>,
    path: &Path,
    file: &File,
    known_len: Option<usize>,
) -> Result<&'link [u8]> {
    // Opening inputs does not scale, and it is worth knowing by how much:
    // instrumented on the mold self-link (715 inputs), the SUMMED per-input
    // work is 36.99 ms at one thread, 52.00 at four and 117.46 at sixteen —
    // the same work costs 3.18x more CPU when sixteen workers do it. Each
    // `mmap` takes the process's mmap_lock in WRITE mode, which blocks every
    // other worker's page faults. That is the effect `pool::build_sized`
    // is sizing around.
    //
    // Serialising the syscall was tried: a global mutex here cuts the summed
    // work (77.29 -> 67.17 ms) and even the expand phase's own wall clock
    // (6.13 -> 5.17 ms), but LOSES on the full link — paired A/B, n=21,
    // median ratio 1.111 on W6 and 1.004 on W10, with a 3-input control at
    // 0.999. Serialising 715 syscalls puts ~1.4 ms on the critical path to
    // remove contention the pool was already overlapping. A bounded gate was
    // then tested too — round-robin over N mutexes so N
    // threads may enter `mmap` at once, swept N = 1, 2, 4, 8 against
    // ungated, n=13 paired. Ungated wins or ties everywhere: on W6
    // 1.000 against 1.671 / 1.443 / 1.755 / 1.066, on W10 1.000 against
    // 1.155 / 0.992 / 1.049 / 1.056. The best gated result is 0.992, inside
    // the noise. The contention is real but the pool already overlaps it;
    // every way of throttling the syscall costs the critical path more than
    // it recovers.
    // SAFETY: standard mmap caveat — the mapping is UB if the file is
    // concurrently truncated. Every linker accepts this.
    let mmap = match known_len {
        Some(len) => unsafe { memmap2::MmapOptions::new().len(len).map(file) },
        None => unsafe { Mmap::map(file) },
    }
    .with_context(|| format!("cannot mmap {}", path.display()))?;
    #[cfg(target_os = "linux")]
    if context
        .random_mmap_input
        .load(std::sync::atomic::Ordering::Relaxed)
    {
        unsafe {
            libc::madvise(
                mmap.as_ptr() as *mut libc::c_void,
                mmap.len(),
                libc::MADV_RANDOM,
            );
        }
    }
    // Explicit WILLNEED/POPULATE advice was measured slower: each per-file
    // call takes mmap_lock while the other workers are mapping and faulting.
    // Demand paging plus the kernel's normal readahead wins here.
    let mmap = context.storage().retain(mmap);
    #[cfg(target_os = "linux")]
    if mmap.len() >= 64 << 10 {
        context.mapped_inputs[load_shard(&(mmap.as_ptr() as usize))]
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(mmap);
    }
    Ok(mmap)
}

/// Read from the start of `file` via pread until `buf` is full or EOF,
/// returning the byte count. Tolerates short reads.
fn read_full(file: &File, buf: &mut [u8]) -> std::io::Result<usize> {
    read_at_full(file, buf, 0)
}

/// pread into `buf` starting at file offset `off` until full or EOF,
/// returning the byte count. Tolerates short reads.
fn read_at_full(file: &File, buf: &mut [u8], off: u64) -> std::io::Result<usize> {
    let mut done = 0usize;
    while done < buf.len() {
        #[cfg(unix)]
        let n = {
            use std::os::unix::fs::FileExt;
            file.read_at(&mut buf[done..], off + done as u64)?
        };
        #[cfg(windows)]
        let n = {
            use std::os::windows::fs::FileExt;
            file.seek_read(&mut buf[done..], off + done as u64)?
        };
        if n == 0 {
            break;
        }
        done += n;
    }
    Ok(done)
}

#[cfg(all(test, target_os = "linux", target_pointer_width = "64"))]
mod tests {
    use super::*;
    use std::os::fd::FromRawFd;
    use std::os::unix::fs::FileExt;

    #[test]
    fn size_hints_never_change_the_bytes_read() {
        let dir = tempfile::tempdir().unwrap();
        let storage = LinkStorage::new();
        let context = InputContext::new(
            &storage,
            cache::CacheHandles::new(None).recorder(),
            false,
            false,
            None,
        );
        for len in [0usize, 100, 4096, 70_000, 300_000] {
            let path = dir.path().join(format!("f{len}"));
            let bytes: Vec<u8> = (0..len).map(|i| (i * 7 + len) as u8).collect();
            std::fs::write(&path, &bytes).unwrap();
            for hint in [0, len / 2, len, len + 1, 2 * len + 10, 200_000] {
                let (data, _) = mmap_input_meta_hinted(&context, &path, hint).unwrap();
                assert_eq!(data, bytes.as_slice(), "len {len} hint {hint}");
            }
        }
    }

    #[test]
    fn repeated_large_inputs_share_bytes_but_preserve_occurrences_and_identity() {
        fn input() -> File {
            let fd = unsafe { libc::memfd_create(c"bald-shared-test".as_ptr(), libc::MFD_CLOEXEC) };
            assert!(fd >= 0);
            let file = unsafe { File::from_raw_fd(fd) };
            file.set_len(1 << 20).unwrap();
            file.write_all_at(b"input", 0).unwrap();
            file
        }
        let file = input();
        let meta = file.metadata().unwrap();
        let storage = LinkStorage::new();
        let context = InputContext::new(
            &storage,
            cache::CacheHandles::new(None).recorder(),
            true,
            false,
            None,
        );
        let pointers = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..16)
                .map(|_| {
                    scope.spawn(|| {
                        let data = mmap_opened(
                            &context,
                            Path::new("first"),
                            &file,
                            Some(1 << 20),
                            Some(&meta),
                        )
                        .unwrap();
                        assert_eq!(&data[..5], b"input");
                        data.as_ptr() as usize
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert!(pointers.iter().all(|p| *p == pointers[0]));
        let alias = file.try_clone().unwrap();
        let data = mmap_opened(
            &context,
            Path::new("alias"),
            &alias,
            Some(1 << 20),
            Some(&alias.metadata().unwrap()),
        )
        .unwrap();
        assert_eq!(data.as_ptr() as usize, pointers[0]);
        let unknown_length = mmap_opened(&context, Path::new("alias"), &alias, None, None).unwrap();
        assert_eq!(unknown_length.as_ptr(), data.as_ptr());
        assert_eq!(
            context
                .mapped_inputs
                .iter()
                .map(|m| m.lock().unwrap().len())
                .sum::<usize>(),
            1
        );
        assert_eq!(
            context.dependencies(),
            [PathBuf::from("first"), PathBuf::from("alias")]
        );
        let other = input();
        let distinct = mmap_opened(
            &context,
            Path::new("first"),
            &other,
            Some(1 << 20),
            Some(&other.metadata().unwrap()),
        )
        .unwrap();
        assert_ne!(distinct.as_ptr(), data.as_ptr());
        file.set_len(2 << 20).unwrap();
        let grown = mmap_opened(
            &context,
            Path::new("first"),
            &file,
            Some(2 << 20),
            Some(&file.metadata().unwrap()),
        )
        .unwrap();
        assert_eq!(grown.len(), 2 << 20);
        assert_ne!(grown.as_ptr(), data.as_ptr());
        assert_eq!(
            context
                .mapped_inputs
                .iter()
                .map(|m| m.lock().unwrap().len())
                .sum::<usize>(),
            3
        );
    }

    #[test]
    fn discarding_input_ptes_preserves_mappings_and_file_bytes() {
        // Sparse memfd exercises multiple work chunks and an incomplete tail
        // without allocating gigabytes of physical memory or filesystem space.
        let fd = unsafe { libc::memfd_create(c"bald-discard-test".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(fd >= 0);
        let file = unsafe { File::from_raw_fd(fd) };
        for len in [(256u64 << 20) + 1, (2u64 << 30) + 1] {
            file.set_len(len).unwrap();
            let positions = [0, (128 << 20) - 1, 128 << 20, len - 1];
            for (i, &offset) in positions.iter().enumerate() {
                file.write_all_at(&[i as u8 + 17], offset).unwrap();
            }
            let map = unsafe { Mmap::map(&file) }.unwrap();
            let storage = LinkStorage::new();
            let context = InputContext::new(
                &storage,
                cache::CacheHandles::new(None).recorder(),
                false,
                false,
                None,
            );
            context.mapped_inputs[0].lock().unwrap().push(&map);
            for workers in [1, 4, 16] {
                for (i, &offset) in positions.iter().enumerate() {
                    assert_eq!(map[offset as usize], i as u8 + 17);
                }
                context.discard_input_pages(workers);
                for (i, &offset) in positions.iter().enumerate() {
                    assert_eq!(map[offset as usize], i as u8 + 17);
                    let mut byte = [0];
                    file.read_exact_at(&mut byte, offset).unwrap();
                    assert_eq!(byte[0], i as u8 + 17);
                }
            }
            context.retain_executor(
                rayon::ThreadPoolBuilder::new()
                    .num_threads(2)
                    .build()
                    .unwrap(),
            );
            context.discard_input_pages(16);
            for (i, &offset) in positions.iter().enumerate() {
                assert_eq!(map[offset as usize], i as u8 + 17);
            }
        }
    }
}
