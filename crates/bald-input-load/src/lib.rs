use anyhow::Result;
use bald_elf_types::Arch;
use bald_error::implementation::io_context_message as io_msg;
use bald_input_cache_state as cache;
#[cfg(windows)]
use bald_input_io::chunks::{READ_CHUNK, read_in_chunks};
use bald_input_io::locks::LockIgnoringPoison;
use bald_input_io::read_full;
use bald_input_name::{NoteTime, changed_recently, note_time};
use bald_input_storage::LinkStorage;
#[cfg(target_os = "linux")]
use bald_memory_advice::pages::input_discard_chunks;
use memmap2::Mmap;
#[cfg(target_os = "linux")]
use rustc_hash::FxHashMap;
use std::borrow::Cow;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
pub type Remap<'a> = Box<dyn Fn(&Path) -> Option<PathBuf> + Send + Sync + 'a>;
#[cfg(target_os = "linux")]
type MappingKey = (u64, u64, u64, i64, i64, i64, i64);
#[cfg(target_os = "linux")]
type SharedMapping<'a> = std::sync::Arc<Mutex<Option<&'a [u8]>>>;
#[cfg(target_os = "linux")]
const LOAD_SHARDS: usize = 64;
#[cfg(target_os = "linux")]
fn load_shard(key: &impl std::hash::Hash) -> usize {
    use std::hash::{BuildHasher, BuildHasherDefault};
    BuildHasherDefault::<rustc_hash::FxHasher>::default().hash_one(key) as usize % LOAD_SHARDS
}
/// Per-invocation state needed specifically while opening inputs.
pub struct InputContext<'a> {
    lld: bool,
    cache_paths: Option<Box<bald_cache_path_policy::CachePaths>>,
    script_pages: Option<Box<(Option<u64>, Option<u64>)>>,
    script_memory: Option<Box<bald_script_types::memory::Order>>,
    pub script_format: bald_script_targets::InputFormatPolicy,
    literal_input_mode: Option<Box<bald_args_common::NamedFilePosition>>,
    storage: &'a LinkStorage,
    cache: cache::CacheRecorder<'a>,
    dependencies: bald_input_cache_notes::dependencies::Ledger,
    record_dependencies: bool,
    /// Script search paths in source order, also used for DT_NEEDED entries.
    search_dirs: Mutex<Vec<(u32, usize, PathBuf)>>,
    native_sources: bald_input_cache_notes::native_paths::Registry,
    verbose: bool,
    remap: Option<Remap<'a>>,
    sysroot: Option<PathBuf>,
    default_library_target: Option<Option<Arch>>,
    /// `--chroot`: where this link finds absolute paths (see `bald_chroot`).
    chroot: Option<PathBuf>,
    /// The existing output file, which no input named by path may be.
    output: Option<bald_special_output::OutputFile>,
    cleanup_pool: Mutex<Option<&'a rayon::ThreadPool>>,
    // Shard mapped-input tables to avoid a mutex queue among loading workers.
    #[cfg(target_os = "linux")]
    mapped_inputs: [Mutex<Vec<&'a Mmap>>; LOAD_SHARDS],
    #[cfg(target_os = "linux")]
    has_mapped_inputs: AtomicBool,
    #[cfg(target_os = "linux")]
    shared_mappings: [Mutex<FxHashMap<MappingKey, SharedMapping<'a>>>; LOAD_SHARDS],
    read_medium_windows_inputs: AtomicBool,
    /// Known-length inputs up to this size are read instead of mapped.
    read_cutoff: usize,
    racy_hash_limit: AtomicUsize,
    /// Best-effort jobs are discarded on failure before input storage drops.
    deferred: Mutex<Vec<(bool, DeferredJob<'a>)>>,
}
type DeferredJob<'a> = Box<dyn FnOnce(&InputContext<'a>) + Send + 'a>;
impl<'a> InputContext<'a> {
    #[inline]
    pub fn new(
        storage: &'a LinkStorage,
        cache: cache::CacheRecorder<'a>,
        record_dependencies: bool,
        verbose: bool,
        remap: Option<Remap<'a>>,
    ) -> Self {
        Self {
            lld: false,
            cache_paths: None,
            script_pages: None,
            script_memory: None,
            script_format: bald_script_targets::InputFormatPolicy::default(),
            literal_input_mode: None,
            storage,
            cache,
            dependencies: bald_input_cache_notes::dependencies::Ledger::new(record_dependencies),
            record_dependencies,
            search_dirs: Mutex::new(Vec::new()),
            native_sources: bald_input_cache_notes::native_paths::Registry::default(),
            verbose,
            remap,
            sysroot: None,
            default_library_target: None,
            chroot: None,
            output: None,
            cleanup_pool: Mutex::new(None),
            #[cfg(target_os = "linux")]
            mapped_inputs: std::array::from_fn(|_| Mutex::new(Vec::new())),
            #[cfg(target_os = "linux")]
            has_mapped_inputs: AtomicBool::new(false),
            #[cfg(target_os = "linux")]
            shared_mappings: std::array::from_fn(|_| Mutex::new(FxHashMap::default())),
            read_medium_windows_inputs: AtomicBool::new(false),
            read_cutoff: bald_performance_policy::input::PRODUCTION.read_cutoff(None, None),
            racy_hash_limit: AtomicUsize::new(usize::MAX),
            deferred: Mutex::new(Vec::new()),
        }
    }
    pub fn with_cache_paths(mut self, paths: Option<bald_cache_path_policy::CachePaths>) -> Self {
        self.cache_paths = paths.map(Box::new);
        self
    }
    pub fn native_sources(&self) -> &bald_input_cache_notes::native_paths::Registry {
        &self.native_sources
    }
    pub fn note_search_dirs(&self, rank: u32, position: usize, dirs: &[PathBuf]) {
        if dirs.is_empty() {
            return;
        }
        let mut noted = self.search_dirs.lock_ignoring_poison();
        noted.extend(dirs.iter().map(|dir| (rank, position, dir.clone())));
    }
    pub fn forget_search_dirs(&self, position: usize) {
        let mut noted = self.search_dirs.lock_ignoring_poison();
        noted.retain(|(_, p, _)| *p != position);
    }
    pub fn search_dirs(&self) -> Vec<PathBuf> {
        let dirs = self.script_search_dirs();
        dirs.into_iter().map(|(_, dir)| dir).collect()
    }
    pub fn script_search_dirs(&self) -> Vec<(usize, PathBuf)> {
        let mut noted = self.search_dirs.lock_ignoring_poison().clone();
        noted.sort_by_key(|&(rank, position, _)| (position, rank));
        noted
            .into_iter()
            .map(|(_, position, dir)| (position, dir))
            .collect()
    }
    /// Run `job` once the link has completed and its waiter was released,
    /// after the relink cache is persisted. Jobs are best-effort: one that
    /// never runs (a failed link, an early exit) must lose nothing but speed.
    pub fn defer(&self, job: impl FnOnce(&InputContext<'a>) + Send + 'a) {
        self.deferred
            .lock_ignoring_poison()
            .push((false, Box::new(job)));
    }
    /// Deferred proofs that need the original input ledger before persistence.
    pub fn defer_before_cache(&self, job: impl FnOnce(&InputContext<'a>) + Send + 'a) {
        self.deferred
            .lock_ignoring_poison()
            .push((true, Box::new(job)));
    }
    pub fn run_before_cache(&self) {
        let jobs: Vec<_> = self
            .deferred
            .lock_ignoring_poison()
            .extract_if(.., |(before, _)| *before)
            .collect();
        for (_, job) in jobs {
            job(self);
        }
    }
    /// Run every job [`InputContext::defer`] queued, in order.
    pub fn run_deferred(&self) {
        let jobs = std::mem::take(&mut *self.deferred.lock_ignoring_poison());
        for (_, job) in jobs {
            job(self);
        }
    }
    /// Size the read-versus-map cutoff from the link's total input size and
    /// worker-pool width.
    pub fn with_read_cutoff(
        mut self,
        total_input_bytes: Option<u64>,
        workers: Option<usize>,
    ) -> Self {
        self.read_cutoff =
            bald_performance_policy::input::PRODUCTION.read_cutoff(total_input_bytes, workers);
        self
    }
    /// Avoid computing racy digests above a consumer's inspection budget.
    /// The consumer must reject these inputs before using content proofs;
    /// their ledger stamps and parse keys remain explicitly untrusted.
    pub fn set_racy_hash_limit(&self, bytes: u64) {
        self.racy_hash_limit.store(
            usize::try_from(bytes).unwrap_or(usize::MAX),
            Ordering::Relaxed,
        );
    }
    #[inline]
    pub fn cache_read(&self) -> cache::CacheRead<'a> {
        self.cache.read()
    }
    #[inline]
    pub fn cache_recorder(&self) -> cache::CacheRecorder<'a> {
        self.cache
    }

    pub fn with_lld(mut self, lld: bool) -> Self {
        self.lld = lld;
        self
    }
    pub fn with_script_pages(mut self, pages: (Option<u64>, Option<u64>)) -> Self {
        self.script_pages = (pages != (None, None)).then(|| Box::new(pages));
        self
    }
    pub fn script_pages(&self) -> (Option<u64>, Option<u64>) {
        self.script_pages.as_deref().map_or((None, None), |p| *p)
    }
    pub fn with_script_memory(mut self, memory: Option<bald_script_types::memory::Order>) -> Self {
        self.script_memory = memory.map(Box::new);
        self
    }
    pub fn script_memory(&self) -> Option<&bald_script_types::memory::Order> {
        self.script_memory.as_deref()
    }
    pub fn lld(&self) -> bool {
        self.lld
    }
    pub fn with_literal_input_mode(
        mut self,
        mode: Option<bald_args_common::NamedFilePosition>,
    ) -> Self {
        self.literal_input_mode = mode
            .filter(|mode| {
                mode.as_needed || mode.whole_archive || mode.lazy || mode.binary || mode.link_static
            })
            .map(Box::new);
        self
    }
    pub fn literal_input_mode(&self) -> Option<bald_args_common::NamedFilePosition> {
        self.literal_input_mode.as_deref().copied()
    }
    pub fn storage(&self) -> &'a LinkStorage {
        self.storage
    }

    /// Configure GNU linker-script path resolution without changing direct inputs.
    pub fn with_sysroot(mut self, root: Option<&Path>) -> Self {
        self.sysroot = root
            .filter(|root| !root.as_os_str().is_empty())
            .map(Path::to_path_buf);
        self
    }
    /// GNU defaults are chosen after the existing library-target probe.
    pub fn with_default_library_dirs(mut self, enabled: bool, emulation: Option<Arch>) -> Self {
        self.default_library_target = enabled.then_some(emulation);
        self
    }
    pub fn default_library_dirs(&self, inferred: Option<Arch>) -> Vec<PathBuf> {
        let Some(emulation) = self.default_library_target else {
            return Vec::new();
        };
        let arch = emulation
            .or(inferred)
            .unwrap_or_else(bald_args_gnu_defaults::host);
        bald_args_gnu_defaults::search_paths(arch, "")
            .into_iter()
            .map(|dir| match &self.sysroot {
                Some(root) => root.join(dir.trim_start_matches('/')),
                None => PathBuf::from(dir),
            })
            .collect()
    }

    /// Look up this link's absolute paths under `root` (`--chroot`).
    pub fn with_chroot(mut self, root: Option<&Path>) -> Self {
        self.chroot = root.map(Path::to_path_buf);
        self
    }

    /// Refuse a script's input that is `output`, the existing output file.
    pub fn with_output(mut self, output: Option<bald_special_output::OutputFile>) -> Self {
        self.output = output;
        self
    }

    /// Fail if the script input `name`, found at `path`, is the output file.
    pub fn check_not_output(&self, name: &str, path: &Path) -> Result<()> {
        match &self.output {
            Some(output) if output.is(&self.resolve(path)) => {
                Err(bald_special_output::OutputFile::error(name))
            }
            _ => Ok(()),
        }
    }

    /// Where the filesystem finds the logical `path` (see `bald_chroot`).
    #[inline]
    pub fn resolve<'p>(&self, path: &'p Path) -> std::borrow::Cow<'p, Path> {
        bald_chroot::resolve(self.chroot.as_deref(), path)
    }

    /// Absolute INPUT/GROUP names in scripts inside the sysroot are rooted there.
    /// Explicit `=` and `$SYSROOT` names request this even in outside scripts.
    pub fn script_input_path(&self, script: &Path, input: &Path) -> PathBuf {
        bald_script_text::sysroot_input_path(
            self.sysroot.as_deref(),
            self.chroot.as_deref(),
            script,
            input,
        )
    }

    /// Retain a completed link's executor so input cleanup can reuse its workers.
    pub fn retain_executor(&self, pool: rayon::ThreadPool) -> &'a rayon::ThreadPool {
        let pool = self.storage.retain(pool);
        *self.cleanup_pool.lock_ignoring_poison() = Some(pool);
        pool
    }

    /// Reuse Darwin's link workers without starting a global teardown pool.
    pub fn mac_cleanup_executor(&self) -> Option<&'a rayon::ThreadPool> {
        #[cfg(target_os = "macos")]
        {
            *self.cleanup_pool.lock_ignoring_poison()
        }
        #[cfg(not(target_os = "macos"))]
        {
            None
        }
    }

    /// The mapped inputs as page-discard ranges, or nothing when they are too
    /// small for parallel discard to beat ordinary teardown.
    #[cfg(target_os = "linux")]
    fn input_page_chunks(&self) -> (Vec<(usize, usize)>, usize) {
        if !self.has_mapped_inputs.load(Ordering::Acquire) {
            return (Vec::new(), 0);
        }
        let mappings: Vec<&Mmap> = self
            .mapped_inputs
            .iter()
            .flat_map(|shard| shard.lock_ignoring_poison().clone())
            .collect();
        // Below this scale, extra madvise calls and worker startup can
        // cost more than the ordinary teardown they replace.
        let mapped_bytes = mappings
            .iter()
            .fold(0usize, |n, map| n.saturating_add(map.len()));
        if mapped_bytes < 256 << 20 {
            return (Vec::new(), mapped_bytes);
        }
        // A file's partial last page belongs to its mapping too. Combine
        // adjacent owned mappings before advising them, so the kernel can
        // batch page-table teardown and TLB invalidation across input files.
        // Thousands of separate calls slowed compact-host no-fork exits.
        // SAFETY: sysconf reads a scalar process property without pointers.
        let page = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap_or(0);
        let ranges = mappings
            .iter()
            .map(|map| (map.as_ptr() as usize, map.len()))
            .collect();
        let chunks = input_discard_chunks(ranges, page);
        (chunks, mapped_bytes)
    }

    /// Read-only input ranges for a one-shot process to discard in its exit
    /// pass, together with its arenas, instead of in a pass of their own.
    /// Callers must not read inputs after that exit pass begins.
    #[cfg(target_os = "linux")]
    pub fn exit_input_chunks(&self) -> Vec<(usize, usize)> {
        self.input_page_chunks().0
    }

    /// Drop read-only input PTEs after reports and cache persistence finish.
    /// File contents and mappings remain intact, so any later read can refault.
    /// This avoids reclaiming every large input serially during process exit.
    pub fn discard_input_pages(&self, requested_workers: usize) {
        #[cfg(not(target_os = "linux"))]
        let _ = requested_workers;
        #[cfg(target_os = "linux")]
        {
            let (chunks, mapped_bytes) = self.input_page_chunks();
            if chunks.is_empty() {
                return;
            }
            let next = std::sync::atomic::AtomicUsize::new(0);
            let limit = if mapped_bytes < 2 << 30 { 4 } else { 16 };
            let workers = requested_workers.clamp(1, limit).min(chunks.len());
            let discard = || loop {
                let index = next.fetch_add(1, Ordering::Relaxed);
                let Some(&(address, len)) = chunks.get(index) else {
                    break;
                };
                // SAFETY: disjoint page-aligned ranges of retained read-only
                // mappings; advice preserves virtual mappings and file bytes.
                unsafe {
                    libc::madvise(address as *mut _, len, libc::MADV_DONTNEED);
                }
            };
            let pool = *self.cleanup_pool.lock_ignoring_poison();
            if let Some(pool) = pool {
                use rayon::prelude::*;
                let workers = requested_workers
                    .clamp(1, 32)
                    .min(pool.current_num_threads())
                    .min(chunks.len());
                pool.install(|| (0..workers).into_par_iter().for_each(|_| discard()));
            } else {
                bald_execution::threads::scope(|scope| {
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
            .store(true, Ordering::Relaxed);
    }

    /// Record every file the cached link read as a dependency of this one:
    /// a null link or patch opens none of them, yet depends on them all.
    pub fn record_cached_dependencies(&self) {
        if let Some(loaded) = self.cache_read().loaded() {
            self.record_dependency_notes(loaded.notes, loaded.notes_off);
        }
    }
    pub fn record_dependency_notes(&self, data: &[u8], at: usize) {
        self.dependencies.restore(data, at);
    }

    /// Drop `paths` from the dependencies: files a plugin generated during
    /// the link (GCC's `ltrans` objects), which no build provides and which
    /// are gone once it ends. GNU ld leaves them out too.
    pub fn forget_dependencies(&self, paths: &[PathBuf]) {
        if self.record_dependencies && !paths.is_empty() {
            self.dependencies.forget(paths);
        }
    }

    /// Start an ordered batch; a parallel input's index orders its expansions.
    pub fn begin_dependency_batch(&self) -> usize {
        self.dependencies.begin_batch()
    }

    #[inline]
    pub fn note_dependency_order(&self, path: &Path, group: (usize, usize)) {
        if self.record_dependencies {
            let mapped = self.remap.as_ref().and_then(|remap| remap(path));
            self.dependencies
                .note(mapped.as_deref().unwrap_or(path), group);
        }
    }

    /// Resolve an archive's native parent without opening it or chaining rules.
    pub fn remap_path<'p>(&self, path: &'p Path) -> Cow<'p, Path> {
        self.remap
            .as_ref()
            .and_then(|remap| remap(path))
            .map_or(Cow::Borrowed(path), Cow::Owned)
    }

    /// Every opened path once, in input order followed by other discovered paths.
    pub fn dependencies(&self) -> Vec<PathBuf> {
        self.dependencies.snapshot()
    }

    pub fn verbose(&self) -> bool {
        self.verbose
    }
}

/// Parse-cache identity, including whether timestamps can prove the read.
#[derive(Clone, Copy)]
pub struct InputTime {
    pub time: NoteTime,
    pub racy: bool,
}

/// Load bytes and cache timestamps, reusing fd metadata for mmap sizing.
pub fn mmap_input_meta<'link>(
    context: &InputContext<'link>,
    path: &Path,
) -> Result<(&'link [u8], InputTime)> {
    mmap_input_meta_impl::<true>(context, path, false, None, false)
}

/// `named`: the command line names `path`, which must not be the existing
/// output file (see `bald_special_output::OutputFile`).
pub fn mmap_input_meta_mode<'link>(
    context: &InputContext<'link>,
    path: &Path,
    prefer_known_len: bool,
    named: bool,
) -> Result<(&'link [u8], InputTime)> {
    mmap_input_meta_impl::<true>(context, path, prefer_known_len, None, named)
}

/// LLVM rewrites archive inputs, but not the external members they own.
/// Keep native paths, mmap sizing and the ordinary cache ledger in both modes.
pub fn mmap_archive_member<'link>(
    context: &InputContext<'link>,
    path: &Path,
    size: Option<usize>,
) -> Result<(&'link [u8], InputTime)> {
    if context.lld() {
        mmap_input_meta_impl::<false>(context, path, false, size, false)
    } else {
        mmap_input_meta_impl::<true>(context, path, false, size, false)
    }
}

fn mmap_input_meta_impl<'link, const REMAP: bool>(
    context: &InputContext<'link>,
    path: &Path,
    prefer_known_len: bool,
    size_hint: Option<usize>,
    named: bool,
) -> Result<(&'link [u8], InputTime)> {
    let mapped = if REMAP {
        remapped(context, path)
    } else {
        Cow::Borrowed(path)
    };
    let path = &*mapped;
    if let Some(paths) = &context.cache_paths {
        paths.check(&context.resolve(path))?;
    }
    if let Some(name) = path.to_str()
        && let Some(hit) = context
            .cache_read()
            .input_snapshots()
            .and_then(|p| p.read(name, &context.resolve(path)))
    {
        if let Some(paths) = &context.cache_paths {
            paths.check_opened(&context.resolve(path), None, Some(&hit.metadata))?;
        }
        if named
            && context
                .output
                .as_ref()
                .is_some_and(|output| output.is_metadata(&context.resolve(path), &hit.metadata))
        {
            return Err(bald_special_output::OutputFile::error(name));
        }
        if context.record_dependencies {
            context.dependencies.record(path);
        }
        if context.verbose {
            eprintln!("bald: attempt to open {} succeeded", path.display());
        }
        let time = note_time(&hit.metadata);
        // Preserve distinct source identities when equal raw values share storage.
        let data = context
            .storage()
            .with_arena(|arena| arena.aligned_copy(hit.data));
        cache::note_input_with_size(
            context.cache_recorder(),
            name,
            bald_input_note::Bytes::Verified(data, hit.hash),
            data.len() as u64,
            time,
            false,
            None,
        );
        return Ok((data, InputTime { time, racy: false }));
    }
    let (file, guarded_meta) = match &context.cache_paths {
        Some(paths) => paths.open_input(&context.resolve(path))?,
        None => (
            File::open(context.resolve(path))
                .map_err(|error| io_msg(error, format!("cannot open {}", path.display())))?,
            None,
        ),
    };
    let meta = guarded_meta.or_else(|| {
        (context.cache_recorder().is_enabled() || prefer_known_len)
            .then(|| file.metadata().ok())
            .flatten()
    });
    if let Some(paths) = &context.cache_paths {
        paths.check_opened(&context.resolve(path), Some(&file), meta.as_ref())?;
    }
    if let Some(output) = context.output.as_ref().filter(|_| named)
        && output.is_opened(&context.resolve(path), &file, meta.as_ref())
    {
        return Err(bald_special_output::OutputFile::error(
            &path.to_string_lossy(),
        ));
    }
    let (time, racy) = match meta.as_ref() {
        Some(metadata) if context.cache_recorder().is_enabled() => {
            (note_time(metadata), changed_recently(metadata))
        }
        _ => (
            NoteTime {
                mtime_ns: 0,
                stamp: 0,
            },
            false,
        ),
    };
    let known_len = meta.as_ref().and_then(|m| usize::try_from(m.len()).ok());
    let (data, content_hash, stable) =
        mmap_opened_hinted(context, path, &file, known_len, meta.as_ref(), size_hint)?;
    let source_size = meta.as_ref().map_or(data.len() as u64, |m| m.len());
    let content_hash = content_hash.or_else(|| {
        (racy && source_size > context.racy_hash_limit.load(Ordering::Relaxed) as u64)
            .then_some(bald_input_fingerprint::UNKNOWN_CONTENT_HASH)
    });
    let private = stable && cfg!(any(target_os = "linux", target_os = "macos"));
    cache::note_input_with_size(
        context.cache_recorder(),
        // String-only ledgers cannot prove byte paths; force a fresh link.
        path.to_str().unwrap_or("\0non-UTF8 input"),
        bald_input_note::Bytes::new(data, private),
        source_size,
        time,
        racy,
        content_hash,
    );
    // A write may land in this timestamp tick: racy identities cannot match.
    let key_time = NoteTime {
        stamp: if racy { !time.stamp } else { time.stamp },
        ..time
    };
    Ok((
        data,
        InputTime {
            time: key_time,
            racy,
        },
    ))
}

/// `--remap-inputs`: a rule set that rewrites an input path just before it is
/// opened. The result is still a logical path: `--chroot` rebases it only at
/// the open, so dependency records and diagnostics keep the logical name.
fn remapped<'a>(context: &InputContext<'_>, path: &'a Path) -> Cow<'a, Path> {
    match context.remap.as_ref().and_then(|remap| remap(path)) {
        Some(to) => {
            if context.verbose {
                eprintln!("bald: remapping {} to {}", path.display(), to.display());
            }
            Cow::Owned(to)
        }
        None => Cow::Borrowed(path),
    }
}

/// Map `path` only to look at it, neither recording nor reporting it as an
/// input: for choosing a tool by what later inputs hold. `None` on any error,
/// which reading it as an input reports.
pub fn peek_input<R>(
    context: &InputContext<'_>,
    path: &Path,
    look: impl FnOnce(&[u8]) -> R,
) -> Option<R> {
    let remapped = context.remap.as_ref().and_then(|remap| remap(path));
    let file = File::open(context.resolve(remapped.as_deref().unwrap_or(path))).ok()?;
    // SAFETY: as for inputs, the mapping is only read, and dropped here.
    let map = unsafe { Mmap::map(&file) }.ok()?;
    Some(look(&map))
}

pub fn mmap_input<'link>(context: &InputContext<'link>, path: &Path) -> Result<&'link [u8]> {
    if context.cache_recorder().is_enabled() || context.cache_paths.is_some() {
        return mmap_input_meta(context, path).map(|(data, _)| data);
    }
    let path = &*remapped(context, path);
    let file = File::open(context.resolve(path))
        .map_err(|error| io_msg(error, format!("cannot open {}", path.display())))?;
    mmap_opened(context, path, &file, None, None)
}
/// Linker-owned compiler output uses host paths and is not an input dependency.
pub fn mmap_host_input<'link>(context: &InputContext<'link>, path: &Path) -> Result<&'link [u8]> {
    let file = File::open(path)
        .map_err(|error| io_msg(error, format!("cannot open {}", path.display())))?;
    mmap_opened(context, path, &file, None, None)
}

fn mmap_opened<'link>(
    context: &InputContext<'link>,
    path: &Path,
    file: &File,
    known_len: Option<usize>,
    metadata: Option<&std::fs::Metadata>,
) -> Result<&'link [u8]> {
    mmap_opened_hinted(context, path, file, known_len, metadata, None).map(|(data, _, _)| data)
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
    // SAFETY: buf is the complete latest allocation; the decoder has no
    // surviving borrows into it and writes only the returned used prefix.
    match unsafe { arena.grow_last(buf, len + job.room()) } {
        Ok(buf) => {
            let used = job.apply(buf, len);
            (unsafe { arena.shrink_last(buf, used, used) }, hash)
        }
        Err(buf) => (buf, None),
    }
}

/// The final flag certifies that source-file writes cannot change these bytes.
fn mmap_opened_hinted<'link>(
    context: &InputContext<'link>,
    path: &Path,
    file: &File,
    known_len: Option<usize>,
    _metadata: Option<&std::fs::Metadata>,
    size_hint: Option<usize>,
) -> Result<(&'link [u8], Option<u64>, bool)> {
    if context.record_dependencies {
        context.dependencies.record(path);
    }
    if context.verbose {
        eprintln!("bald: attempt to open {} succeeded", path.display());
    }
    #[cfg(windows)]
    if context.read_medium_windows_inputs.load(Ordering::Relaxed) {
        use std::io::Read;
        let len = known_len.or_else(|| {
            file.metadata()
                .ok()
                .and_then(|meta| usize::try_from(meta.len()).ok())
        });
        if let Some(len) = len.filter(|len| (8 * 1024 * 1024..=512 * 1024 * 1024).contains(len)) {
            let bytes = if len >= 2 * READ_CHUNK {
                read_in_chunks(context.chroot.as_deref(), path, len)
            } else {
                let mut bytes = Vec::with_capacity(len);
                let mut reader = file;
                reader.read_to_end(&mut bytes).map(|_| bytes)
            }
            .map_err(|error| io_msg(error, format!("cannot read {}", path.display())))?;
            anyhow::ensure!(bytes.len() == len, "input changed size while being read");
            return Ok((context.storage().retain(bytes), None, true));
        }
    }
    // Small files are read into the arena instead of mmapped: mmap takes the
    // process-wide mmap_lock, while a plain read is much faster for small
    // objects and also avoids later page faults. A known size permits a larger
    // read because no failed probe has to be abandoned.
    let staged = match known_len {
        // Below the cutoff a known length allows one exact read.
        Some(len) if len <= context.read_cutoff => context.storage().with_arena(|arena| {
            let buf = arena.alloc(len);
            let n = read_full(file, buf)?;
            if n != len {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "input changed size while being read",
                ));
            }
            // SAFETY: a complete latest allocation, with only its n-byte read written.
            let buf = unsafe { arena.shrink_last(buf, n, n) };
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
                // SAFETY: a complete latest allocation; read_full wrote only n bytes.
                let buf = unsafe { arena.shrink_last(buf, n, n) };
                return Ok(Some(transcode_staged(context, arena, buf)));
            }
            Ok(None)
        }),
    };
    match staged {
        Ok(Some(staged)) => return Ok((staged.0, staged.1, true)),
        Ok(None) => {}
        Err(error) => return Err(io_msg(error, format!("cannot read {}", path.display()))),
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
            .lock_ignoring_poison()
            .entry(key)
            .or_default()
            .clone();
        let mut mapped = slot.lock_ignoring_poison();
        if let Some(bytes) = *mapped {
            return Ok((bytes, None, false));
        }
        let bytes = map_large(context, path, file, known_len)?;
        *mapped = Some(bytes);
        return Ok((bytes, None, false));
    }
    map_large(context, path, file, known_len).map(|bytes| (bytes, None, false))
}

fn map_large<'link>(
    context: &InputContext<'link>,
    path: &Path,
    file: &File,
    known_len: Option<usize>,
) -> Result<&'link [u8]> {
    // Each `mmap` takes the process's mmap_lock in write mode, blocking every
    // other worker's page faults, so opening inputs does not scale; the pool
    // is sized around that. Serializing or gating the syscall was measured
    // slower on full links: the pool already overlaps the contention, and
    // throttling puts more on the critical path than it recovers.
    // SAFETY: standard mmap caveat — the mapping is UB if the file is
    // concurrently truncated. Every linker accepts this.
    let mmap = match known_len {
        Some(len) => unsafe { memmap2::MmapOptions::new().len(len).map(file) },
        None => unsafe { Mmap::map(file) },
    }
    .map_err(|error| io_msg(error, format!("cannot mmap {}", path.display())))?;
    // No per-file advice. WILLNEED/POPULATE was measured slower, and
    // MADV_RANDOM more so: each call takes mmap_lock for write, and with
    // uncached inputs it turns every fault into a synchronous 4 KiB read.
    // Demand paging plus the kernel's normal readahead wins.
    // Publish presence before retaining or sharing any mapping, including
    // forced small maps. Once true, loaders only read this shared cache line.
    #[cfg(target_os = "linux")]
    if !context.has_mapped_inputs.load(Ordering::Acquire) {
        context.has_mapped_inputs.store(true, Ordering::Release);
    }
    let mmap = context.storage().retain(mmap);
    #[cfg(target_os = "linux")]
    if mmap.len() >= 64 << 10 {
        context.mapped_inputs[load_shard(&(mmap.as_ptr() as usize))]
            .lock_ignoring_poison()
            .push(mmap);
    }
    Ok(mmap)
}

#[cfg(all(test, target_os = "linux", target_pointer_width = "64"))]
mod tests;
