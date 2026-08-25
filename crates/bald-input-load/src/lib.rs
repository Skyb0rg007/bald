use std::fs::File;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use memmap2::Mmap;

use bald_input_cache as cache;
use bald_input_name::metadata_identity;
use bald_input_storage::{arena_alloc, arena_shrink_last, random_mmap_input};

/// Files at or below this size are `read` into an arena instead of mmapped.
/// mmap takes the process-wide mmap_lock in the kernel, so parallel mmaps of
/// thousands of small objects serialize — and every byte the link later
/// touches pays a page fault on top. A plain read has neither cost (measured
/// >2x faster over 2000 small objects, before counting the avoided faults).
/// > Large files — archives above all — keep mmap: their unused members' pages
/// > are never faulted in at all, which reading would forfeit.
/// > Size of the optimistic read when the caller deliberately skipped stat.
/// > An object that exceeds this probe will be mmapped, so every speculative
/// > byte is otherwise wasted. This also tells the driver when the sampled
/// > input shape is large enough to prefer one size lookup over probing.
pub const SMALL_READ_LIMIT: u64 = 4 * 1024;
const PROBE: usize = SMALL_READ_LIMIT as usize;

/// Once a file size is already known, objects through this larger limit are
/// read directly into the arena. There is no abandoned probe in this mode:
/// it avoids a contended mmap plus later page faults at the cost of copying
/// only bytes that the parser will consume.
const KNOWN_READ_LIMIT: usize = 16 * 1024;

/// `mmap_input` plus the file's mtime in nanoseconds, for the warm-relink
/// cache key. The fstat is on the already-open fd (no path walk) and is
/// skipped on cache-disabled tiny-object-shaped links. Large-file-shaped
/// links deliberately use it as their one size lookup; that size is passed
/// to mmap so it never becomes a second statx.
pub fn mmap_input_meta(path: &Path) -> Result<(&'static [u8], u64)> {
    mmap_input_meta_mode(path, false)
}

pub fn mmap_input_meta_mode(path: &Path, prefer_known_len: bool) -> Result<(&'static [u8], u64)> {
    let path = &*remapped(path);
    let file = File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
    // Cache-enabled links already need metadata for the identity ledger. A
    // large-file-shaped cold link may request it too: one fstat then chooses
    // exact-read vs mmap, and the known mmap length suppresses memmap2's own
    // fstat. Tiny-object links leave this unset and keep the stat-free probe.
    let meta = (cache::enabled() || prefer_known_len)
        .then(|| file.metadata().ok())
        .flatten();
    let mtime_ns = if cache::enabled() {
        meta.as_ref().map(|m| metadata_identity(m).1).unwrap_or(0)
    } else {
        0
    };
    let known_len = meta.and_then(|m| usize::try_from(m.len()).ok());
    let data = mmap_opened(path, &file, known_len)?;
    // Null-link ledger: every file the link consumes, with the identity the
    // next invocation will re-check (see cache::try_null_link).
    cache::note_input(&path.to_string_lossy(), data, mtime_ns);
    Ok((data, mtime_ns))
}

/// `--dependency-file`: the paths this link opened, in the order it opened
/// them.
///
/// A build system re-runs the link when an input changed, and to do that it
/// has to be told what the inputs were — including the ones only the linker
/// knows, the archives and shared objects a `-l` resolved to. Recording is
/// off unless the flag asked for it, so an ordinary link never takes the
/// lock.
static DEPS: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());
static RECORD_DEPS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

static VERBOSE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// `--verbose`: report every file the link opens, and every path it tried
/// and did not find.
pub fn verbose_opens() {
    VERBOSE.store(true, std::sync::atomic::Ordering::Relaxed);
}

pub fn verbose_enabled() -> bool {
    VERBOSE.load(std::sync::atomic::Ordering::Relaxed)
}

/// `--remap-inputs`: a rule set that rewrites an input path just before it is
/// opened. Installed by the driver, which owns the glob matcher; the input
/// layer only needs to know that every open goes through it.
type Remap = Box<dyn Fn(&Path) -> Option<PathBuf> + Send + Sync>;
static REMAP: std::sync::OnceLock<Remap> = std::sync::OnceLock::new();

pub fn set_input_remap(remap: Remap) {
    let _ = REMAP.set(remap);
}

/// The path an open should actually use. Nothing is installed on an ordinary
/// link, so this is one relaxed load and a branch.
fn remapped(path: &Path) -> std::borrow::Cow<'_, Path> {
    match REMAP.get().and_then(|remap| remap(path)) {
        Some(to) => {
            if VERBOSE.load(std::sync::atomic::Ordering::Relaxed) {
                eprintln!("bald: remapping {} to {}", path.display(), to.display());
            }
            std::borrow::Cow::Owned(to)
        }
        None => std::borrow::Cow::Borrowed(path),
    }
}

pub fn record_dependencies() {
    RECORD_DEPS.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// Every path opened since recording began, first occurrence only.
pub fn dependencies() -> Vec<PathBuf> {
    let mut seen = rustc_hash::FxHashSet::default();
    DEPS.lock()
        .unwrap_or_else(|p| p.into_inner())
        .iter()
        .filter(|p| seen.insert((*p).clone()))
        .cloned()
        .collect()
}

pub fn mmap_input(path: &Path) -> Result<&'static [u8]> {
    let path = &*remapped(path);
    let file = File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
    mmap_opened(path, &file, None)
}

fn mmap_opened(path: &Path, file: &File, known_len: Option<usize>) -> Result<&'static [u8]> {
    if RECORD_DEPS.load(std::sync::atomic::Ordering::Relaxed) {
        DEPS.lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(path.to_path_buf());
    }
    if VERBOSE.load(std::sync::atomic::Ordering::Relaxed) {
        eprintln!("bald: attempt to open {} succeeded", path.display());
    }
    let staged = match known_len {
        // Passing a known length to MmapOptions below suppresses its fstat;
        // below the cutoff it also turns the old probe+EOF read into one
        // exact read.
        Some(len) if len <= KNOWN_READ_LIMIT => (|| -> std::io::Result<Option<&'static [u8]>> {
            let buf = arena_alloc(len);
            let n = read_full(file, buf)?;
            if n != len {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "input changed size while being read",
                ));
            }
            Ok(Some(arena_shrink_last(buf, n, n)))
        })(),
        Some(_) => Ok(None),
        // Tiny-object-shaped links avoid a stat entirely. A failed optimistic
        // read is abandoned: rewinding it would have to zero the bytes pread
        // just dirtied before the arena can safely reuse them.
        None => (|| -> std::io::Result<Option<&'static [u8]>> {
            let buf = arena_alloc(PROBE + 1);
            let n = read_full(file, buf)?;
            if n <= PROBE {
                return Ok(Some(arena_shrink_last(buf, n, n)));
            }
            Ok(None)
        })(),
    };
    match staged {
        Ok(Some(data)) => return Ok(data),
        Ok(None) => {}
        Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
    }
    // Opening inputs does not scale, and it is worth knowing by how much:
    // instrumented on the mold self-link (715 inputs), the SUMMED per-input
    // work is 36.99 ms at one thread, 52.00 at four and 117.46 at sixteen —
    // the same work costs 3.18x more CPU when sixteen workers do it. Each
    // `mmap` takes the process's mmap_lock in WRITE mode, which blocks every
    // other worker's page faults. That is the effect `pool::install_sized`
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
    if random_mmap_input() {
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
    Ok(Box::leak(Box::new(mmap)))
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
