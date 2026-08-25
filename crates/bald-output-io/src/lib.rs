//! Output-file allocation, prepopulation, and byte-copy support.

use anyhow::{Context, Result, bail};
use memmap2::MmapMut;
use std::fs::OpenOptions;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
#[cfg(target_os = "linux")]
use std::os::unix::io::AsRawFd;
use std::path::Path;

/// Copy equal-length byte slices; small copies use an inline unaligned-word
/// loop instead of a memcpy call (whose fixed dispatch cost dominates below
/// a couple hundred bytes — measured on the many-object workload, where the
/// output is assembled from tens of thousands of sub-100-byte pieces).
///
/// Non-temporal stores were tried here and cannot pay, for that same reason.
/// The motivation is real: an ordinary store fetches the destination line
/// first, so a copy moves ~3N bytes where 2N would do, and `content.copy`
/// scales only 3.06x from 1 to 16 workers (12.80 -> 4.19 ms on the mold
/// self-link, ~35 GB/s) — it is bandwidth-bound. But streaming stores need
/// long contiguous runs to beat the alignment prologue and the fence, and
/// the output has none: instrumented on that link, copies of 8 KB or more
/// account for 3,788,687 bytes of a 49,332,264-byte output — 7.7%. Gating
/// them to relocation-free sections (so `apply_relocations` never refetches
/// what was streamed past) cuts that to 249,720 bytes, 0.5%. Both variants
/// measured byte-identical and inside the control band on the write timer.
///
/// Hashing the build-id digest early, while the written bytes are still
/// resident, is blocked for a related reason: the digest's 764,479 LL read
/// misses are ~100% capacity, but a chunk can only be hashed once every
/// writer of its bytes is done, and on that link 0 of 30 one-megabyte chunks
/// are written by copy jobs alone — GOT, merge fragments and blobs are
/// interleaved throughout. (A debug Rust link reaches 22 of 43.)
#[inline]
pub fn copy_bytes(dst: &mut [u8], src: &[u8]) {
    let n = dst.len();
    debug_assert_eq!(n, src.len());
    if n >= 256 {
        dst.copy_from_slice(src);
        return;
    }
    // SAFETY: equal lengths (asserted above in debug; both slices are `n`
    // bytes by the callers' construction), disjoint (output mmap vs input
    // arena/mmap), and unaligned reads/writes are explicit.
    unsafe {
        let d = dst.as_mut_ptr();
        let s = src.as_ptr();
        let mut i = 0usize;
        while i + 8 <= n {
            (d.add(i).cast::<u64>()).write_unaligned(s.add(i).cast::<u64>().read_unaligned());
            i += 8;
        }
        if i < n {
            if n >= 8 {
                // Overlapping tail word covers the remainder.
                d.add(n - 8)
                    .cast::<u64>()
                    .write_unaligned(s.add(n - 8).cast::<u64>().read_unaligned());
            } else {
                while i < n {
                    *d.add(i) = *s.add(i);
                    i += 1;
                }
            }
        }
    }
}

/// Files whose deletion is deferred until the link's real work is done —
/// the renamed-aside previous output. Unlinking it evicts every resident
/// page of a file the size of the one being written, and on kernels that
/// zero pages as they free (init_on_free) that measured ~40% of the
/// link's total CPU when it ran on a helper thread DURING the link.
/// main() drains this after the parent has been notified, so the cost
/// lands in the lingering teardown child, off the build's critical path.
static DEFERRED_UNLINK: std::sync::Mutex<Vec<std::path::PathBuf>> =
    std::sync::Mutex::new(Vec::new());

/// Take the paths queued for post-notify deletion (see DEFERRED_UNLINK).
pub fn take_deferred_unlinks() -> Vec<std::path::PathBuf> {
    std::mem::take(
        &mut DEFERRED_UNLINK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()),
    )
}

/// Reserve and fault an estimated fresh output while the link computes its
/// exact layout. The same mapping is handed to `write`, so every page reached
/// here removes a serialized shared-mapping write fault from the output path.
pub struct LayoutPrepopulate {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    handle: Option<std::thread::JoinHandle<(std::fs::File, MmapMut)>>,
    cleanup_path: Option<std::path::PathBuf>,
    dev: u64,
    ino: u64,
}

impl LayoutPrepopulate {
    /// Returns `None` when the output already exists or the filesystem cannot
    /// reserve the estimate. Those cases retain the ordinary late-open path.
    pub fn start(path: &Path, len: usize, workers: usize) -> Result<Option<Self>> {
        Self::start_impl(path, len, workers, true)
    }

    /// Moderate-output route: create the estimated sparse mapping without
    /// synchronously reserving every extent first. A generous free-space check
    /// keeps the speculative page touches away from nearly-full filesystems.
    pub fn start_sparse(path: &Path, len: usize, workers: usize) -> Result<Option<Self>> {
        if !cfg!(target_os = "linux") {
            return Ok(None);
        }
        Self::start_impl(path, len, workers, false)
    }

    fn start_impl(path: &Path, len: usize, workers: usize, reserve: bool) -> Result<Option<Self>> {
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o755);
        let file = match options.open(path) {
            Ok(file) => file,
            Err(_) => return Ok(None),
        };
        let metadata = file.metadata()?;
        let Some((dev, ino)) = file_identity(&file, &metadata) else {
            drop(file);
            return Ok(None);
        };
        let cleanup = || remove_if_same_file(path, dev, ino);
        #[cfg(target_os = "linux")]
        if !reserve {
            let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
            let rc = unsafe { libc::fstatvfs(file.as_raw_fd(), stat.as_mut_ptr()) };
            let available = if rc == 0 {
                let stat = unsafe { stat.assume_init() };
                stat.f_bavail.saturating_mul(stat.f_frsize)
            } else {
                0
            };
            if available < (len as u64).saturating_mul(4) {
                cleanup();
                return Ok(None);
            }
        }
        if file.set_len(len as u64).is_err() {
            cleanup();
            return Ok(None);
        }
        // The early giant-output route reserves the entire estimate before its
        // direct stores. The sparse moderate route instead passed the 4x
        // free-space guard above; repeating fallocate would erase its advantage.
        #[cfg(target_os = "linux")]
        if reserve && unsafe { libc::fallocate(file.as_raw_fd(), 0, 0, len as libc::off_t) } != 0 {
            cleanup();
            return Ok(None);
        }
        let mut map = match unsafe { MmapMut::map_mut(&file) } {
            Ok(map) => map,
            Err(_) => {
                cleanup();
                return Ok(None);
            }
        };
        let workers = std::env::var("BALD_LAYOUT_PREPOPULATE_THREADS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(workers)
            .clamp(1, 32);
        let page_size = system_page_size();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let thread_stop = stop.clone();
        let handle = std::thread::spawn(move || {
            const CHUNK: usize = 2 << 20;
            let base = map.as_mut_ptr() as usize;
            let len = map.len();
            let next = std::sync::atomic::AtomicUsize::new(0);
            std::thread::scope(|scope| {
                for _ in 0..workers {
                    let next = &next;
                    let stop = &thread_stop;
                    scope.spawn(move || {
                        loop {
                            if stop.load(std::sync::atomic::Ordering::Relaxed) {
                                break;
                            }
                            let off = next.fetch_add(CHUNK, std::sync::atomic::Ordering::Relaxed);
                            if off >= len {
                                break;
                            }
                            let end = (off + CHUNK).min(len);
                            let mut page = off;
                            while page < end {
                                if page != off
                                    && (page - off).is_multiple_of(64 << 10)
                                    && stop.load(std::sync::atomic::Ordering::Relaxed)
                                {
                                    break;
                                }
                                // A newly extended file reads as zero. Storing
                                // that same byte installs its writable PTE.
                                unsafe {
                                    std::ptr::write_volatile((base + page) as *mut u8, 0);
                                }
                                page += page_size;
                            }
                        }
                    });
                }
            });
            (file, map)
        });
        Ok(Some(Self {
            stop,
            handle: Some(handle),
            cleanup_path: Some(path.to_owned()),
            dev,
            ino,
        }))
    }

    pub fn finish(mut self) -> Result<(std::fs::File, MmapMut)> {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let result = handle
                .join()
                .map_err(|_| anyhow::anyhow!("output prepopulate thread panicked"));
            if result.is_ok() {
                self.cleanup_path = None;
            }
            return result;
        }
        bail!("output prepopulate thread was already joined")
    }
}

impl Drop for LayoutPrepopulate {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            drop(handle.join());
        }
        if let Some(path) = self.cleanup_path.take() {
            remove_if_same_file(&path, self.dev, self.ino);
        }
    }
}

fn remove_if_same_file(path: &Path, dev: u64, ino: u64) {
    let same = std::fs::File::open(path).is_ok_and(|file| {
        file.metadata()
            .is_ok_and(|metadata| file_identity(&file, &metadata) == Some((dev, ino)))
    });
    if same {
        drop(std::fs::remove_file(path));
    }
}

/// Rename any existing output aside (an O_TRUNC open would stall while the
/// kernel frees every resident page) and open a fresh inode; the aside file
/// is deleted after the parent process has been released (see
/// DEFERRED_UNLINK). See the caller's join: this runs concurrently with
/// symbol collection.
#[cfg(unix)]
pub fn open_output(path: &Path) -> Result<(std::fs::File, bool)> {
    // Relink fast path: REUSE the existing output inode. Its page cache is
    // already allocated, so the mapping faults in without page allocation
    // or zeroing, and no displaced inode needs evicting (whose page-freeing
    // is a full-file memset on init_on_free kernels — measured 40% of the
    // link's CPU before it was deferred, and it still lands on the machine
    // somewhere). The caller restores the fresh-mapping zero contract by
    // explicitly zeroing every byte no copy job covers. Reuse wants exactly
    // the permissions a fresh create would produce, a plain file, and a
    // writable open — ETXTBSY (relinking a running binary), symlinks, and
    // odd modes all fall back to the rename-aside + fresh-inode path.
    use std::os::unix::fs::MetadataExt;
    if let Ok(m) = std::fs::symlink_metadata(path) {
        if m.is_file()
            && m.mode() & 0o7777 == 0o755
            && m.nlink() == 1
            && let Ok(f) = OpenOptions::new().read(true).write(true).open(path)
        {
            return Ok((f, true));
        }
        if !m.is_dir() {
            let mut tmp = path.as_os_str().to_owned();
            tmp.push(format!(".bald-old-{}", std::process::id()));
            let tmp = std::path::PathBuf::from(tmp);
            std::fs::rename(path, &tmp)
                .with_context(|| format!("cannot replace output file {}", path.display()))?;
            DEFERRED_UNLINK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(tmp);
        }
    }
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o755)
        .open(path)
        .with_context(|| format!("cannot create output file {}", path.display()))?;
    Ok((f, false))
}

#[cfg(windows)]
pub fn open_output(path: &Path) -> Result<(std::fs::File, bool)> {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        if metadata.is_file()
            && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
            && let Ok(file) = OpenOptions::new().read(true).write(true).open(path)
            && windows_single_link(&file)
        {
            return Ok((file, true));
        }
        if !metadata.is_dir() {
            let mut temporary = path.as_os_str().to_owned();
            temporary.push(format!(".bald-old-{}", std::process::id()));
            let temporary = std::path::PathBuf::from(temporary);
            std::fs::rename(path, &temporary)
                .with_context(|| format!("cannot replace output file {}", path.display()))?;
            DEFERRED_UNLINK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(temporary);
        }
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .with_context(|| format!("cannot create output file {}", path.display()))?;
    Ok((file, false))
}

#[cfg(unix)]
fn file_identity(_file: &std::fs::File, metadata: &std::fs::Metadata) -> Option<(u64, u64)> {
    Some((metadata.dev(), metadata.ino()))
}

#[cfg(windows)]
fn windows_file_information(
    file: &std::fs::File,
) -> Option<windows_sys::Win32::Storage::FileSystem::BY_HANDLE_FILE_INFORMATION> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::GetFileInformationByHandle;

    let mut information = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle() as _, &mut information) };
    (ok != 0).then_some(information)
}

#[cfg(windows)]
fn file_identity(file: &std::fs::File, _metadata: &std::fs::Metadata) -> Option<(u64, u64)> {
    windows_file_information(file).map(|information| {
        let index = ((information.nFileIndexHigh as u64) << 32) | information.nFileIndexLow as u64;
        (information.dwVolumeSerialNumber as u64, index)
    })
}

#[cfg(windows)]
fn windows_single_link(file: &std::fs::File) -> bool {
    windows_file_information(file).is_some_and(|information| information.nNumberOfLinks == 1)
}

#[cfg(unix)]
fn system_page_size() -> usize {
    unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(1) as usize
}

#[cfg(windows)]
fn system_page_size() -> usize {
    use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};
    let mut information = unsafe { std::mem::zeroed::<SYSTEM_INFO>() };
    unsafe { GetSystemInfo(&mut information) };
    (information.dwPageSize as usize).max(1)
}
