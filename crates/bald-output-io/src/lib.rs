//! Output-file allocation, prepopulation, and byte-copy support.

use anyhow::{Context, Result, bail};
use memmap2::MmapMut;
use std::fs::OpenOptions;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
#[cfg(target_os = "linux")]
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FileIdentity(u64, u64);

/// Whether this link may overwrite an existing output file in place.
static REUSE_IN_PLACE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

/// Forbid writing over an existing output in place; call before the output
/// is opened. Overwriting keeps its page-cache storage, but every process
/// that has the old file mapped sees the new bytes: a running executable is
/// protected (writing to it fails with ETXTBSY), a loaded shared library is
/// not. So shared-library outputs always get a new file, as mold does.
pub fn forbid_reuse_in_place() {
    REUSE_IN_PLACE.store(false, std::sync::atomic::Ordering::Relaxed);
}

fn reuse_in_place() -> bool {
    REUSE_IN_PLACE.load(std::sync::atomic::Ordering::Relaxed)
}

struct TrackedOutput {
    path: PathBuf,
    key: PathBuf,
    identity: FileIdentity,
}

struct DisplacedOutput {
    original: PathBuf,
    aside: PathBuf,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum TransactionStatus {
    #[default]
    Open,
    Committed,
    RolledBack,
}

#[derive(Default)]
struct TransactionState {
    status: TransactionStatus,
    touched: Vec<TrackedOutput>,
    displaced: Vec<DisplacedOutput>,
}

/// Exact output files owned by one link invocation.
///
/// Successful links retain their established direct-write path: no copy and no mandatory temporary
/// inode. On failure, only an inode recorded after a successful open is removed. An old output
/// which had to be renamed aside is restored instead of discarded. Superseded files are kept until
/// the parent has observed success because unlinking a large resident image can otherwise dominate
/// the visible link time.
#[derive(Default)]
pub struct OutputTransaction(std::sync::Mutex<TransactionState>);

impl OutputTransaction {
    fn state(&self) -> std::sync::MutexGuard<'_, TransactionState> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn record_displaced(&self, original: &Path, aside: PathBuf) {
        let mut state = self.state();
        debug_assert_eq!(state.status, TransactionStatus::Open);
        state.displaced.push(DisplacedOutput {
            original: original.to_owned(),
            aside,
        });
    }

    fn ensure_path_untracked(&self, path: &Path) -> Result<()> {
        let key = path_key(path)?;
        let state = self.state();
        if state.touched.iter().any(|output| output.key == key) {
            bail!(
                "output artifact path {} is used more than once",
                path.display()
            );
        }
        Ok(())
    }

    /// Record the exact inode before any output bytes are changed.
    pub fn track_opened(&self, path: &Path, file: &std::fs::File) -> Result<()> {
        let metadata = file
            .metadata()
            .with_context(|| format!("cannot inspect opened output file {}", path.display()))?;
        let identity = file_identity(file, &metadata)
            .with_context(|| format!("cannot identify opened output file {}", path.display()))?;
        let key = path_key(path)?;
        let mut state = self.state();
        if state.status != TransactionStatus::Open {
            return Err(bald_error::internal(
                "internal error: output opened after its transaction ended",
            ));
        }
        if let Some(existing) = state.touched.iter().find(|output| output.key == key) {
            if existing.identity != identity {
                return Err(bald_error::internal(
                    "internal error: output path was reopened as a different file",
                ));
            }
            return Ok(());
        }
        state.touched.push(TrackedOutput {
            path: path.to_owned(),
            key,
            identity,
        });
        Ok(())
    }

    /// Make every tracked output durable from the transaction's perspective.
    /// Superseded inodes remain available for deferred deletion.
    pub fn commit(&self) {
        let mut state = self.state();
        debug_assert_eq!(state.status, TransactionStatus::Open);
        state.status = TransactionStatus::Committed;
        state.touched.clear();
    }

    /// Remove outputs this link touched and restore any predecessor which was
    /// renamed aside. Identity checks prevent deleting an unrelated file that
    /// replaced the output path concurrently.
    pub fn rollback(&self) -> Result<()> {
        let (touched, displaced) = {
            let mut state = self.state();
            match state.status {
                TransactionStatus::RolledBack => return Ok(()),
                TransactionStatus::Committed => {
                    return Err(bald_error::internal(
                        "internal error: committed output transaction cannot roll back",
                    ));
                }
                TransactionStatus::Open => {}
            }
            state.status = TransactionStatus::RolledBack;
            (
                std::mem::take(&mut state.touched),
                std::mem::take(&mut state.displaced),
            )
        };

        let mut failures = Vec::new();
        for output in touched.into_iter().rev() {
            if let Err(error) = remove_tracked_output(&output) {
                failures.push(error.to_string());
            }
        }
        for old in displaced.into_iter().rev() {
            if old.original.exists() {
                failures.push(format!(
                    "cannot restore previous output {}: the output path is occupied (saved as {})",
                    old.original.display(),
                    old.aside.display()
                ));
                continue;
            }
            if let Err(error) = std::fs::rename(&old.aside, &old.original) {
                failures.push(format!(
                    "cannot restore previous output {} from {}: {error}",
                    old.original.display(),
                    old.aside.display()
                ));
            }
        }
        if failures.is_empty() {
            Ok(())
        } else {
            bail!("{}", failures.join("; "))
        }
    }

    pub fn take_superseded(&self) -> Vec<PathBuf> {
        let mut state = self.state();
        debug_assert_eq!(state.status, TransactionStatus::Committed);
        state
            .displaced
            .drain(..)
            .map(|output| output.aside)
            .collect()
    }
}

impl Drop for OutputTransaction {
    fn drop(&mut self) {
        if self
            .0
            .get_mut()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .status
            == TransactionStatus::Open
        {
            let _rollback_result = self.rollback();
        }
    }
}

fn remove_tracked_output(output: &TrackedOutput) -> Result<()> {
    let file = match std::fs::File::open(&output.path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(error).with_context(|| {
                format!("cannot inspect failed output {}", output.path.display())
            });
        }
    };
    let metadata = file
        .metadata()
        .with_context(|| format!("cannot inspect failed output {}", output.path.display()))?;
    if file_identity(&file, &metadata) != Some(output.identity) {
        bail!(
            "cannot remove failed output {}: the path now names a different file",
            output.path.display()
        );
    }
    drop(file);
    std::fs::remove_file(&output.path)
        .with_context(|| format!("cannot remove failed output {}", output.path.display()))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutputMode {
    Regular,
    Executable,
}

/// Write a fully assembled output through the same ownership protocol as the
/// mmap writer.
///
/// Modern Windows copies large local outputs through a mapping in parallel. Other hosts retain one
/// serial `write_all`. Mach-O measurements on a 60 MB image found parallel `pwrite` 12.9% slower
/// and parallel buffer assembly 8.9% slower. A writable output mmap was byte-correct but macOS
/// refused to execute the signed vnode. Keep the single-allocation, single- write path on those
/// hosts.
pub fn write_file(
    path: &Path,
    bytes: &[u8],
    transaction: &OutputTransaction,
    mode: OutputMode,
) -> Result<()> {
    write_file_mode(path, bytes, transaction, mode, true)
}

/// Write independently of any previous inode, which may still back an input
/// mapping. Required when image output overlaps readers in PDB generation.
/// The transaction restores the predecessor if either parallel job fails.
pub fn write_fresh_file(
    path: &Path,
    bytes: &[u8],
    transaction: &OutputTransaction,
    mode: OutputMode,
) -> Result<()> {
    write_file_mode(path, bytes, transaction, mode, false)
}

fn write_file_mode(
    path: &Path,
    bytes: &[u8],
    transaction: &OutputTransaction,
    mode: OutputMode,
    reuse: bool,
) -> Result<()> {
    let (mut file, _) = open_output_mode(path, transaction, mode, reuse)?;
    #[cfg(windows)]
    if bytes.len() >= 64 * 1024 * 1024
        && windows_image_mapping_supported()
        && windows_local_mapping(path, &file)
    {
        use rayon::prelude::*;
        file.set_len(bytes.len() as u64)?;
        // SAFETY: a transaction-owned output file, sized before mapping, with
        // no concurrent writers. Rayon splits the mapping into disjoint ranges.
        let mut map = unsafe { MmapMut::map_mut(&file) }?;
        map.par_chunks_mut(1024 * 1024)
            .zip(bytes.par_chunks(1024 * 1024))
            .for_each(|(output, input)| output.copy_from_slice(input));
        drop(map);
        return Ok(());
    }
    file.set_len(0)
        .with_context(|| format!("cannot truncate output file {}", path.display()))?;
    file.write_all(bytes)
        .with_context(|| format!("cannot write {}", path.display()))?;
    #[cfg(unix)]
    if mode == OutputMode::Executable {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o755))
            .with_context(|| format!("cannot set permissions on {}", path.display()))?;
    }
    Ok(())
}

/// Create a side artifact on a fresh inode owned by this transaction.
///
/// Side outputs are not on the ordinary link's hot path, so preserving their
/// predecessor on failure is more valuable than reusing its page cache.
pub fn create_artifact(path: &Path, transaction: &OutputTransaction) -> Result<std::fs::File> {
    let (file, _) = open_output_mode(path, transaction, OutputMode::Regular, false)?;
    Ok(file)
}

/// Write a fully assembled side artifact while preserving any predecessor
/// until the whole link commits.
pub fn write_artifact(path: &Path, bytes: &[u8], transaction: &OutputTransaction) -> Result<()> {
    let mut file = create_artifact(path, transaction)?;
    file.write_all(bytes)
        .with_context(|| format!("cannot write output artifact {}", path.display()))
}

/// Populate a PDB directly in a zero-filled output, preserving transaction
/// rollback. Local Windows PDBs avoid a second multi-gigabyte allocation/copy;
/// other destinations retain the buffered writer.
pub fn write_pdb_artifact(
    path: &Path,
    size: usize,
    transaction: &OutputTransaction,
    populate: &mut dyn FnMut(&mut [u8]) -> Result<()>,
) -> Result<()> {
    let mut file = create_artifact(path, transaction)?;
    #[cfg(windows)]
    if size >= 4 * 1024 * 1024 && windows_local_mapping(path, &file) {
        file.set_len(size as u64)?;
        // SAFETY: a fresh, zero-filled transaction-owned file, with its exact
        // length fixed before mapping and no concurrent file writers.
        let mut map = unsafe { MmapMut::map_mut(&file) }?;
        populate(&mut map)?;
        drop(map);
        return Ok(());
    }
    let mut bytes = vec![0; size];
    populate(&mut bytes)?;
    file.write_all(&bytes)
        .with_context(|| format!("cannot write PDB {}", path.display()))
}

// Windows before 10.0.17763 needs an executable-specific flush workaround
// after unmapping (see LLVM Windows/Path.inc). Retain WriteFile on those hosts
// and on version-query failure. RtlGetVersion avoids application-manifest lies.
#[cfg(windows)]
fn windows_image_mapping_supported() -> bool {
    static SUPPORTED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *SUPPORTED.get_or_init(|| {
        use windows_sys::{
            Wdk::System::SystemServices::RtlGetVersion,
            Win32::System::SystemInformation::OSVERSIONINFOW,
        };
        let mut version = OSVERSIONINFOW {
            dwOSVersionInfoSize: std::mem::size_of::<OSVERSIONINFOW>() as u32,
            ..Default::default()
        };
        // SAFETY: the writable version structure has the required size field.
        (unsafe { RtlGetVersion(&mut version) == 0 })
            && (
                version.dwMajorVersion,
                version.dwMinorVersion,
                version.dwBuildNumber,
            ) >= (10, 0, 17763)
    })
}

/// Restrict mapped outputs to local NTFS/ReFS volumes. Keep WriteFile for network/shared-folder
/// drivers, where mapping/rename coherence can differ. Executable mappings additionally require the
/// fixed Windows kernel version. LLVM documents the older Windows executable-only flush workaround
/// here: https://github.com/llvm/llvm-project/blob/main/llvm/lib/Support/Windows/Path.inc
#[cfg(windows)]
fn windows_local_mapping(path: &Path, file: &std::fs::File) -> bool {
    use std::os::windows::{ffi::OsStrExt, io::AsRawHandle};
    use windows_sys::Win32::Storage::FileSystem::{
        GetDriveTypeW, GetVolumeInformationByHandleW, GetVolumePathNameW,
    };
    let Ok(path) = std::fs::canonicalize(path) else {
        return false;
    };
    let path: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut volume = vec![0u16; 32768];
    let mut filesystem = [0u16; 32];
    // SAFETY: all output buffers have the stated capacity, the path is NUL
    // terminated, and the borrowed file handle stays open throughout the calls.
    unsafe {
        if GetVolumePathNameW(path.as_ptr(), volume.as_mut_ptr(), volume.len() as u32) == 0
            || GetDriveTypeW(volume.as_ptr()) != 3 // DRIVE_FIXED
            || GetVolumeInformationByHandleW(file.as_raw_handle() as _, std::ptr::null_mut(), 0,
                std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(),
                filesystem.as_mut_ptr(), filesystem.len() as u32) == 0
        {
            return false;
        }
    }
    let end = filesystem
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(filesystem.len());
    let filesystem = String::from_utf16_lossy(&filesystem[..end]);
    filesystem.eq_ignore_ascii_case("NTFS") || filesystem.eq_ignore_ascii_case("ReFS")
}

fn path_key(path: &Path) -> Result<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()
            .context("cannot resolve output artifact path from the current directory")?
            .join(path)
    };
    let Some(parent) = absolute.parent() else {
        return Ok(absolute);
    };
    let parent = std::fs::canonicalize(parent).with_context(|| {
        format!(
            "cannot resolve parent directory for output file {}",
            absolute.display()
        )
    })?;
    Ok(absolute
        .file_name()
        .map_or(parent.clone(), |name| parent.join(name)))
}

/// Reserve and fault an estimated fresh output while the link computes its
/// exact layout. The same mapping is handed to `write`, so every page reached
/// here removes a serialized shared-mapping write fault from the output path.
pub struct LayoutPrepopulate {
    control: std::sync::Arc<bald_output_populate::Control>,
    handle: Option<std::thread::JoinHandle<(std::fs::File, MmapMut)>>,
    cleanup_path: Option<PathBuf>,
    identity: FileIdentity,
    streaming_supported: bool,
    reused: bool,
}

impl LayoutPrepopulate {
    pub fn streaming_supported(&self) -> bool {
        self.streaming_supported
    }

    /// Existing regular outputs retain their bytes during background advice.
    /// Unsupported paths and filesystems retain the ordinary late-open path.
    /// A fresh output prepares no further than `limit` until `settle_at`.
    pub fn start(
        path: &Path,
        (len, limit): (usize, usize),
        workers: usize,
        allow_tmpfs: bool,
    ) -> Result<Option<Self>> {
        Self::start_impl(path, (len, limit), workers, true, allow_tmpfs)
    }

    /// Let preparation continue to `bytes`, typically the size the live
    /// input predicts, and stop there.
    pub fn settle_at(&self, bytes: usize) {
        self.control.settle_at(bytes);
    }

    pub fn hold_while_fast(&self, (bytes, bytes_per_second): (usize, usize)) {
        self.control.hold_while_fast(bytes, bytes_per_second);
    }

    /// Extend a growable reservation to `bytes`, a lower bound of the image.
    pub fn grow_to(&self, bytes: impl FnOnce() -> usize) {
        self.control.grow_to(bytes);
    }

    /// Sparse preparation, guarded by a generous free-space check.
    pub fn start_sparse(path: &Path, len: usize, workers: usize) -> Result<Option<Self>> {
        if !cfg!(target_os = "linux") {
            return Ok(None);
        }
        Self::start_impl(path, (len, len), workers, false, true)
    }

    fn start_impl(
        path: &Path,
        (len, limit): (usize, usize),
        workers: usize,
        reserve: bool,
        allow_tmpfs: bool,
    ) -> Result<Option<Self>> {
        #[cfg(not(target_os = "linux"))]
        let _ = reserve;
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o755);
        let (file, reused) = match options.open(path) {
            Ok(file) => (file, false),
            Err(_) => {
                #[cfg(target_os = "linux")]
                if reuse_in_place()
                    && let Ok(metadata) = std::fs::symlink_metadata(path)
                    && reusable_metadata(&metadata, OutputMode::Executable)
                    && metadata.len() > 0
                    && let Ok(file) = OpenOptions::new().read(true).write(true).open(path)
                    && reusable_handle(&file)
                {
                    (file, true)
                } else {
                    return Ok(None);
                }
                #[cfg(not(target_os = "linux"))]
                return Ok(None);
            }
        };
        let metadata = file.metadata()?;
        let Some(identity) = file_identity(&file, &metadata) else {
            drop(file);
            return Ok(None);
        };
        let cleanup = || {
            if !reused {
                remove_if_same_file(path, identity);
            }
        };
        // tmpfs reservation eagerly zeroes pages. Only large estimates have
        // enough subsequent layout work to hide sparse page population; keep
        // normal copy scheduling because these pages need no disk ordering.
        #[cfg(target_os = "linux")]
        let streaming_supported = prepopulate_supported_on_file_system(&file);
        #[cfg(not(target_os = "linux"))]
        let streaming_supported = true;
        if !streaming_supported && (reused || !allow_tmpfs || len < 512 << 20) {
            cleanup();
            return Ok(None);
        }
        let len = if reused {
            usize::try_from(metadata.len())
                .context("existing output exceeds address space")?
                .min(len)
        } else if !streaming_supported && len < 1024 << 20 {
            len / 2
        } else {
            len
        };
        #[cfg(target_os = "linux")]
        let reserve = reserve && streaming_supported;
        #[cfg(target_os = "linux")]
        if !reserve && !reused {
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
        if !reused && file.set_len(len as u64).is_err() {
            cleanup();
            return Ok(None);
        }
        // A giant fresh image may outgrow its first reservation: map far
        // past it, and let GC's lower bound extend the file (`grow_to`).
        #[cfg(target_os = "linux")]
        let grow = (!reused && reserve && len >= bald_output_populate::GROWABLE_MIN)
            .then(|| file.try_clone().ok())
            .flatten();
        #[cfg(not(target_os = "linux"))]
        let grow: Option<std::fs::File> = None;
        let mapped = match grow {
            Some(_) => unsafe {
                memmap2::MmapOptions::new()
                    .len(bald_output_populate::GROWABLE_SPAN)
                    .map_mut(&file)
            },
            None => unsafe { MmapMut::map_mut(&file) },
        };
        let Ok(map) = mapped else {
            cleanup();
            return Ok(None);
        };
        // Reused pages, and fresh ones past 1 GiB, dirty under one page-cache
        // lock; more than eight workers only spin.
        let cap = if reused || len >= 1 << 30 { 8 } else { 32 };
        // Wide requests are sized for fresh outputs; one worker prepares a
        // short reused output more completely than several.
        let workers = if reused && len < 512 << 20 && workers > 4 {
            1
        } else {
            workers.clamp(1, cap)
        };
        #[cfg(target_os = "linux")]
        let workers = if streaming_supported {
            workers
        } else {
            workers.min(if len >= 2 << 30 { 4 } else { 2 })
        };
        // A reused output's length is already the previous image's.
        let limit = if reused { len } else { limit };
        let control = std::sync::Arc::new(match grow {
            Some(file) => bald_output_populate::Control::growable(limit, len, file),
            None => bald_output_populate::Control::new(limit),
        });
        // Sparse preparation passed the free-space check; never reserve it.
        #[cfg(target_os = "linux")]
        if !reused && reserve {
            control.reserve_first(len);
        }
        let handle = bald_output_populate::start(file, map, control.clone(), workers, reused);
        Ok(Some(Self {
            control,
            handle: Some(handle),
            cleanup_path: Some(path.to_owned()),
            identity,
            streaming_supported: streaming_supported && !reused,
            reused,
        }))
    }

    pub fn finish(
        mut self,
        output_transaction: &OutputTransaction,
    ) -> Result<Option<(std::fs::File, MmapMut, bool)>> {
        self.control.stop();
        if let Some(handle) = self.handle.take() {
            let (file, map) = handle
                .join()
                .map_err(|_| anyhow::anyhow!("output prepopulate thread panicked"))?;
            if self.control.failed() {
                // Unreserved: dropping `self` removes the file for a plain open.
                return Ok(None);
            }
            // Hand the writer a mapping no longer than the file it sizes.
            let map = bald_output_populate::fit_to_file(&self.control, map);
            let path = self
                .cleanup_path
                .as_deref()
                .context("prepopulated output lost its cleanup path")?;
            if self.reused {
                let metadata = std::fs::symlink_metadata(path)?;
                if !reusable_metadata(&metadata, OutputMode::Executable)
                    || file_identity(&file, &metadata) != Some(self.identity)
                {
                    bail!("prepared reused output changed before writing");
                }
            }
            if let Err(error) = output_transaction.track_opened(path, &file) {
                drop(map);
                drop(file);
                return Err(error);
            }
            self.cleanup_path = None;
            return Ok(Some((file, map, self.reused)));
        }
        bail!("output prepopulate thread was already joined")
    }
}

#[cfg(target_os = "linux")]
const TMPFS_MAGIC: u64 = 0x0102_1994;

#[cfg(target_os = "linux")]
fn prepopulate_supported_for_type(file_system_type: u64) -> bool {
    file_system_type != TMPFS_MAGIC
}

#[cfg(target_os = "linux")]
/// Whether reserving output extents avoids eager RAM allocation and zeroing.
pub fn prepopulate_supported_on_file_system(file: &std::fs::File) -> bool {
    let mut information = std::mem::MaybeUninit::<libc::statfs>::uninit();
    let result = unsafe { libc::fstatfs(file.as_raw_fd(), information.as_mut_ptr()) };
    // Only a filesystem known to be tmpfs is excluded.
    result != 0
        || prepopulate_supported_for_type(unsafe { information.assume_init() }.f_type as u64)
}

impl Drop for LayoutPrepopulate {
    fn drop(&mut self) {
        self.control.stop();
        if let Some(handle) = self.handle.take() {
            drop(handle.join());
        }
        if !self.reused
            && let Some(path) = self.cleanup_path.take()
        {
            remove_if_same_file(&path, self.identity);
        }
    }
}

fn remove_if_same_file(path: &Path, identity: FileIdentity) {
    let same = std::fs::File::open(path).is_ok_and(|file| {
        file.metadata()
            .is_ok_and(|metadata| file_identity(&file, &metadata) == Some(identity))
    });
    if same {
        drop(std::fs::remove_file(path));
    }
}

/// Rename any existing output aside (an O_TRUNC open would stall while the kernel frees every
/// resident page) and open a fresh inode; the aside file is deleted after the parent process has
/// been released. See the caller's join: this runs concurrently with symbol collection.
pub fn open_output(path: &Path, transaction: &OutputTransaction) -> Result<(std::fs::File, bool)> {
    open_output_mode(path, transaction, OutputMode::Executable, true)
}

pub fn open_regular_output(
    path: &Path,
    transaction: &OutputTransaction,
) -> Result<(std::fs::File, bool)> {
    open_output_mode(path, transaction, OutputMode::Regular, true)
}

fn displaced_path(path: &Path) -> PathBuf {
    let mut candidate = path.as_os_str().to_owned();
    candidate.push(format!(".bald-old-{}", std::process::id()));
    let first = PathBuf::from(candidate);
    if !first.exists() {
        return first;
    }
    for suffix in 1u32.. {
        let mut candidate = path.as_os_str().to_owned();
        candidate.push(format!(".bald-old-{}-{suffix}", std::process::id()));
        let candidate = PathBuf::from(candidate);
        if !candidate.exists() {
            return candidate;
        }
    }
    unreachable!()
}

// Platform policy stays outside the shared replacement/transaction sequence.
#[cfg(unix)]
fn reusable_metadata(metadata: &std::fs::Metadata, mode: OutputMode) -> bool {
    metadata.is_file()
        && (mode == OutputMode::Regular || metadata.mode() & 0o7777 == 0o755)
        && metadata.nlink() == 1
}

#[cfg(windows)]
fn reusable_metadata(metadata: &std::fs::Metadata, _mode: OutputMode) -> bool {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
    metadata.is_file() && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
}

#[cfg(unix)]
fn reusable_handle(_file: &std::fs::File) -> bool {
    // Unix link count was checked in reusable_metadata.
    true
}

#[cfg(windows)]
fn reusable_handle(file: &std::fs::File) -> bool {
    windows_single_link(file)
}

fn open_output_mode(
    path: &Path,
    transaction: &OutputTransaction,
    mode: OutputMode,
    reuse: bool,
) -> Result<(std::fs::File, bool)> {
    // Reusing the existing file preserves allocated page-cache storage. The
    // caller restores the zero contract for bytes not covered by copy jobs.
    // Files that cannot be reused are renamed aside before creating a new
    // file; the transaction owns restoration and displaced-file cleanup.
    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        if reuse
            && reuse_in_place()
            && reusable_metadata(&metadata, mode)
            && let Ok(file) = OpenOptions::new().read(true).write(true).open(path)
            && reusable_handle(&file)
        {
            transaction.track_opened(path, &file)?;
            return Ok((file, true));
        }
        transaction.ensure_path_untracked(path)?;
        if !metadata.is_dir() {
            let temporary = displaced_path(path);
            std::fs::rename(path, &temporary)
                .with_context(|| format!("cannot replace output file {}", path.display()))?;
            transaction.record_displaced(path, temporary);
        }
    } else {
        transaction.ensure_path_untracked(path)?;
    }
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(true);
    #[cfg(unix)]
    options.mode(if mode == OutputMode::Executable {
        0o755
    } else {
        0o666
    });
    let file = options
        .open(path)
        .with_context(|| format!("cannot create output file {}", path.display()))?;
    transaction.track_opened(path, &file)?;
    Ok((file, false))
}

#[cfg(unix)]
fn file_identity(_file: &std::fs::File, metadata: &std::fs::Metadata) -> Option<FileIdentity> {
    Some(FileIdentity(metadata.dev(), metadata.ino()))
}

#[cfg(windows)]
fn file_identity(file: &std::fs::File, _metadata: &std::fs::Metadata) -> Option<FileIdentity> {
    bald_input_name::windows_file_identity(file)
        .map(|identity| FileIdentity(identity.device, identity.inode))
}

#[cfg(windows)]
fn windows_single_link(file: &std::fs::File) -> bool {
    bald_input_name::windows_file_identity(file).is_some_and(|identity| identity.links == 1)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn extent_reservation_skips_tmpfs() {
        assert!(!prepopulate_supported_for_type(TMPFS_MAGIC));
        assert!(prepopulate_supported_for_type(0xef53)); // ext2/3/4
        assert!(prepopulate_supported_for_type(0x5846_5342)); // XFS
    }
}

#[cfg(all(test, windows))]
mod windows_artifact_tests {
    use super::*;

    #[test]
    fn mapped_artifacts_are_readable_and_rollback_preserves_hardlink_peer() {
        let nonce = std::time::SystemTime::UNIX_EPOCH
            .elapsed()
            .unwrap()
            .as_nanos();
        let directory =
            std::env::temp_dir().join(format!("bald-pdb-map-{}-{nonce}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let peer = directory.join("peer.pdb");
        let output = directory.join("output.pdb");
        std::fs::write(&peer, b"previous pdb").unwrap();
        std::fs::hard_link(&peer, &output).unwrap();
        let mut bytes = vec![0u8; 64 * 1024 * 1024 + 117];
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = (i as u8).wrapping_mul(37);
        }
        let magic = b"Microsoft C/C++ MSF 7.00";
        bytes[..magic.len()].copy_from_slice(magic);
        let transaction = OutputTransaction::default();
        assert!(
            windows_local_mapping(&output, &std::fs::File::open(&output).unwrap()),
            "mapping regression requires local NTFS/ReFS temporary storage"
        );
        write_pdb_artifact(&output, bytes.len(), &transaction, &mut |out| {
            out.copy_from_slice(&bytes);
            Ok(())
        })
        .unwrap();
        assert_eq!(std::fs::read(&output).unwrap(), bytes);
        assert_eq!(std::fs::read(&peer).unwrap(), b"previous pdb");
        transaction.rollback().unwrap();
        assert_eq!(std::fs::read(&output).unwrap(), b"previous pdb");
        let transaction = OutputTransaction::default();
        write_file(&output, &bytes, &transaction, OutputMode::Regular).unwrap();
        assert_eq!(std::fs::read(&output).unwrap(), bytes);
        assert_eq!(std::fs::read(&peer).unwrap(), b"previous pdb");
        transaction.rollback().unwrap();
        assert_eq!(std::fs::read(&output).unwrap(), b"previous pdb");
        let transaction = OutputTransaction::default();
        assert!(
            write_pdb_artifact(&output, bytes.len(), &transaction, &mut |out| {
                out[..magic.len()].copy_from_slice(magic);
                anyhow::bail!("injected population failure")
            })
            .is_err()
        );
        transaction.rollback().unwrap();
        assert_eq!(std::fs::read(&output).unwrap(), b"previous pdb");
        assert_eq!(std::fs::read(&peer).unwrap(), b"previous pdb");
        // Reusing a single-link output must replace every byte and truncate
        // stale tails, including when both versions take the mapped path.
        std::fs::remove_file(&output).unwrap();
        let transaction = OutputTransaction::default();
        write_file(&output, &bytes, &transaction, OutputMode::Regular).unwrap();
        transaction.commit();
        bytes.truncate(bytes.len() - 113);
        bytes.fill(0xa7);
        let transaction = OutputTransaction::default();
        write_file(&output, &bytes, &transaction, OutputMode::Regular).unwrap();
        transaction.commit();
        assert_eq!(std::fs::read(&output).unwrap(), bytes);
        std::fs::remove_dir_all(directory).unwrap();
    }
}

#[cfg(test)]
mod replacement_tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn input_and_output_identity_agree_for_hardlinks() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("output");
        let peer = directory.path().join("peer");
        std::fs::write(&path, b"original").unwrap();
        std::fs::hard_link(&path, &peer).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let metadata = file.metadata().unwrap();
        let input = bald_input_name::file_identity(&file, &metadata).unwrap();
        let output = file_identity(&file, &metadata).unwrap();
        assert_eq!(output, FileIdentity(input.device, input.inode));
        let peer = std::fs::File::open(&peer).unwrap();
        assert_eq!(
            file_identity(&peer, &peer.metadata().unwrap()),
            Some(output)
        );
        assert!(!windows_single_link(&file));
        drop(peer);
        std::fs::remove_file(directory.path().join("peer")).unwrap();
        assert!(windows_single_link(&file));
    }

    #[test]
    fn regular_file_reuse_and_hardlink_replacement() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("output");
        let peer = directory.path().join("peer");
        std::fs::write(&path, b"original").unwrap();
        let transaction = OutputTransaction::default();
        let (file, reused) = open_regular_output(&path, &transaction).unwrap();
        assert!(reused);
        drop(file);
        transaction.commit();

        std::fs::hard_link(&path, &peer).unwrap();
        let transaction = OutputTransaction::default();
        write_file(&path, b"replacement", &transaction, OutputMode::Regular).unwrap();
        assert_eq!(std::fs::read(&peer).unwrap(), b"original");
        assert_eq!(std::fs::read(&path).unwrap(), b"replacement");
        transaction.rollback().unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"original");
        assert_eq!(std::fs::read(&peer).unwrap(), b"original");
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 2);
    }

    #[test]
    fn directory_failure_preserves_existing_contents() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("output");
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("keep"), b"original").unwrap();
        let transaction = OutputTransaction::default();
        assert!(open_regular_output(&path, &transaction).is_err());
        transaction.rollback().unwrap();
        assert_eq!(std::fs::read(path.join("keep")).unwrap(), b"original");
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_and_nonexecutable_modes_are_replaced() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("output");
        let peer = directory.path().join("peer");
        std::fs::write(&peer, b"original").unwrap();
        symlink(&peer, &path).unwrap();
        let transaction = OutputTransaction::default();
        write_file(&path, b"replacement", &transaction, OutputMode::Regular).unwrap();
        assert!(!std::fs::symlink_metadata(&path).unwrap().is_symlink());
        assert_eq!(std::fs::read(&peer).unwrap(), b"original");
        transaction.rollback().unwrap();
        assert!(std::fs::symlink_metadata(&path).unwrap().is_symlink());

        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"original").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let transaction = OutputTransaction::default();
        let (file, reused) = open_output(&path, &transaction).unwrap();
        assert!(!reused);
        drop(file);
        transaction.rollback().unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read(&path).unwrap(), b"original");
    }
}
