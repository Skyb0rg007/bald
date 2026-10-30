//! Early output preparation: reserve and fault an estimated output, at its
//! working file (see `bald_output_stage`), while the link computes its exact
//! layout.

use anyhow::{Context, Result, bail};
use bald_error::implementation::integer_context as int_context;
use bald_output_io::OutputTransaction;
use bald_output_stage::staging::Staging;
use memmap2::MmapMut;
use std::fs::OpenOptions;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(target_os = "linux")]
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

/// Reserve and fault an estimated fresh output while the link computes its
/// exact layout. The same mapping is handed to `write`, so every page reached
/// here removes a serialized shared-mapping write fault from the output path.
pub struct LayoutPrepopulate {
    control: std::sync::Arc<bald_output_populate::Control>,
    handle: Option<bald_output_populate::preparation::Preparation>,
    /// The final path, until `finish` hands the output to a transaction.
    cleanup_path: Option<PathBuf>,
    /// The staging of the link this output belongs to.
    staging: Staging,
    /// Where the output is prepared (see `bald_output_stage`).
    working: PathBuf,
    identity: bald_output_stage::FileIdentity,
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
        staging: &Staging,
        path: &Path,
        (len, limit): (usize, usize),
        workers: usize,
        allow_tmpfs: bool,
    ) -> Result<Option<Self>> {
        Self::start_impl(
            staging,
            path,
            (len, limit),
            workers,
            true,
            allow_tmpfs,
            false,
        )
    }

    /// Reserve an output now but start faulting pages after `resume`.
    /// Small and giant reused outputs retain ordinary early overlap.
    pub fn start_deferred(
        staging: &Staging,
        path: &Path,
        span: (usize, usize),
        workers: usize,
        allow_tmpfs: bool,
    ) -> Result<Option<Self>> {
        Self::start_impl(staging, path, span, workers, true, allow_tmpfs, true)
    }

    pub fn resume(&self) {
        self.control.resume();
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
    pub fn start_sparse(
        staging: &Staging,
        path: &Path,
        len: usize,
        workers: usize,
    ) -> Result<Option<Self>> {
        if !cfg!(target_os = "linux") {
            return Ok(None);
        }
        Self::start_impl(staging, path, (len, len), workers, false, true, false)
    }

    fn start_impl(
        staging: &Staging,
        path: &Path,
        (len, limit): (usize, usize),
        workers: usize,
        reserve: bool,
        allow_tmpfs: bool,
        deferred: bool,
    ) -> Result<Option<Self>> {
        if bald_execution::embedded() || staging.prefers_fresh_sparse() {
            return Ok(None);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = reserve;
        // Prepared at the working file, as `open_staged` opens it: an output
        // that may be reused is renamed there, else a fresh file is created.
        let Some(working) = staging.working_path(path) else {
            return Ok(None);
        };
        staging.clear_leftovers(path, &working);
        let (file, reused) = match std::fs::symlink_metadata(path) {
            Ok(metadata) if metadata.is_dir() => return Ok(None),
            Ok(metadata)
                if cfg!(target_os = "linux")
                    && bald_output_stage::reusable_metadata(&metadata, true)
                    && metadata.len() > 0 =>
            {
                let Ok(file) = OpenOptions::new().read(true).write(true).open(path) else {
                    return Ok(None);
                };
                if !bald_output_stage::reusable_handle(&file) || !staging.may_overwrite(&file) {
                    return Self::fresh(
                        staging,
                        path,
                        working,
                        (len, limit),
                        workers,
                        reserve,
                        allow_tmpfs,
                        deferred,
                    );
                }
                let change = bald_output_stage::cleanup::WorkingFileGuard::new()?;
                if std::fs::rename(path, &working).is_err() {
                    drop(change);
                    return Self::fresh(
                        staging,
                        path,
                        working,
                        (len, limit),
                        workers,
                        reserve,
                        allow_tmpfs,
                        deferred,
                    );
                }
                staging.stage(path, &working);
                drop(change);
                (file, true)
            }
            _ => {
                return Self::fresh(
                    staging,
                    path,
                    working,
                    (len, limit),
                    workers,
                    reserve,
                    allow_tmpfs,
                    deferred,
                );
            }
        };
        Self::prepare(
            staging,
            path,
            working,
            file,
            reused,
            (len, limit),
            workers,
            reserve,
            allow_tmpfs,
            deferred,
        )
    }

    /// Prepare a fresh working file for `path`.
    #[expect(
        clippy::too_many_arguments,
        reason = "the fresh output and its preparation policy stay explicit"
    )]
    fn fresh(
        staging: &Staging,
        path: &Path,
        working: PathBuf,
        span: (usize, usize),
        workers: usize,
        reserve: bool,
        allow_tmpfs: bool,
        deferred: bool,
    ) -> Result<Option<Self>> {
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o777);
        let change = bald_output_stage::cleanup::WorkingFileGuard::new()?;
        match options.open(&working) {
            Ok(file) => {
                staging.stage(path, &working);
                drop(change);
                Self::prepare(
                    staging,
                    path,
                    working,
                    file,
                    false,
                    span,
                    workers,
                    reserve,
                    allow_tmpfs,
                    deferred,
                )
            }
            Err(_) => Ok(None),
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "the opened output and the preparation request stay explicit"
    )]
    fn prepare(
        staging: &Staging,
        path: &Path,
        working: PathBuf,
        file: std::fs::File,
        reused: bool,
        (len, limit): (usize, usize),
        workers: usize,
        reserve: bool,
        allow_tmpfs: bool,
        deferred: bool,
    ) -> Result<Option<Self>> {
        #[cfg(not(target_os = "linux"))]
        let _ = reserve;
        let metadata = file.metadata()?;
        let identity = bald_output_stage::file_identity(&file, &metadata);
        let cleanup = || abandon(staging, path, &working, reused, identity);
        let Some(identity) = identity else {
            drop(file);
            cleanup();
            return Ok(None);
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
                .map_err(|e| int_context(e, "existing output exceeds address space"))?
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
        // Preparation overlaps foreground expansion and layout. Avoid
        // oversubscribing the measured eight-core host with page-fault work.
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        let workers = compact_preparation_workers(workers, len, reused);
        // A reused output's length is already the previous image's.
        let limit = if reused { len } else { limit };
        let control = match grow {
            Some(file) => bald_output_populate::Control::growable(limit, len, file),
            None => bald_output_populate::Control::new(limit),
        };
        // The caller defers only a fully occupied compact host. Mid-sized
        // reused maps contend with input mappings; giant maps need the lead
        // time and small maps retain ordinary overlap.
        let reused_window = (512 << 20..bald_output_populate::GROWABLE_MIN).contains(&len);
        // The reservation may be capped below the old image. Route by the
        // image itself so a small estimate cannot disable preparation of a
        // large, ineligible output.
        let old_size = usize::try_from(metadata.len()).unwrap_or(usize::MAX);
        let compare = bald_output_compare_policy::enabled(old_size, reused);
        let control = std::sync::Arc::new(if deferred && (!reused || reused_window) {
            control.with_deferred_start()
        } else {
            control
        });
        // Sparse preparation passed the free-space check; never reserve it.
        #[cfg(target_os = "linux")]
        if !reused && reserve {
            control.reserve_first(len);
        }
        let handle = if compare {
            // Comparisons fault readable prefix pages only when needed, after
            // input processing. Retain ownership without starting a worker.
            bald_output_populate::preparation::Preparation::Mapped(file, map)
        } else {
            bald_output_populate::preparation::Preparation::Worker(bald_output_populate::start(
                file,
                map,
                control.clone(),
                workers,
                reused,
            ))
        };
        Ok(Some(Self {
            control,
            handle: Some(handle),
            cleanup_path: Some(path.to_owned()),
            staging: staging.clone(),
            working,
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
            let metadata = std::fs::symlink_metadata(&self.working)?;
            if bald_output_stage::file_identity(&file, &metadata) != Some(self.identity) {
                bail!("prepared output changed before writing");
            }
            if let Err(error) = output_transaction.track_staged(path, &self.working, &file) {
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

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn compact_preparation_workers(workers: usize, len: usize, reused: bool) -> usize {
    if reused || len > 256 << 20 || workers <= 2 || rayon::current_thread_index().is_none() {
        return workers;
    }
    let foreground = rayon::current_num_threads();
    if foreground.saturating_add(workers) <= 8 {
        return workers;
    }
    let topology = bald_pool_topology::TopologySnapshot::current();
    compact_worker_budget(
        workers,
        foreground,
        len,
        reused,
        topology.logical_cpus(),
        topology.logical_per_core(),
        topology.performance_cores(),
    )
}

#[cfg(all(target_os = "linux", any(test, target_arch = "x86_64")))]
fn compact_worker_budget(
    workers: usize,
    foreground: usize,
    len: usize,
    reused: bool,
    cpus: usize,
    siblings: usize,
    performance: Option<usize>,
) -> usize {
    if !reused
        && len <= 256 << 20
        && cpus == 8
        && siblings == 1
        && performance.is_none()
        && foreground.saturating_add(workers) > cpus
    {
        workers.min(2)
    } else {
        workers
    }
}

impl Drop for LayoutPrepopulate {
    fn drop(&mut self) {
        self.control.stop();
        if let Some(handle) = self.handle.take() {
            drop(handle.join());
        }
        if let Some(path) = self.cleanup_path.take() {
            abandon(
                &self.staging,
                &path,
                &self.working,
                self.reused,
                Some(self.identity),
            );
        }
    }
}

/// Undo an unused preparation: a reused output goes back, untouched, to
/// `path`; a fresh working file is removed.
fn abandon(
    staging: &Staging,
    path: &Path,
    working: &Path,
    reused: bool,
    identity: Option<bald_output_stage::FileIdentity>,
) {
    staging.unstage(path);
    // Only ever this preparation's own file: another may have replaced it.
    let ours = |identity: bald_output_stage::FileIdentity| {
        std::fs::File::open(working).is_ok_and(|file| {
            file.metadata()
                .is_ok_and(|md| bald_output_stage::file_identity(&file, &md) == Some(identity))
        })
    };
    match identity {
        Some(identity) if reused && ours(identity) => {
            if std::fs::symlink_metadata(path).is_err() {
                let _ = std::fs::rename(working, path);
            }
        }
        Some(identity) if !reused => bald_output_stage::remove_if_same_file(working, identity),
        _ => {}
    }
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

    #[test]
    fn background_budget_preserves_host_and_workload_boundaries() {
        for foreground in [1usize, 2, 4, 6, 8, 16] {
            for workers in [1usize, 2, 4, 8, 16, 32] {
                let budget = |len, reused, cpus, siblings, performance| {
                    super::compact_worker_budget(
                        workers,
                        foreground,
                        len,
                        reused,
                        cpus,
                        siblings,
                        performance,
                    )
                };
                let expected = if foreground + workers > 8 {
                    workers.min(2)
                } else {
                    workers
                };
                assert_eq!(budget(256 << 20, false, 8, 1, None), expected);
                assert_eq!(budget((256 << 20) + 1, false, 8, 1, None), workers);
                assert_eq!(budget(64 << 20, true, 8, 1, None), workers);
                for cpus in [1, 2, 4, 7, 9, 16, 24, 32, 48, 96] {
                    assert_eq!(budget(64 << 20, false, cpus, 1, None), workers);
                }
                assert_eq!(budget(64 << 20, false, 8, 2, None), workers);
                assert_eq!(budget(64 << 20, false, 8, 1, Some(8)), workers);
            }
        }
    }
}
