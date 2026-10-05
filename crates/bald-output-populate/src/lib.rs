//! Background preparation of writable output pages without changing old bytes.
use memmap2::MmapMut;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// Shared with the preparing workers: when to stop, and how far they may go.
///
/// The output size is only an estimate until the link knows its live input,
/// and preparing past the final size costs twice: its pages count against
/// memory, and truncating them back is serial. Workers wait at `limit`
/// until it is raised or they are stopped.
/// Reservations at least this large may grow past their estimate.
pub const GROWABLE_MIN: usize = 2 << 30;
/// Address space mapped for a growable reservation; only the file's length
/// is ever touched.
pub const GROWABLE_SPAN: usize = 64 << 30;

pub struct Control {
    stop: AtomicBool,
    limit: AtomicUsize,
    /// See [`Self::hold_while_fast`]; `usize::MAX` when there is none.
    fast_hold: AtomicUsize,
    fast_rate: AtomicUsize,
    /// Bytes the file backs. A growable mapping extends past the file, and
    /// workers never fault beyond its end.
    end: AtomicUsize,
    /// The size [`Self::grow_to`] asked for and a worker has yet to apply.
    requested: AtomicUsize,
    /// See [`Self::reserve_first`]; zero when there is none.
    reserve: AtomicUsize,
    failed: AtomicBool,
    grow: Option<std::sync::Mutex<std::fs::File>>,
    /// The file offset the mapping starts at; [`Self::extend`] sizes the
    /// file past it.
    base: u64,
}

impl Control {
    pub fn new(limit: usize) -> Self {
        Self {
            stop: AtomicBool::new(false),
            limit: AtomicUsize::new(limit),
            fast_hold: AtomicUsize::new(usize::MAX),
            fast_rate: AtomicUsize::new(0),
            end: AtomicUsize::new(usize::MAX),
            requested: AtomicUsize::new(0),
            reserve: AtomicUsize::new(0),
            failed: AtomicBool::new(false),
            grow: None,
            base: 0,
        }
    }

    /// For a mapping longer than its file, which is `file_len` bytes long:
    /// [`Self::grow_to`] extends the file, and with it the prepared range.
    pub fn growable(limit: usize, file_len: usize, file: std::fs::File) -> Self {
        Self::growable_at(0, limit, file_len, file)
    }

    /// [`Self::growable`] for a mapping that starts `base` bytes into its
    /// file: `file_len` and every size are then counted from `base`.
    pub fn growable_at(base: u64, limit: usize, file_len: usize, file: std::fs::File) -> Self {
        Self {
            end: AtomicUsize::new(file_len),
            grow: Some(std::sync::Mutex::new(file)),
            base,
            ..Self::new(limit)
        }
    }

    /// The bytes the file backs, if the mapping can grow past them.
    pub fn file_len(&self) -> Option<usize> {
        self.grow
            .is_some()
            .then(|| self.end.load(Ordering::Acquire))
    }

    /// Extend a growable mapping's file to `bytes` (reserving its blocks) so
    /// preparation can continue there. The caller must know the image needs
    /// at least that many bytes: pages past its final size are truncated
    /// again, serially.
    /// `bytes` is only evaluated for a growable mapping. A preparing worker
    /// extends the file once it reaches the old end: the `fallocate` took
    /// 80 ms on Clang debug's 1.8 GB growth, with every link worker idle.
    pub fn grow_to(&self, bytes: impl FnOnce() -> usize) {
        if self.grow.is_some() {
            self.requested.fetch_max(bytes(), Ordering::AcqRel);
        }
    }

    /// Perform a pending [`Self::grow_to`].
    fn extend(&self) {
        let Some(file) = &self.grow else {
            return;
        };
        let file = file
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let end = self.end.load(Ordering::Acquire);
        let bytes = self.requested.load(Ordering::Acquire);
        if bytes <= end || self.stopped() {
            return;
        }
        if file.set_len(self.base + bytes as u64).is_err() {
            // Stop asking; preparation keeps the range it has.
            self.requested.store(end, Ordering::Release);
            return;
        }
        #[cfg(target_os = "linux")]
        // SAFETY: a plain allocation request on an owned file descriptor.
        unsafe {
            use std::os::fd::AsRawFd;
            libc::fallocate(
                file.as_raw_fd(),
                0,
                (self.base + end as u64) as libc::off_t,
                (bytes - end) as libc::off_t,
            );
        }
        self.end.store(bytes, Ordering::Release);
    }

    /// Reserve the file's first `bytes` before preparing any page, on the
    /// preparing thread: a 2 GiB fallocate held Clang debug's link thread
    /// for 62 ms. Without the reservation a full disk would fault a page
    /// with SIGBUS, so a failed one prepares nothing (see [`Self::failed`]).
    pub fn reserve_first(&self, bytes: usize) {
        self.reserve.store(bytes, Ordering::Release);
    }

    /// Whether [`Self::reserve_first`] failed; the mapping is then unusable.
    pub fn failed(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::Release);
    }

    fn stopped(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }

    /// Let workers prepare up to `bytes` and no further: a held reservation
    /// continues, and one priced past its image stops early.
    pub fn settle_at(&self, bytes: usize) {
        self.fast_hold.store(usize::MAX, Ordering::Release);
        self.limit.store(bytes, Ordering::Release);
    }

    /// Pause a fresh output's preparation at `bytes` until it settles, but
    /// only if preparation reaches `bytes` at `bytes_per_second` or faster
    /// (counted from its start). Pages past the image are truncated again,
    /// serially, and fast preparation outruns the estimate; slow preparation
    /// would catch up late.
    pub fn hold_while_fast(&self, bytes: usize, bytes_per_second: usize) {
        self.fast_rate.store(bytes_per_second, Ordering::Relaxed);
        self.fast_hold.store(bytes, Ordering::Release);
    }
}

/// Shrink a growable mapping to the file it maps, in place: the prepared
/// pages stay mapped. Other mappings are returned as they are.
pub fn fit_to_file(control: &Control, map: MmapMut) -> MmapMut {
    #[cfg(target_os = "linux")]
    if let Some(file_len) = control.file_len() {
        let mut map = map;
        // SAFETY: the preparing workers have joined; no views of the
        // mapping's bytes are live, and shrinking never moves it.
        let _ = unsafe { map.remap(file_len, memmap2::RemapOptions::new()) };
        return map;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = control;
    map
}

pub fn start(
    file: std::fs::File,
    mut map: MmapMut,
    control: Arc<Control>,
    workers: usize,
    reused: bool,
) -> std::thread::JoinHandle<(std::fs::File, MmapMut)> {
    let page_size = page_size();
    let started = std::time::Instant::now();
    std::thread::spawn(move || {
        #[cfg(target_os = "linux")]
        if let reserve @ 1.. = control.reserve.load(Ordering::Acquire) {
            use std::os::fd::AsRawFd;
            // SAFETY: a plain allocation request on an owned file descriptor.
            if unsafe { libc::fallocate(file.as_raw_fd(), 0, 0, reserve as libc::off_t) } != 0 {
                control.failed.store(true, Ordering::Release);
                return (file, map);
            }
        }
        const CHUNK: usize = 2 << 20;
        let len = map.len();
        let address = map.as_mut_ptr() as usize;
        let next = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for _ in 0..workers {
                let next = &next;
                let control = &control;
                scope.spawn(move || {
                    loop {
                        if control.stopped() {
                            break;
                        }
                        let off = next.load(Ordering::Relaxed);
                        if off >= len {
                            break;
                        }
                        if off >= control.end.load(Ordering::Acquire)
                            && control.requested.load(Ordering::Acquire)
                                > control.end.load(Ordering::Acquire)
                        {
                            control.extend();
                        }
                        let bound = control
                            .limit
                            .load(Ordering::Acquire)
                            .min(control.end.load(Ordering::Acquire));
                        let hold = control.fast_hold.load(Ordering::Acquire);
                        if off >= hold && !reused {
                            // Decide once: a paused worker's rate only falls.
                            let rate = hold as f64 / started.elapsed().as_secs_f64();
                            if rate < control.fast_rate.swap(0, Ordering::Relaxed) as f64 {
                                control.fast_hold.store(usize::MAX, Ordering::Release);
                            }
                        }
                        if off >= bound.min(if reused { usize::MAX } else { hold }) {
                            std::thread::sleep(std::time::Duration::from_micros(200));
                            continue;
                        }
                        if next
                            .compare_exchange_weak(
                                off,
                                off + CHUNK,
                                Ordering::Relaxed,
                                Ordering::Relaxed,
                            )
                            .is_err()
                        {
                            continue;
                        }
                        // Never past the file: a chunk claimed below its end
                        // stops there, rather than at a page it does not back.
                        let end = (off + CHUNK)
                            .min(len)
                            .min(control.end.load(Ordering::Acquire));
                        if reused {
                            #[cfg(target_os = "linux")]
                            // SAFETY: the map remains owned by this thread until
                            // all workers join. Advice preserves existing bytes;
                            // disjoint chunks stay inside the file mapping.
                            unsafe {
                                libc::madvise(
                                    (address + off) as *mut _,
                                    end - off,
                                    libc::MADV_POPULATE_WRITE,
                                );
                            }
                        } else {
                            let mut page = off;
                            while page < end {
                                if page != off
                                    && (page - off).is_multiple_of(64 << 10)
                                    && control.stopped()
                                {
                                    break;
                                }
                                // SAFETY: a newly extended file contains zero;
                                // the queue gives each worker disjoint pages and
                                // the mapping is not exposed until they join.
                                unsafe {
                                    ((address + page) as *mut u8).write_volatile(0);
                                }
                                page += page_size;
                            }
                        }
                    }
                });
            }
        });
        (file, map)
    })
}

#[cfg(unix)]
pub fn page_size() -> usize {
    // SAFETY: sysconf takes no pointers.
    unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(1) as usize
}

#[cfg(windows)]
pub fn page_size() -> usize {
    use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};
    // SAFETY: GetSystemInfo fills the zeroed record it is given.
    let mut information = unsafe { std::mem::zeroed::<SYSTEM_INFO>() };
    unsafe { GetSystemInfo(&mut information) };
    (information.dwPageSize as usize).max(1)
}
