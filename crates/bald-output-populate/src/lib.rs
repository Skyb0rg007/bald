//! Background preparation of writable output pages without changing old bytes.
pub mod preparation;

use memmap2::MmapMut;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};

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
    /// Fault a fresh file's pages in by reading them: see [`Self::reading`].
    reading: AtomicBool,
    deferred_start: AtomicBool,
    /// Wait for the layout to release another range without polling. The
    /// mutex pairs the predicate check with notification, preventing lost wakes.
    progress: (Mutex<()>, Condvar),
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
            reading: AtomicBool::new(false),
            deferred_start: AtomicBool::new(false),
            progress: (Mutex::new(()), Condvar::new()),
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
        Self { end: AtomicUsize::new(file_len), grow: Some(std::sync::Mutex::new(file)), base, ..Self::new(limit) }
    }

    /// The bytes the file backs, if the mapping can grow past them.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn file_len(&self) -> Option<usize> {
        self.grow.is_some().then(|| self.end.load(Ordering::Acquire))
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
            self.notify_progress();
        }
    }

    /// Perform a pending [`Self::grow_to`].
    fn extend(&self) {
        let Some(file) = &self.grow else {
            return;
        };
        let file = file.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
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
            libc::fallocate(file.as_raw_fd(), 0, (self.base + end as u64) as libc::off_t, (bytes - end) as libc::off_t);
        }
        self.end.store(bytes, Ordering::Release);
        self.notify_progress();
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
        self.notify_progress();
    }

    fn stopped(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }

    /// Let workers prepare up to `bytes` and no further: a held reservation
    /// continues, and one priced past its image stops early.
    pub fn settle_at(&self, bytes: usize) {
        self.fast_hold.store(usize::MAX, Ordering::Release);
        self.limit.store(bytes, Ordering::Release);
        self.notify_progress();
    }

    /// Pause a fresh output's preparation at `bytes` until it settles, but
    /// only if preparation reaches `bytes` at `bytes_per_second` or faster
    /// (counted from its start). Pages past the image are truncated again,
    /// serially, and fast preparation outruns the estimate; slow preparation
    /// would catch up late.
    pub fn hold_while_fast(&self, bytes: usize, bytes_per_second: usize) {
        self.fast_rate.store(bytes_per_second, Ordering::Relaxed);
        self.fast_hold.store(bytes, Ordering::Release);
        self.notify_progress();
    }

    /// Fault a fresh file's pages in by reading them: a page then written
    /// is stored, and one never written (an `--incremental` image's room)
    /// stays a hole, its page clean.
    pub fn reading(self) -> Self {
        self.reading.store(true, Ordering::Relaxed);
        self
    }

    /// Defer worker creation until `resume`; reserve the file first as usual.
    /// Consuming the controller restricts this to its initialization.
    pub fn with_deferred_start(self) -> Self {
        self.deferred_start.store(true, Ordering::Relaxed);
        self
    }

    pub fn resume(&self) {
        if self.deferred_start.swap(false, Ordering::Release) {
            self.notify_progress();
        }
    }

    fn wait_for_start(&self) {
        let guard = self.progress.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let _guard = self
            .progress
            .1
            .wait_while(guard, |_| self.deferred_start.load(Ordering::Acquire) && !self.stopped())
            .unwrap_or_else(std::sync::PoisonError::into_inner);
    }

    fn notify_progress(&self) {
        let _guard = self.progress.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        self.progress.1.notify_all();
    }

    fn wait_for_progress(&self, off: usize, reused: bool) {
        let guard = self.progress.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let _guard = self
            .progress
            .1
            .wait_while(guard, |_| {
                let end = self.end.load(Ordering::Acquire);
                let hold = if reused { usize::MAX } else { self.fast_hold.load(Ordering::Acquire) };
                !self.stopped()
                    && off >= self.limit.load(Ordering::Acquire).min(end).min(hold)
                    && !(off >= end && self.requested.load(Ordering::Acquire) > end)
            })
            .unwrap_or_else(std::sync::PoisonError::into_inner);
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

/// The data the file holds in `start..end`, as its file system reports it
/// (dirty pages of a mapping included); `None` where it cannot say.
#[cfg(target_os = "linux")]
pub fn stored_extents(file: &std::fs::File, start: usize, end: usize) -> Option<Vec<(usize, usize)>> {
    use std::os::fd::AsRawFd as _;
    let fd = file.as_raw_fd();
    let (first, last) = (libc::off_t::try_from(start).ok()?, libc::off_t::try_from(end).ok()?);
    // SAFETY: seeks on an open descriptor; its position is put back below.
    let position = unsafe { libc::lseek(fd, 0, libc::SEEK_CUR) };
    let mut extents = Vec::new();
    let mut at = first;
    let complete = loop {
        // SAFETY: as above.
        let data = unsafe { libc::lseek(fd, at, libc::SEEK_DATA) };
        if data < 0 {
            // No data from `at` to the end of the file.
            break std::io::Error::last_os_error().raw_os_error() == Some(libc::ENXIO);
        }
        if data >= last {
            break true;
        }
        // SAFETY: as above.
        let hole = unsafe { libc::lseek(fd, data, libc::SEEK_HOLE) };
        if hole <= data {
            break false;
        }
        extents.push((data.max(first) as usize, hole.min(last) as usize));
        if hole >= last {
            break true;
        }
        at = hole;
    };
    if position >= 0 {
        // SAFETY: as above.
        unsafe { libc::lseek(fd, position, libc::SEEK_SET) };
    }
    complete.then_some(extents)
}

#[cfg(not(target_os = "linux"))]
pub fn stored_extents(_file: &std::fs::File, _start: usize, _end: usize) -> Option<Vec<(usize, usize)>> {
    None
}

static ZEROS: [u8; 4096] = [0; 4096];

pub fn start(
    file: std::fs::File,
    mut map: MmapMut,
    control: Arc<Control>,
    workers: usize,
    reused: bool,
) -> std::thread::JoinHandle<(std::fs::File, MmapMut)> {
    let page_size = page_size();
    let started = std::time::Instant::now();
    let deferred = control.deferred_start.load(Ordering::Relaxed);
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
        control.wait_for_start();
        if control.stopped() {
            return (file, map);
        }
        // Preserve the original rate clock for ordinary preparation. A
        // deferred worker's throughput excludes its intentional startup wait.
        let started = if deferred { std::time::Instant::now() } else { started };
        const CHUNK: usize = 2 << 20;
        let len = map.len();
        // What a reused output does not store (an `--incremental` link's
        // room after its debug sections) is not prepared: the next image
        // leaves it empty too, and a prepared page is one to write out.
        let stored = reused.then(|| stored_extents(&file, 0, len)).flatten();
        let stored = stored.as_deref();
        let address = map.as_mut_ptr() as usize;
        let next = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for _ in 0..workers {
                let next = &next;
                let control = &control;
                let empty = move |off: usize, end: usize| {
                    stored.is_some_and(|stored| {
                        let after = stored.partition_point(|&(_, stop)| stop <= off);
                        stored.get(after).is_none_or(|&(start, _)| start >= end)
                    })
                };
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
                            && control.requested.load(Ordering::Acquire) > control.end.load(Ordering::Acquire)
                        {
                            control.extend();
                        }
                        let bound = control.limit.load(Ordering::Acquire).min(control.end.load(Ordering::Acquire));
                        let hold = control.fast_hold.load(Ordering::Acquire);
                        if off >= hold && !reused {
                            // Decide once: a paused worker's rate only falls.
                            let rate = hold as f64 / started.elapsed().as_secs_f64();
                            if rate < control.fast_rate.swap(0, Ordering::Relaxed) as f64 {
                                control.fast_hold.store(usize::MAX, Ordering::Release);
                                control.notify_progress();
                            }
                        }
                        if off >= bound.min(if reused { usize::MAX } else { hold }) {
                            control.wait_for_progress(off, reused);
                            continue;
                        }
                        if next.compare_exchange_weak(off, off + CHUNK, Ordering::Relaxed, Ordering::Relaxed).is_err() {
                            continue;
                        }
                        // Never past the file: a chunk claimed below its end
                        // stops there, rather than at a page it does not back.
                        let end = (off + CHUNK).min(len).min(control.end.load(Ordering::Acquire));
                        // Nor is what it stores as zeros: room an earlier
                        // link cleared, or that something read since.
                        // SAFETY: inside the mapping, which nothing writes
                        // until these workers join.
                        let zeros = || unsafe { std::slice::from_raw_parts((address + off) as *const u8, end - off) };
                        // (A page at a time against one of zeros: byte by
                        // byte, 43 MiB of room took 59 ms of a link's cores.)
                        let clear = || zeros().chunks(ZEROS.len()).all(|page| *page == ZEROS[..page.len()]);
                        if reused && (empty(off, end) || clear()) {
                            continue;
                        }
                        if reused {
                            #[cfg(target_os = "linux")]
                            // SAFETY: the map remains owned by this thread until
                            // all workers join. Advice preserves existing bytes;
                            // disjoint chunks stay inside the file mapping.
                            unsafe {
                                libc::madvise((address + off) as *mut _, end - off, libc::MADV_POPULATE_WRITE);
                            }
                        } else {
                            let mut page = off;
                            while page < end {
                                if page != off && (page - off).is_multiple_of(64 << 10) && control.stopped() {
                                    break;
                                }
                                // SAFETY: a newly extended file contains zero;
                                // the queue gives each worker disjoint pages and
                                // the mapping is not exposed until they join.
                                unsafe {
                                    if control.reading.load(Ordering::Relaxed) {
                                        ((address + page) as *const u8).read_volatile();
                                    } else {
                                        ((address + page) as *mut u8).write_volatile(0);
                                    }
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
pub(crate) fn page_size() -> usize {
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

/// Prefault only the suffix that metadata writers will overwrite.
///
/// # Safety
/// `address..address+len` must be a writable mapping retained until the
/// returned thread joins. `tail` must be in bounds. Advice changes page
/// preparation, not byte contents, and may overlap disjoint output writers.
pub unsafe fn spawn_tail_write(
    address: usize,
    len: usize,
    tail: usize,
    stop: Arc<AtomicBool>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        #[cfg(target_os = "linux")]
        {
            const CHUNK: usize = 2 << 20;
            let page = page_size();
            let mut offset = tail - tail % page;
            while offset < len {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let size = CHUNK.min(len - offset);
                // SAFETY: the caller retains the writable mapping until join;
                // the rounded tail and each bounded chunk lie inside it.
                unsafe {
                    libc::madvise((address + offset) as *mut _, size, libc::MADV_POPULATE_WRITE);
                }
                offset += size;
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (address, len, tail, stop);
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    fn waiter(control: &Arc<Control>, off: usize, reused: bool) -> mpsc::Receiver<()> {
        let control = Arc::clone(control);
        let (done, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            control.wait_for_progress(off, reused);
            let _ = done.send(());
        });
        receiver
    }

    #[test]
    fn paused_workers_wait_for_a_new_limit_and_wake_on_stop() {
        let control = Arc::new(Control::new(0));
        let receiver = waiter(&control, 0, false);
        assert!(receiver.recv_timeout(Duration::from_millis(20)).is_err());
        control.settle_at(4096);
        receiver.recv_timeout(Duration::from_secs(2)).unwrap();
        let receivers: Vec<_> = (0..8).map(|_| waiter(&control, 4096, false)).collect();
        assert!(receivers[0].recv_timeout(Duration::from_millis(20)).is_err());
        control.stop();
        for receiver in receivers {
            receiver.recv_timeout(Duration::from_secs(2)).unwrap();
        }
    }

    #[test]
    fn notification_before_or_during_wait_is_never_lost() {
        for index in 0..100 {
            let control = Arc::new(Control::new(0));
            if index % 2 == 0 {
                control.settle_at(4096);
            }
            let receiver = waiter(&control, 0, false);
            control.settle_at(4096);
            receiver.recv_timeout(Duration::from_secs(2)).unwrap();
        }
    }

    #[test]
    fn requested_growth_wakes_workers_at_the_old_file_end() {
        let file = tempfile::tempfile().unwrap();
        let control = Arc::new(Control::growable(8192, 0, file));
        let receiver = waiter(&control, 0, false);
        assert!(receiver.recv_timeout(Duration::from_millis(20)).is_err());
        control.grow_to(|| 8192);
        receiver.recv_timeout(Duration::from_secs(2)).unwrap();
        control.extend();
        assert_eq!(control.file_len(), Some(8192));
    }

    /// An `--incremental` image's room after its debug sections is a third
    /// of it: prepared, every link of it wrote that third out again.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_reused_outputs_empty_room_is_not_prepared() {
        use std::os::unix::fs::FileExt as _;
        const MIB: usize = 1 << 20;
        let file = tempfile::tempfile().unwrap();
        file.set_len(24 * MIB as u64).unwrap();
        file.write_all_at(&[1; 4096], 0).unwrap();
        file.write_all_at(&[1; 4096], 20 * MIB as u64).unwrap();
        // SAFETY: the test's own file, mapped while nothing else holds it.
        let map = unsafe { MmapMut::map_mut(&file) }.unwrap();
        let (file, map) = start(file, map, Arc::new(Control::new(24 * MIB)), 2, true).join().unwrap();
        let stored = stored_extents(&file, 0, 24 * MIB).unwrap();
        assert!(stored.iter().any(|&(start, _)| start == 0) && stored.iter().any(|&(_, end)| end > 20 * MIB));
        assert!(stored.iter().all(|&(start, end)| end <= 4 * MIB || start >= 16 * MIB), "{stored:?}");
        assert_eq!((map[0], map[8 * MIB], map[20 * MIB]), (1, 0, 1));
    }

    #[test]
    fn fast_hold_requires_release_but_does_not_pause_reused_pages() {
        let control = Arc::new(Control::new(8192));
        control.hold_while_fast(4096, 1);
        waiter(&control, 4096, true).recv_timeout(Duration::from_secs(2)).unwrap();
        let receiver = waiter(&control, 4096, false);
        assert!(receiver.recv_timeout(Duration::from_millis(20)).is_err());
        control.settle_at(8192);
        receiver.recv_timeout(Duration::from_secs(2)).unwrap();
    }
}
