//! Parallel page reclamation before a one-shot process exits.
//!
//! Freeing gigabytes of anonymous memory is serial work in the kernel's exit
//! path. Discarding it first from several threads is much faster, but only
//! memory nothing will read again may be discarded. Arena blocks qualify as
//! soon as the link is done. The global allocator's region also holds the
//! state of idle threads and of the exit path itself, so it is discarded
//! only once every other thread is asleep, by threads that never allocate,
//! and the process then leaves without running destructors.

use std::sync::atomic::{AtomicUsize, Ordering};

const HEAP_CHUNK: usize = 64 << 20;
/// Span of one page-middle-directory table, whose lock every huge-page zap
/// in that span takes.
const TABLE_SPAN: usize = 1 << 30;
const MAX_WORKERS: usize = 16;

/// The exiting thread's verdict on the allocator region, which workers wait
/// for once the arena chunks are done.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum HeapPhase {
    /// Not decided yet.
    Wait = 0,
    /// Every other thread is asleep: discard the region.
    Go = 1,
    /// Leave the region to the kernel's exit path.
    Skip = 2,
}

impl HeapPhase {
    fn load(state: &AtomicUsize) -> Self {
        match state.load(Ordering::Acquire) {
            0 => Self::Wait,
            1 => Self::Go,
            _ => Self::Skip,
        }
    }
}

/// Lives on the exiting thread's stack, and its chunk table in the C heap,
/// so no worker reads memory that the discard can reach.
struct Discard {
    chunks: *const (usize, usize),
    chunk_count: usize,
    next: AtomicUsize,
    heap: (usize, usize),
    heap_next: AtomicUsize,
    /// Holds a `HeapPhase` discriminant.
    heap_state: AtomicUsize,
    threads: AtomicUsize,
    started: AtomicUsize,
    tids: [AtomicUsize; MAX_WORKERS],
}

fn advise(address: usize, len: usize) {
    // SAFETY: callers pass page-aligned ranges of retained anonymous
    // mappings, or of read-only file mappings, never read again.
    unsafe {
        libc::madvise(address as *mut _, len, libc::MADV_DONTNEED);
    }
}

extern "C" fn worker(arg: *mut libc::c_void) -> *mut libc::c_void {
    // SAFETY: the exiting thread keeps `Discard` alive until it joins us.
    let discard = unsafe { &*(arg as *const Discard) };
    let slot = discard.started.fetch_add(1, Ordering::AcqRel);
    // SAFETY: gettid has no preconditions.
    discard.tids[slot].store(unsafe { libc::gettid() } as usize, Ordering::Release);
    // Start together: a thread created after advice has begun maps its
    // stack only once the running chunk releases the mmap lock.
    while discard.started.load(Ordering::Acquire) < discard.threads.load(Ordering::Acquire) {
        // SAFETY: sched_yield has no preconditions.
        unsafe { libc::sched_yield() };
    }
    loop {
        let index = discard.next.fetch_add(1, Ordering::Relaxed);
        if index >= discard.chunk_count {
            break;
        }
        // SAFETY: the table holds `chunk_count` initialized entries.
        let (address, len) = unsafe { *discard.chunks.add(index) };
        advise(address, len);
    }
    loop {
        match HeapPhase::load(&discard.heap_state) {
            // SAFETY: sched_yield has no preconditions.
            HeapPhase::Wait => unsafe { libc::sched_yield() },
            HeapPhase::Go => break,
            HeapPhase::Skip => return std::ptr::null_mut(),
        };
    }
    let (start, end) = discard.heap;
    // Consecutive claims fall in different tables rather than contending
    // for one table's lock.
    let per_table = TABLE_SPAN / HEAP_CHUNK;
    let tables = (end - start).div_ceil(TABLE_SPAN);
    loop {
        let claim = discard.heap_next.fetch_add(1, Ordering::Relaxed);
        if claim >= tables * per_table {
            return std::ptr::null_mut();
        }
        let at = start + ((claim % tables) * per_table + claim / tables) * HEAP_CHUNK;
        if at < end {
            advise(at, HEAP_CHUNK.min(end - at));
        }
    }
}

/// Whether every thread other than the caller and the discard workers is
/// asleep, so none can touch the allocator region.
fn others_asleep(discard: &Discard) -> bool {
    // SAFETY: gettid has no preconditions.
    let me = unsafe { libc::gettid() } as usize;
    let Ok(tasks) = std::fs::read_dir("/proc/self/task") else {
        return false;
    };
    tasks.flatten().all(|task| {
        let Some(tid) = task.file_name().to_str().and_then(|t| t.parse::<usize>().ok()) else {
            return false;
        };
        if tid == me || discard.tids.iter().any(|t| t.load(Ordering::Acquire) == tid) {
            return true;
        }
        std::fs::read_to_string(task.path().join("stat"))
            .is_ok_and(|stat| stat.rsplit_once(") ").is_some_and(|(_, rest)| rest.starts_with('S')))
    })
}

/// Discard `chunks` from worker threads while `before_exit` runs, then the
/// allocator region `heap` when that is safe, and exit successfully.
/// # Safety
/// The chunks must be retained anonymous mappings never read again; `heap`
/// must be the global allocator's carved region, unused after `before_exit`
/// by this thread except to exit.
pub(crate) unsafe fn discard_and_exit(
    chunks: &[(usize, usize)],
    workers: usize,
    heap: Option<(usize, usize)>,
    before_exit: impl FnOnce(),
) -> ! {
    use std::io::Write as _;
    let table_bytes = std::mem::size_of_val(chunks).max(1);
    // SAFETY: a plain C allocation, outside the allocator region.
    let table = unsafe { libc::malloc(table_bytes) }.cast::<(usize, usize)>();
    if table.is_null() {
        before_exit();
        std::process::exit(0);
    }
    // SAFETY: `table` has room for every chunk.
    unsafe { std::ptr::copy_nonoverlapping(chunks.as_ptr(), table, chunks.len()) };
    // SAFETY: `table` now holds `chunks.len()` initialized entries.
    let ordered = unsafe { std::slice::from_raw_parts_mut(table, chunks.len()) };
    // As for the heap: spread concurrent chunks across page-table locks.
    ordered.sort_unstable_by_key(|&(address, _)| (address % TABLE_SPAN, address));
    let discard = Discard {
        chunks: table,
        chunk_count: chunks.len(),
        next: AtomicUsize::new(0),
        heap: heap.unwrap_or((0, 0)),
        heap_next: AtomicUsize::new(0),
        heap_state: AtomicUsize::new(HeapPhase::Wait as usize),
        threads: AtomicUsize::new(workers.clamp(1, MAX_WORKERS)),
        started: AtomicUsize::new(0),
        tids: [const { AtomicUsize::new(0) }; MAX_WORKERS],
    };
    let mut handles = [0 as libc::pthread_t; MAX_WORKERS];
    let mut spawned = 0;
    for handle in handles.iter_mut().take(discard.threads.load(Ordering::Relaxed)) {
        let arg = (&raw const discard).cast_mut().cast();
        // SAFETY: `discard` outlives every worker, which is joined below.
        if unsafe { libc::pthread_create(handle, std::ptr::null(), worker, arg) } != 0 {
            break;
        }
        spawned += 1;
    }
    discard.threads.store(spawned, Ordering::Release);
    before_exit();
    let heap_go = spawned > 0 && heap.is_some() && {
        // Wait for the workers to register before telling them apart.
        while discard.started.load(Ordering::Acquire) < spawned {
            std::hint::spin_loop();
        }
        others_asleep(&discard)
    };
    if heap_go {
        let _ = std::io::stdout().flush();
        let _ = std::io::stderr().flush();
        // SAFETY: flushing every C stream has no preconditions.
        unsafe { libc::fflush(std::ptr::null_mut()) };
    }
    let phase = if heap_go { HeapPhase::Go } else { HeapPhase::Skip };
    discard.heap_state.store(phase as usize, Ordering::Release);
    for handle in &handles[..spawned] {
        // SAFETY: each handle was created above and is joined once.
        unsafe { libc::pthread_join(*handle, std::ptr::null_mut()) };
    }
    if heap_go {
        // Destructors and exit handlers could read the discarded region.
        // SAFETY: nothing remains to flush or release.
        unsafe { libc::_exit(0) }
    }
    std::process::exit(0)
}
