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
pub struct Control {
    stop: AtomicBool,
    limit: AtomicUsize,
}

impl Control {
    pub fn new(limit: usize) -> Self {
        Self {
            stop: AtomicBool::new(false),
            limit: AtomicUsize::new(limit),
        }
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
        self.limit.store(bytes, Ordering::Release);
    }
}

pub fn start(
    file: std::fs::File,
    mut map: MmapMut,
    control: Arc<Control>,
    workers: usize,
    page_size: usize,
    reused: bool,
) -> std::thread::JoinHandle<(std::fs::File, MmapMut)> {
    std::thread::spawn(move || {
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
                        if off >= control.limit.load(Ordering::Acquire) {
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
                        let end = (off + CHUNK).min(len);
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
