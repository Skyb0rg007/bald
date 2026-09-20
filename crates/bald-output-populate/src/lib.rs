//! Background preparation of writable output pages without changing old bytes.
use memmap2::MmapMut;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

pub fn start(
    file: std::fs::File,
    mut map: MmapMut,
    stop: Arc<AtomicBool>,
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
                let stop = &stop;
                scope.spawn(move || {
                    loop {
                        if stop.load(Ordering::Relaxed) {
                            break;
                        }
                        let off = next.fetch_add(CHUNK, Ordering::Relaxed);
                        if off >= len {
                            break;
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
                                    && stop.load(Ordering::Relaxed)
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
