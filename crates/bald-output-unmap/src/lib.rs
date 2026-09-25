//! Background teardown of a completed writable output mapping.
//!
//! Unmapping a multi-GiB output marks every written page dirty again under
//! the file's page-cache lock, one page at a time. When the link still has
//! parallel work after the write (building `.gdb_index` from the image),
//! that serial teardown can run beside it instead of before it.

use memmap2::MmapMut;
#[cfg(target_os = "linux")]
use rayon::prelude::*;

/// A completed output mapping being discarded on another thread. The mapping
/// holds the file's write count, so the owner must be joined (or dropped,
/// which joins) before the output is reported complete: a build that then
/// executes the output would otherwise see ETXTBSY.
pub struct PendingUnmap(Option<std::thread::JoinHandle<()>>);

impl PendingUnmap {
    /// Wait until the mapping is gone.
    pub fn join(mut self) {
        self.wait();
    }

    fn wait(&mut self) {
        if let Some(handle) = self.0.take() {
            // The thread only issues advice and unmaps; a panic there leaves
            // nothing to recover, and the mapping is gone either way.
            let _ = handle.join();
        }
    }
}

impl Drop for PendingUnmap {
    fn drop(&mut self) {
        self.wait();
    }
}

/// Drop `map` on a new thread. Its translations are discarded in bounded
/// chunks first: each chunk holds the process's mmap lock only for reading,
/// so another thread can map the finished file between chunks.
pub fn discard_in_background(map: MmapMut) -> PendingUnmap {
    let handle = std::thread::spawn(move || {
        #[cfg(target_os = "linux")]
        {
            const CHUNK: usize = 64 << 20;
            let base = map.as_ptr() as usize;
            let len = map.len();
            let mut offset = 0;
            while offset < len {
                let bytes = CHUNK.min(len - offset);
                // SAFETY: a page-aligned range inside this owned mapping.
                // MADV_DONTNEED on a shared file mapping keeps the page-cache
                // contents, dirty output bytes included; it only drops this
                // process's translations, which nothing else uses.
                unsafe {
                    libc::madvise(
                        (base + offset) as *mut libc::c_void,
                        bytes,
                        libc::MADV_DONTNEED,
                    );
                }
                offset += bytes;
            }
        }
        drop(map);
    });
    PendingUnmap(Some(handle))
}

static DEFERRED: std::sync::Mutex<Vec<PendingUnmap>> = std::sync::Mutex::new(Vec::new());

/// Keep `pending` running until [`join_deferred`]. Only for a process whose
/// exit reports completion: until then the mapping holds the output's
/// write count.
pub fn defer_until_exit(pending: PendingUnmap) {
    DEFERRED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(pending);
}

/// Wait for every deferred teardown.
pub fn join_deferred() {
    let pending = std::mem::take(
        &mut *DEFERRED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    drop(pending);
}

static OPEN_UNTIL_EXIT: std::sync::Mutex<Vec<std::fs::File>> = std::sync::Mutex::new(Vec::new());

/// Keep `file` open until the process exits, which closes it. Only for a
/// one-shot process whose fork parent is released before that exit.
pub fn close_at_exit(file: std::fs::File) {
    OPEN_UNTIL_EXIT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(file);
}

/// Drop a finished output mapping's page translations before unmapping it.
/// Discarding bounded chunks from two threads measured faster than one
/// unmap of the whole range (godot: 18 -> 10 ms); more threads contend on
/// the file's dirty-page lock that every written page takes here.
pub fn discard_pages(out: &mut [u8]) {
    #[cfg(target_os = "linux")]
    {
        const CHUNK: usize = 16 << 20;
        const WORKERS: usize = 2;
        let base = out.as_mut_ptr() as usize;
        let len = out.len();
        let chunks = len.div_ceil(CHUNK);
        let next = std::sync::atomic::AtomicUsize::new(0);
        let discard = || {
            loop {
                let index = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if index >= chunks {
                    break;
                }
                let start = index * CHUNK;
                // SAFETY: page-aligned chunks of the caller's exclusively
                // borrowed shared file mapping. MADV_DONTNEED keeps the
                // page-cache contents; it only drops this process's PTEs.
                unsafe {
                    libc::madvise(
                        (base + start) as *mut libc::c_void,
                        CHUNK.min(len - start),
                        libc::MADV_DONTNEED,
                    );
                }
            }
        };
        // A pool worker needs no new stack: spawning a thread maps one,
        // which waits for the first chunk's advice to release the mmap lock.
        if WORKERS.min(chunks) > 1 {
            rayon::join(discard, discard);
        } else {
            discard();
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = out;
}

/// Drop a fresh output's translations from every worker when the policy
/// expects that to beat unmapping it.
pub fn discard_fresh_pages(_out: &mut [u8], _streaming_write: bool) -> bool {
    #[cfg(target_os = "linux")]
    if bald_output_policy::output::PRODUCTION.parallel_page_discard(
        _out.len(),
        rayon::current_num_threads(),
        _streaming_write,
    ) {
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if page > 0 {
            let page = page as usize;
            let base = _out.as_mut_ptr() as usize;
            let len = _out.len();
            let pages = len.div_ceil(page);
            let parts = rayon::current_num_threads().min(pages);
            (0..parts).into_par_iter().for_each(|i| {
                let start = pages * i / parts * page;
                let end = (pages * (i + 1) / parts * page).min(len);
                if end > start {
                    unsafe {
                        libc::madvise(
                            (base + start) as *mut libc::c_void,
                            end - start,
                            libc::MADV_DONTNEED,
                        );
                    }
                }
            });
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::discard_in_background;

    #[test]
    fn written_bytes_survive_background_discard() {
        let dir = std::env::temp_dir().join(format!("bald-unmap-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("out");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        file.set_len(3 << 20).unwrap();
        let mut map = unsafe { memmap2::MmapMut::map_mut(&file).unwrap() };
        for (index, byte) in map.iter_mut().enumerate() {
            *byte = (index % 251) as u8;
        }
        discard_in_background(map).join();
        let bytes = std::fs::read(&path).unwrap();
        assert!(bytes.iter().enumerate().all(|(i, &b)| b == (i % 251) as u8));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn written_bytes_survive_chunked_discard() {
        let dir = std::env::temp_dir().join(format!("bald-discard-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("out");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        file.set_len(40 << 20).unwrap();
        let mut map = unsafe { memmap2::MmapMut::map_mut(&file).unwrap() };
        for (index, byte) in map.iter_mut().enumerate() {
            *byte = (index % 239) as u8;
        }
        super::discard_pages(&mut map);
        assert!(map.iter().enumerate().all(|(i, &b)| b == (i % 239) as u8));
        drop(map);
        let bytes = std::fs::read(&path).unwrap();
        assert!(bytes.iter().enumerate().all(|(i, &b)| b == (i % 239) as u8));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
