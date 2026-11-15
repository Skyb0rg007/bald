//! Background teardown of a completed writable output mapping.
//!
//! Unmapping a multi-GiB output marks every written page dirty again under
//! the file's page-cache lock, one page at a time. When the link still has
//! parallel work after the write (building `.gdb_index` from the image),
//! that serial teardown can run beside it instead of before it.

use memmap2::MmapMut;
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
    if bald_execution::embedded() {
        drop(map);
        return PendingUnmap(None);
    }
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
                    libc::madvise((base + offset) as *mut libc::c_void, bytes, libc::MADV_DONTNEED);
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
    DEFERRED.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(pending);
}

/// Wait for every deferred teardown.
pub fn join_deferred() {
    let pending = std::mem::take(&mut *DEFERRED.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
    drop(pending);
}

static OPEN_UNTIL_EXIT: std::sync::Mutex<Vec<std::fs::File>> = std::sync::Mutex::new(Vec::new());

/// Keep `file` open until the process exits, which closes it. Only for a
/// one-shot process whose fork parent is released before that exit.
pub fn close_at_exit(file: std::fs::File) {
    OPEN_UNTIL_EXIT.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(file);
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
                    libc::madvise((base + start) as *mut libc::c_void, CHUNK.min(len - start), libc::MADV_DONTNEED);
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

/// Drop a fresh output's translations before unmapping it, when the policy
/// expects that to beat unmapping it. Every written page takes the file's
/// dirty-page lock here, so more than two workers only contend on it (as for
/// [`discard_pages`]).
pub fn discard_fresh_pages(out: &mut [u8], streaming_write: bool) -> bool {
    #[cfg(target_os = "linux")]
    if bald_output_policy::output::PRODUCTION.parallel_page_discard(
        out.len(),
        rayon::current_num_threads(),
        streaming_write,
    ) {
        discard_pages(out);
        return true;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (out, streaming_write);
    false
}

#[cfg(test)]
mod tests {
    use super::discard_in_background;

    fn mapped_pattern(
        prefix: &str,
        size: u64,
        modulus: usize,
    ) -> (std::path::PathBuf, std::fs::File, memmap2::MmapMut) {
        let dir = std::env::temp_dir().join(format!("{prefix}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(dir.join("out"))
            .unwrap();
        file.set_len(size).unwrap();
        let mut map = unsafe { memmap2::MmapMut::map_mut(&file).unwrap() };
        for (index, byte) in map.iter_mut().enumerate() {
            *byte = (index % modulus) as u8;
        }
        (dir, file, map)
    }

    #[test]
    fn written_bytes_survive_background_discard() {
        let (dir, _file, map) = mapped_pattern("bald-unmap", 3 << 20, 251);
        let path = dir.join("out");
        discard_in_background(map).join();
        let bytes = std::fs::read(&path).unwrap();
        assert!(bytes.iter().enumerate().all(|(i, &b)| b == (i % 251) as u8));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn written_bytes_survive_chunked_discard() {
        let (dir, _file, mut map) = mapped_pattern("bald-discard", 40 << 20, 239);
        let path = dir.join("out");
        super::discard_pages(&mut map);
        assert!(map.iter().enumerate().all(|(i, &b)| b == (i % 239) as u8));
        drop(map);
        let bytes = std::fs::read(&path).unwrap();
        assert!(bytes.iter().enumerate().all(|(i, &b)| b == (i % 239) as u8));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

/// Digest a finished mapped prefix, optionally dropping its translations in
/// the same tasks. The file's page-cache bytes remain available to readers.
///
/// # Safety
/// `data` must be a live writable shared file mapping, starting on a page
/// boundary. All writers to the first `count` complete digest chunks must
/// have joined. No advice may extend into any concurrent writer's range.
pub unsafe fn digest_mapped_prefix(
    data: &[u8],
    count: usize,
    discard: bool,
    zero: &[usize],
) -> Vec<bald_output_digest::DigestPartial> {
    // A chunk of `zero` (ascending) is a hole no writer filled: hash zeros
    // rather than fault its pages in.
    let partial = |index: usize, bytes: &[u8]| {
        if zero.binary_search(&index).is_ok() {
            debug_assert!(bytes.iter().all(|&byte| byte == 0));
            bald_output_digest::digest_zero_chunk(index)
        } else {
            bald_output_digest::digest_chunk_partial(index, bytes)
        }
    };
    if !discard {
        let chunk = bald_output_digest::DIGEST_CHUNK;
        return data[..(count * chunk).min(data.len())]
            .par_chunks(chunk)
            .enumerate()
            .map(|(index, bytes)| partial(index, bytes))
            .collect();
    }
    #[cfg(target_os = "linux")]
    {
        const GROUP: usize = 16;
        let chunk = bald_output_digest::DIGEST_CHUNK;
        assert!(count <= data.len() / chunk);
        let discards = Throttled::default();
        let batches: Vec<Vec<_>> = data[..count * chunk]
            .par_chunks(GROUP * chunk)
            .enumerate()
            .map(|(batch, bytes)| {
                let partials = bytes
                    .chunks(chunk)
                    .enumerate()
                    .map(|(index, bytes)| partial(batch * GROUP + index, bytes))
                    .collect();
                // The caller proved this completed shared-file prefix; groups
                // are page-aligned and do not overlap other groups.
                discards.discard(bytes);
                partials
            })
            .collect();
        discards.finish();
        batches.into_iter().flatten().collect()
    }
    #[cfg(not(target_os = "linux"))]
    bald_output_digest::digest_partials(data, 0, count)
}

/// Page discards from many digest tasks, at most [`Throttled::WORKERS`] at a
/// time. Every discarded page of a shared file mapping takes the file's
/// dirty-page lock: with all workers discarding at once, ClickHouse spent
/// 80% of its discard time spinning on that lock. A task that finds both
/// slots taken queues its range and keeps digesting; a slot holder drains
/// the queue.
#[cfg(target_os = "linux")]
#[derive(Default)]
struct Throttled<'a> {
    pending: std::sync::Mutex<Vec<&'a [u8]>>,
    active: std::sync::atomic::AtomicUsize,
}

#[cfg(target_os = "linux")]
impl<'a> Throttled<'a> {
    const WORKERS: usize = 2;

    /// Queue `bytes` (page-aligned, inside a completed shared file mapping
    /// that no writer still uses) for `MADV_DONTNEED`.
    fn discard(&self, bytes: &'a [u8]) {
        self.lock().push(bytes);
        self.drain();
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<&'a [u8]>> {
        self.pending.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn drain(&self) {
        use std::sync::atomic::Ordering::SeqCst;
        loop {
            if self.active.try_update(SeqCst, SeqCst, |n| (n < Self::WORKERS).then_some(n + 1)).is_err() {
                // A slot holder re-checks the queue after releasing its slot.
                return;
            }
            loop {
                let next = self.lock().pop();
                let Some(bytes) = next else { break };
                advise_dontneed(bytes);
            }
            self.active.fetch_sub(1, SeqCst);
            if self.lock().is_empty() {
                return;
            }
        }
    }

    /// Discard whatever is still queued once every task has joined.
    fn finish(self) {
        for bytes in self.pending.into_inner().unwrap_or_else(std::sync::PoisonError::into_inner) {
            advise_dontneed(bytes);
        }
    }
}

#[cfg(target_os = "linux")]
fn advise_dontneed(bytes: &[u8]) {
    // SAFETY: `Throttled::discard` callers pass page-aligned ranges of a
    // completed shared file mapping. MADV_DONTNEED keeps the page-cache
    // contents; it only drops this process's translations.
    unsafe {
        libc::madvise(bytes.as_ptr() as *mut libc::c_void, bytes.len(), libc::MADV_DONTNEED);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod digest_discard_tests {
    #[test]
    fn hole_chunks_digest_as_the_zeros_they_read() {
        let chunk = bald_output_digest::DIGEST_CHUNK;
        let file = tempfile::NamedTempFile::new().unwrap();
        file.as_file().set_len(6 * chunk as u64).unwrap();
        // SAFETY: the private test owns this sized file and its only mapping.
        let mut map = unsafe { memmap2::MmapMut::map_mut(file.as_file()) }.unwrap();
        map[..chunk + 5].fill(7);
        map[5 * chunk - 3..].fill(9);
        let reference = bald_output_digest::digest_partials(&map, 0, 6);
        let zero = bald_output_digest::whole_chunks(&[(chunk as u64 + 5, 5 * chunk as u64 - 3)], 6);
        assert_eq!(zero, [2, 3]);
        for discard in [false, true] {
            // SAFETY: completed shared-file prefix; no other writer exists.
            assert_eq!(unsafe { super::digest_mapped_prefix(&map, 6, discard, &zero) }, reference);
        }
        assert_eq!(bald_output_digest::whole_chunks(&[(0, 9 * chunk as u64)], 6), [0, 1, 2, 3, 4, 5]);
    }

    #[test]
    fn shared_bytes_tail_and_later_header_patch_survive_discard() {
        let prefix = 17;
        let len = prefix * bald_output_digest::DIGEST_CHUNK + 257;
        let file = tempfile::NamedTempFile::new().unwrap();
        file.as_file().set_len(len as u64).unwrap();
        // SAFETY: the private test owns this sized file and its only mapping.
        let mut map = unsafe { memmap2::MmapMut::map_mut(file.as_file()) }.unwrap();
        let mut expected: Vec<u8> = (0..len).map(|i| (i ^ (i >> 13)) as u8).collect();
        map.copy_from_slice(&expected);
        let reference = bald_output_digest::digest_partials(&expected, 0, prefix);
        for workers in [1, 8] {
            let pool = rayon::ThreadPoolBuilder::new().num_threads(workers).build().unwrap();
            let seen = pool.install(|| {
                // SAFETY: completed shared-file prefix; no other writer exists.
                unsafe { super::digest_mapped_prefix(&map, prefix, true, &[]) }
            });
            assert_eq!(seen, reference);
            assert_eq!(&*map, expected);
        }
        // The content-hash build ID is patched after prefix advice in a link.
        map[17..37].fill(0x73);
        expected[17..37].fill(0x73);
        super::discard_pages(&mut map[prefix * bald_output_digest::DIGEST_CHUNK..]);
        drop(map);
        assert_eq!(std::fs::read(file.path()).unwrap(), expected);
    }
}
