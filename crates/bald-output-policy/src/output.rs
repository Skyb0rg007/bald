//! Output allocation, copy, and page-lifecycle routing.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StreamingWriteRoute {
    pub workers: usize,
    pub ordered_chunk_bytes: usize,
    pub giant: bool,
}

#[derive(Clone, Copy)]
pub struct OutputPolicy {
    stream_min_bytes: u64,
    mid_stream_min_bytes: u64,
    mid_stream_merge_min_bytes: u64,
    giant_chunk_min_bytes: u64,
    wide_stream_min_bytes: u64,
    normal_stream_workers: usize,
    giant_stream_workers: usize,
    normal_ordered_chunk_bytes: usize,
    giant_ordered_chunk_bytes: usize,
    late_fallocate_min_bytes: u64,
    populate_min_bytes: u64,
    parallel_discard_min_bytes: usize,
    parallel_discard_min_workers: usize,
    merge_overlap_min_bytes: u64,
    fragmented_merge_max_output_bytes: usize,
    fragmented_merge_min_writes: usize,
    heavy_copy_min_files: usize,
    heavy_copy_min_file_bytes: usize,
    fine_copy_grain_min_file_bytes: usize,
    large_section_copy_min_bytes: usize,
    large_section_copy_chunks_per_worker: usize,
    large_section_copy_min_chunk_bytes: usize,
}

pub const PRODUCTION: OutputPolicy = OutputPolicy {
    stream_min_bytes: 256 << 20,
    mid_stream_min_bytes: 128 << 20,
    mid_stream_merge_min_bytes: 60 << 20,
    giant_chunk_min_bytes: 1 << 30,
    wide_stream_min_bytes: 2 << 30,
    normal_stream_workers: 16,
    giant_stream_workers: 32,
    normal_ordered_chunk_bytes: 4 << 20,
    giant_ordered_chunk_bytes: 8 << 20,
    late_fallocate_min_bytes: 128 << 20,
    populate_min_bytes: 64 << 10,
    parallel_discard_min_bytes: 8 << 20,
    parallel_discard_min_workers: 4,
    merge_overlap_min_bytes: 40 << 20,
    fragmented_merge_max_output_bytes: 64 << 20,
    fragmented_merge_min_writes: 100_000,
    heavy_copy_min_files: 64,
    heavy_copy_min_file_bytes: 2 << 20,
    fine_copy_grain_min_file_bytes: 1 << 20,
    large_section_copy_min_bytes: 64 << 20,
    large_section_copy_chunks_per_worker: 8,
    large_section_copy_min_chunk_bytes: 1 << 20,
};

impl OutputPolicy {
    #[inline]
    pub fn streaming_write(
        self,
        prepared_output: bool,
        file_data_bytes: u64,
        retained_merge_bytes: u64,
    ) -> Option<StreamingWriteRoute> {
        let eligible = file_data_bytes >= self.stream_min_bytes
            || (file_data_bytes >= self.mid_stream_min_bytes
                && retained_merge_bytes >= self.mid_stream_merge_min_bytes);
        if !prepared_output || !eligible {
            return None;
        }
        // Chunk sizing and writer width deliberately have different cutoffs.
        // A measured 1.45 GiB link benefits from giant 8 MiB chunks but loses
        // to page-cache lock contention when widened beyond 16 writers.
        let giant = file_data_bytes >= self.giant_chunk_min_bytes;
        Some(StreamingWriteRoute {
            workers: if file_data_bytes >= self.wide_stream_min_bytes {
                self.giant_stream_workers
            } else {
                self.normal_stream_workers
            },
            ordered_chunk_bytes: if giant {
                self.giant_ordered_chunk_bytes
            } else {
                self.normal_ordered_chunk_bytes
            },
            giant,
        })
    }

    #[inline]
    pub fn late_fallocate(
        self,
        reused_output: bool,
        prepared_covers_output: bool,
        total_bytes: u64,
    ) -> bool {
        !reused_output && !prepared_covers_output && total_bytes >= self.late_fallocate_min_bytes
    }

    /// Tiny outputs do not provide enough page work to amortize starting
    /// and joining a dedicated population thread. Keep this cutoff conservative:
    /// even a 1 MiB output benefits from the helper on ext4.
    #[inline]
    pub fn populate_output(self, total_bytes: u64, streaming_write: bool) -> bool {
        !streaming_write && total_bytes >= self.populate_min_bytes
    }

    #[inline]
    pub fn parallel_page_discard(
        self,
        output_bytes: usize,
        workers: usize,
        streaming_write: bool,
    ) -> bool {
        !streaming_write
            && output_bytes >= self.parallel_discard_min_bytes
            && workers >= self.parallel_discard_min_workers
    }

    #[inline]
    pub fn overlap_merge(
        self,
        reused_output: bool,
        prepared_covers_output: bool,
        retained_merge_bytes: u64,
        output_bytes: usize,
        retained_writes: usize,
    ) -> bool {
        if reused_output {
            return false;
        }
        prepared_covers_output && retained_merge_bytes >= self.merge_overlap_min_bytes
            || output_bytes <= self.fragmented_merge_max_output_bytes
                && retained_writes >= self.fragmented_merge_min_writes
    }

    #[inline]
    pub fn consider_heavy_copy_file(self, files: usize) -> bool {
        files >= self.heavy_copy_min_files
    }

    #[inline]
    pub fn heavy_copy_file(self, bytes: usize) -> bool {
        bytes >= self.heavy_copy_min_file_bytes
    }

    #[inline]
    pub fn fine_copy_grain(self, largest_file_bytes: usize) -> bool {
        largest_file_bytes >= self.fine_copy_grain_min_file_bytes
    }

    /// Split a single retained section only when it is large enough to leave
    /// the rest of the pool idle. Several chunks per worker absorb mmap fault
    /// and writeback skew; the floor prevents scheduler overhead from turning
    /// ordinary sections into a cloud of tiny jobs.
    #[inline]
    pub fn large_section_copy_chunk(
        self,
        bytes: usize,
        workers: impl FnOnce() -> usize,
    ) -> Option<usize> {
        if bytes < self.large_section_copy_min_bytes {
            return None;
        }
        let workers = workers();
        if workers <= 1 {
            return None;
        }
        let chunks = workers.saturating_mul(self.large_section_copy_chunks_per_worker);
        Some(
            bytes
                .div_ceil(chunks)
                .max(self.large_section_copy_min_chunk_bytes),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streaming_boundaries_are_stable() {
        assert!(PRODUCTION.streaming_write(true, 256 << 20, 0).is_some());
        assert!(
            PRODUCTION
                .streaming_write(true, 128 << 20, 60 << 20)
                .is_some()
        );
        assert_eq!(
            PRODUCTION.streaming_write(true, (128 << 20) - 1, 60 << 20),
            None
        );
        assert_eq!(
            PRODUCTION.streaming_write(true, 128 << 20, (60 << 20) - 1),
            None
        );
        assert_eq!(PRODUCTION.streaming_write(false, 1 << 30, 1 << 30), None);
    }

    #[test]
    fn streaming_width_and_chunk_have_independent_boundaries() {
        assert_eq!(
            PRODUCTION.streaming_write(true, (1 << 30) - 1, 0),
            Some(StreamingWriteRoute {
                workers: 16,
                ordered_chunk_bytes: 4 << 20,
                giant: false,
            })
        );
        assert_eq!(
            PRODUCTION.streaming_write(true, 1 << 30, 0),
            Some(StreamingWriteRoute {
                workers: 16,
                ordered_chunk_bytes: 8 << 20,
                giant: true,
            })
        );
        assert_eq!(
            PRODUCTION.streaming_write(true, (2 << 30) - 1, 0),
            Some(StreamingWriteRoute {
                workers: 16,
                ordered_chunk_bytes: 8 << 20,
                giant: true,
            })
        );
        assert_eq!(
            PRODUCTION.streaming_write(true, 2 << 30, 0),
            Some(StreamingWriteRoute {
                workers: 32,
                ordered_chunk_bytes: 8 << 20,
                giant: true,
            })
        );
    }

    #[test]
    fn allocation_and_copy_routes_preserve_boundaries() {
        assert!(!PRODUCTION.late_fallocate(false, false, (128 << 20) - 1));
        assert!(PRODUCTION.late_fallocate(false, false, 128 << 20));
        assert!(!PRODUCTION.late_fallocate(true, false, 128 << 20));
        assert!(!PRODUCTION.parallel_page_discard((8 << 20) - 1, 8, false));
        assert!(PRODUCTION.parallel_page_discard(8 << 20, 8, false));
        assert!(!PRODUCTION.parallel_page_discard(8 << 20, 8, true));
        assert!(PRODUCTION.overlap_merge(false, true, 40 << 20, usize::MAX, 0));
        assert!(PRODUCTION.overlap_merge(false, false, 0, 64 << 20, 100_000));
        assert!(!PRODUCTION.overlap_merge(true, true, 40 << 20, 64 << 20, 100_000));
        assert!(!PRODUCTION.consider_heavy_copy_file(63));
        assert!(PRODUCTION.consider_heavy_copy_file(64));
        assert!(!PRODUCTION.heavy_copy_file((2 << 20) - 1));
        assert!(PRODUCTION.heavy_copy_file(2 << 20));
        assert_eq!(
            PRODUCTION
                .large_section_copy_chunk((64 << 20) - 1, || panic!("small copy queried workers")),
            None
        );
        assert_eq!(PRODUCTION.large_section_copy_chunk(64 << 20, || 1), None);
        assert_eq!(
            PRODUCTION.large_section_copy_chunk(64 << 20, || 8),
            Some(1 << 20)
        );
        assert_eq!(
            PRODUCTION.large_section_copy_chunk(256 << 20, || 8),
            Some(4 << 20)
        );
    }
}
