//! Input read-versus-mmap routing.

#[derive(Clone, Copy)]
pub struct InputPolicy {
    optimistic_read_max_bytes: usize,
    known_read_max_bytes: usize,
    /// Links at least this large (debug-sized) keep only small files read.
    large_link_bytes: u64,
    large_link_read_max_bytes: usize,
    /// Pools at most this wide map the inputs `large_link_read_max_bytes`
    /// would: few workers contend little on mmap_lock, and copying the
    /// medium objects then costs more than the lock does.
    narrow_pool_workers: usize,
    /// Links whose objects total at least this run the lookahead prefetch
    /// walks. They paid on ClickHouse and Chrome release (2-4 GiB), while
    /// the gate links (16-175 MB) spent up to 15% more instructions on
    /// them for no measurable wall time.
    prefetch_ahead_min_object_bytes: u64,
    /// Tiny inputs' ordinary section metadata is cheap to revisit in a
    /// small private cache; avoid parse-time callbacks and their extra table
    /// when they are unlikely to repay a cold metadata walk.
    section_hints_min_input_bytes: u64,
}

// Reading avoids mmap_lock contention for many medium objects, but copying
// multi-GiB debug inputs costs more than mapping them: at 4 GiB and above,
// 16 KiB measured 2-10% faster on every large debug link; below, 256 KiB
// measured 2-10% faster on the release links with wide pools. With 8-16
// workers on a hybrid desktop CPU, 16 KiB was 2-4% faster on the 700-object
// mold links (expand 5.6 -> 4.2 ms at 8 workers).
pub const PRODUCTION: InputPolicy = InputPolicy {
    optimistic_read_max_bytes: 4 << 10,
    known_read_max_bytes: 256 << 10,
    large_link_bytes: 4 << 30,
    large_link_read_max_bytes: 16 << 10,
    narrow_pool_workers: 16,
    prefetch_ahead_min_object_bytes: 256 << 20,
    section_hints_min_input_bytes: 64 << 10,
};

impl InputPolicy {
    /// Skip the extra hint table only for a completely priced, tiny input
    /// set. Unknown sizes and long commands retain the cold-walk optimization;
    /// their byte estimate may price only a prefix and scale the remainder.
    #[inline]
    pub fn parse_section_hints(self, command_inputs: usize, input_bytes: Option<u64>) -> bool {
        command_inputs > crate::estimate::PRODUCTION.max_stats()
            || input_bytes.is_none_or(|bytes| bytes >= self.section_hints_min_input_bytes)
    }

    /// Section metadata can be dense even when one object's payload is tiny.
    #[inline]
    pub fn dense_sections(self, sections: usize) -> bool {
        sections >= 8_192
    }

    #[inline]
    pub fn prefetch_ahead(self, object_bytes: u64) -> bool {
        object_bytes >= self.prefetch_ahead_min_object_bytes
    }

    #[inline]
    pub fn optimistic_read_bytes(self) -> usize {
        self.optimistic_read_max_bytes
    }

    /// Largest input read into memory rather than mapped, given the link's
    /// total input size and worker-pool width when they are known.
    #[inline]
    pub fn read_cutoff(self, total_input_bytes: Option<u64>, workers: Option<usize>) -> usize {
        let large = total_input_bytes.is_some_and(|bytes| bytes >= self.large_link_bytes);
        let narrow = workers.is_some_and(|workers| workers <= self.narrow_pool_workers);
        if large || narrow { self.large_link_read_max_bytes } else { self.known_read_max_bytes }
    }

    #[inline]
    pub fn prefer_known_lengths(self, total_bytes: u64, priced_inputs: usize) -> bool {
        priced_inputs > 0 && total_bytes > priced_inputs as u64 * self.optimistic_read_max_bytes as u64
    }
}
