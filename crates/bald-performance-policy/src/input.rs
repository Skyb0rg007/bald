//! Input read-versus-mmap routing.

#[derive(Clone, Copy)]
pub struct InputPolicy {
    optimistic_read_max_bytes: usize,
    known_read_max_bytes: usize,
    /// Links at least this large (debug-sized) keep only small files read.
    large_link_bytes: u64,
    large_link_read_max_bytes: usize,
}

// Reading avoids mmap_lock contention for many medium objects, but copying
// multi-GiB debug inputs costs more than mapping them: at 4 GiB and above,
// 16 KiB measured 2-10% faster on every large debug link; below, 256 KiB
// measured 2-10% faster on the release links.
pub const PRODUCTION: InputPolicy = InputPolicy {
    optimistic_read_max_bytes: 4 << 10,
    known_read_max_bytes: 256 << 10,
    large_link_bytes: 4 << 30,
    large_link_read_max_bytes: 16 << 10,
};

impl InputPolicy {
    #[inline]
    pub fn optimistic_read_bytes(self) -> usize {
        self.optimistic_read_max_bytes
    }

    /// Largest input read into memory rather than mapped, given the link's
    /// total input size when it is known.
    #[inline]
    pub fn read_cutoff(self, total_input_bytes: Option<u64>) -> usize {
        match total_input_bytes {
            Some(bytes) if bytes >= self.large_link_bytes => self.large_link_read_max_bytes,
            _ => self.known_read_max_bytes,
        }
    }

    #[inline]
    pub fn prefer_known_lengths(self, total_bytes: u64, priced_inputs: usize) -> bool {
        priced_inputs > 0
            && total_bytes > priced_inputs as u64 * self.optimistic_read_max_bytes as u64
    }
}
