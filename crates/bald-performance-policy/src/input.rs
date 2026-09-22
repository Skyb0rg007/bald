//! Input read-versus-mmap routing.

#[derive(Clone, Copy)]
pub struct InputPolicy {
    optimistic_read_max_bytes: usize,
    known_read_max_bytes: usize,
}

pub const PRODUCTION: InputPolicy = InputPolicy {
    optimistic_read_max_bytes: 4 << 10,
    known_read_max_bytes: 256 << 10,
};

impl InputPolicy {
    #[inline]
    pub fn optimistic_read_bytes(self) -> usize {
        self.optimistic_read_max_bytes
    }

    #[inline]
    pub fn read_known_length(self, bytes: usize) -> bool {
        bytes <= self.known_read_max_bytes
    }

    #[inline]
    pub fn prefer_known_lengths(self, total_bytes: u64, priced_inputs: usize) -> bool {
        priced_inputs > 0
            && total_bytes > priced_inputs as u64 * self.optimistic_read_max_bytes as u64
    }
}
