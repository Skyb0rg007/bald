//! Pre-expansion input-estimation work bounds and shape recognition.

#[derive(Clone, Copy)]
pub struct EstimatePolicy {
    small_dynamic_max_inputs: usize,
    small_dynamic_min_direct_files: usize,
    small_dynamic_min_libraries: usize,
    small_dynamic_max_direct_bytes: u64,
    nominal_library_bytes: u64,
    endpoint_inputs: usize,
    min_archive_rescue_inputs: usize,
    min_head_mean_bytes: u64,
    max_stats: usize,
}

pub const PRODUCTION: EstimatePolicy = EstimatePolicy {
    small_dynamic_max_inputs: 96,
    // A compiler driver's five start and end files plus one object: a
    // one-object program linked against libc is this class too.
    small_dynamic_min_direct_files: 6,
    small_dynamic_min_libraries: 4,
    small_dynamic_max_direct_bytes: 4 << 20,
    nominal_library_bytes: 2 << 20,
    endpoint_inputs: 32,
    min_archive_rescue_inputs: 16,
    min_head_mean_bytes: 32 << 10,
    max_stats: 64,
};

impl EstimatePolicy {
    #[inline]
    pub fn small_dynamic_link(
        self,
        inputs: usize,
        direct_files: usize,
        dynamic_libraries: usize,
        direct_file_bytes: u64,
    ) -> bool {
        inputs <= self.small_dynamic_max_inputs
            && direct_files >= self.small_dynamic_min_direct_files
            && dynamic_libraries >= self.small_dynamic_min_libraries
            && direct_file_bytes < self.small_dynamic_max_direct_bytes
    }

    #[inline]
    pub fn small_dynamic_direct_bytes(self, direct_file_bytes: u64) -> bool {
        direct_file_bytes < self.small_dynamic_max_direct_bytes
    }

    #[inline]
    pub fn small_dynamic_max_direct_bytes(self) -> u64 {
        self.small_dynamic_max_direct_bytes
    }

    #[inline]
    pub fn nominal_library_bytes(self) -> u64 {
        self.nominal_library_bytes
    }

    #[inline]
    pub fn endpoint_inputs(self) -> usize {
        self.endpoint_inputs
    }

    #[inline]
    pub fn max_stats(self) -> usize {
        self.max_stats
    }

    #[inline]
    pub fn archive_rescue_candidate(
        self,
        inputs: usize,
        head_bytes: u64,
        head_inputs: usize,
    ) -> bool {
        inputs >= self.min_archive_rescue_inputs
            && head_inputs > 0
            && head_bytes >= (head_inputs as u64).saturating_mul(self.min_head_mean_bytes)
    }

    #[inline]
    pub fn endpoints_cover_command(self, inputs: usize) -> bool {
        inputs <= 2 * self.endpoint_inputs
    }
}
