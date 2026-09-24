//! ELF output-reservation and prepopulation routing.

#[derive(Clone, Copy)]
pub struct MemoryPolicy {
    compact_general_max_inputs: usize,
    compact_gc_max_inputs: usize,
    compact_archive_max_inputs: usize,
    compact_gc_min_bytes: u64,
    compact_archive_min_bytes: u64,
    moderate_gc_max_inputs: usize,
    moderate_gc_min_bytes: u64,
    sparse_min_files: usize,
    sparse_min_total_bytes: u64,
    giant_min_inputs: usize,
    giant_endpoint_inputs: usize,
    giant_min_tail_bytes: u64,
    giant_min_total_bytes: u64,
}

pub const PRODUCTION: MemoryPolicy = MemoryPolicy {
    compact_general_max_inputs: 199,
    compact_gc_max_inputs: 176,
    compact_archive_max_inputs: 100,
    compact_gc_min_bytes: 64 << 20,
    compact_archive_min_bytes: 192 << 20,
    moderate_gc_max_inputs: 512,
    moderate_gc_min_bytes: 320 << 20,
    sparse_min_files: 256,
    sparse_min_total_bytes: 96 << 20,
    giant_min_inputs: 200,
    giant_endpoint_inputs: 96,
    // Chrome release arm64's tail is 123 MiB (x86-64: 129 MiB); left
    // unprepared, its fresh output faulted every page under page-cache
    // lock contention. No other benchmark tail falls below 185 MiB.
    giant_min_tail_bytes: 96 << 20,
    giant_min_total_bytes: 192 << 20,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompactPrepopulateRoute {
    Gc,
    Archive,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ModerateGcProbe {
    Head {
        inputs: usize,
        min_bytes: u64,
    },
    Tail {
        inputs: usize,
        min_bytes: u64,
        max_bytes: u64,
    },
}

impl MemoryPolicy {
    #[inline]
    pub fn compact_prepopulate(
        self,
        inputs: usize,
        gc_sections: bool,
    ) -> Option<CompactPrepopulateRoute> {
        if inputs > self.compact_general_max_inputs {
            None
        } else if gc_sections && inputs <= self.compact_gc_max_inputs {
            Some(CompactPrepopulateRoute::Gc)
        } else if !gc_sections && inputs <= self.compact_archive_max_inputs {
            Some(CompactPrepopulateRoute::Archive)
        } else {
            None
        }
    }

    #[inline]
    pub fn moderate_gc_probe(self, inputs: usize) -> Option<ModerateGcProbe> {
        if (self.compact_gc_max_inputs + 1..200).contains(&inputs) {
            Some(ModerateGcProbe::Head {
                inputs: 64,
                min_bytes: 96 << 20,
            })
        } else if (300..=self.moderate_gc_max_inputs).contains(&inputs) {
            Some(ModerateGcProbe::Tail {
                inputs: 96,
                min_bytes: 112 << 20,
                max_bytes: 128 << 20,
            })
        } else {
            None
        }
    }

    #[inline]
    pub fn compact_wide_arena(
        self,
        input_count: usize,
        small_link: bool,
        expansion_workers: usize,
    ) -> bool {
        expansion_workers > 32 && input_count <= 64 && small_link
    }

    pub fn compact_gc_prepopulate_mib(
        self,
        inputs: usize,
        total_input_bytes: u64,
    ) -> Option<usize> {
        if inputs > self.compact_gc_max_inputs || total_input_bytes < self.compact_gc_min_bytes {
            return None;
        }
        let headroom = if total_input_bytes < 96 << 20 {
            8 << 20
        } else {
            16 << 20
        };
        let predicted_mib = total_input_bytes
            .saturating_div(4)
            .saturating_add(headroom)
            .div_ceil(1 << 20);
        Some(predicted_mib.next_multiple_of(16).clamp(32, 192) as usize)
    }

    pub fn moderate_gc_prepopulate_mib(
        self,
        inputs: usize,
        total_input_bytes: u64,
        head_input_bytes: u64,
    ) -> Option<usize> {
        if !(self.compact_gc_max_inputs + 1..=self.moderate_gc_max_inputs).contains(&inputs)
            || total_input_bytes < self.moderate_gc_min_bytes
        {
            return None;
        }
        let headroom = if head_input_bytes <= 8 << 20 {
            8 << 20
        } else {
            24 << 20
        };
        let predicted_mib = total_input_bytes
            .saturating_div(4)
            .saturating_add(headroom)
            .div_ceil(1 << 20);
        Some(predicted_mib.next_multiple_of(16).clamp(112, 192) as usize)
    }

    pub fn compact_archive_prepopulate_mib(self, archive_bytes: u64) -> Option<usize> {
        if archive_bytes < self.compact_archive_min_bytes {
            return None;
        }
        let predicted_mib = archive_bytes
            .saturating_div(4)
            .saturating_add(48 << 20)
            .div_ceil(1 << 20);
        Some(predicted_mib.next_multiple_of(16).clamp(80, 192) as usize)
    }

    #[inline]
    pub fn late_sparse_prepopulate_mib(
        self,
        files: usize,
        total_file_bytes: u64,
        live_file_bytes: u64,
    ) -> Option<usize> {
        (files >= self.sparse_min_files
            && total_file_bytes >= self.sparse_min_total_bytes
            && (24 << 20..=64 << 20).contains(&live_file_bytes))
        .then_some(64)
    }

    #[inline]
    pub fn early_sparse_prepopulate_mib(
        self,
        exact_liveness: bool,
        files: usize,
        total_file_bytes: u64,
        live_file_bytes: u64,
    ) -> Option<usize> {
        (exact_liveness
            && files >= self.sparse_min_files
            && total_file_bytes >= self.sparse_min_total_bytes
            && (24 << 20..=32 << 20).contains(&live_file_bytes))
        .then_some(50)
    }

    #[inline]
    pub fn sparse_prepopulate_candidate(self, files: usize, total_file_bytes: u64) -> bool {
        files >= self.sparse_min_files && total_file_bytes >= self.sparse_min_total_bytes
    }

    pub fn layout_prepopulate_input_bytes(
        self,
        inputs: usize,
        mut price_input: impl FnMut(usize) -> u64,
    ) -> Option<u64> {
        if inputs < self.giant_min_inputs {
            return None;
        }
        let tail_start = inputs - self.giant_endpoint_inputs;
        let tail_bytes = (tail_start..inputs).fold(0u64, |bytes, index| {
            bytes.saturating_add(price_input(index))
        });
        if tail_bytes < self.giant_min_tail_bytes {
            return None;
        }
        let total_bytes = (0..tail_start).fold(tail_bytes, |bytes, index| {
            bytes.saturating_add(price_input(index))
        });
        (total_bytes >= self.giant_min_total_bytes).then_some(total_bytes)
    }

    #[inline]
    pub fn giant_head_sample(self, index: usize) -> bool {
        index < 64
    }

    pub fn layout_prepopulate_mib(self, total_input_bytes: u64) -> usize {
        let predicted_mib = total_input_bytes
            .saturating_div(4)
            .saturating_add(total_input_bytes.saturating_div(8))
            .saturating_add(32 << 20)
            .div_ceil(1 << 20);
        // Smaller estimates keep 64 MiB steps: truncating a prepared excess
        // drops its dirty pages serially (Firefox release: 226 MiB image,
        // 512 MiB previously prepared).
        let bucketed = if predicted_mib < 448 {
            predicted_mib.div_ceil(64).saturating_mul(64).max(256)
        } else {
            predicted_mib
                .div_ceil(256)
                .saturating_mul(256)
                .clamp(512, 2_048)
        };
        if bucketed == 1_280 {
            1_024
        } else {
            bucketed as usize
        }
    }

    pub fn layout_prepopulate_mib_for_shape(
        self,
        inputs: usize,
        total_input_bytes: u64,
        head_input_bytes: u64,
    ) -> usize {
        if (300..500).contains(&inputs) && head_input_bytes <= 1 << 20 {
            total_input_bytes
                .div_ceil(8 << 20)
                .saturating_add(2)
                .next_multiple_of(2)
                .clamp(80, 128) as usize
        } else {
            self.layout_prepopulate_mib(total_input_bytes)
        }
    }

    #[inline]
    pub fn streaming_prepopulate(self, mib: usize) -> bool {
        // 64 MiB estimate steps put mid-size links (PyTorch, Clang and
        // Firefox release) here; they keep the streaming route they had at
        // the old 512 MiB floor (PyTorch: 4% slower without it).
        mib >= 256
    }

    #[inline]
    pub fn prepopulate_workers(self, mib: usize, link_workers: usize) -> usize {
        if mib == 1_024 {
            20
        } else if self.streaming_prepopulate(mib) {
            16
        } else {
            link_workers.min(8)
        }
    }
}
