/// Leading inputs whose bytes describe a link's own objects.
const GIANT_HEAD_INPUTS: usize = 64;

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
    giant_min_head_bytes: u64,
    giant_min_total_bytes: u64,
}

pub const PRODUCTION: MemoryPolicy = MemoryPolicy {
    compact_general_max_inputs: 199,
    compact_gc_max_inputs: 176,
    compact_archive_max_inputs: 100,
    compact_gc_min_bytes: 64 << 20,
    // The LLVM driver against LLVM's static libraries (w6: 169 MiB through
    // `-l`, a 69 MB image) wrote 1.32x faster at default threads, 1.16x at
    // 4, prepared. Of the captured links, doxygen's 143 MiB stays below.
    compact_archive_min_bytes: 160 << 20,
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
    // A Rust dylib's own codegen units lead its command and its small crate
    // rlibs trail it: librustc_driver's first 64 inputs are 244 MiB, its
    // tail 48. Prepared early, its link took 0.71x the time at default
    // threads (0.87x at 4). No other benchmark link reaches this route.
    giant_min_head_bytes: 192 << 20,
    giant_min_total_bytes: 192 << 20,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompactPrepopulateRoute {
    Gc,
    Archive,
    /// An archive link above the archive route's input count, prepared
    /// only when its archives predict a reservation within the route's cap.
    ArchiveWide,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ModerateGcProbe {
    Head { inputs: usize, min_bytes: u64 },
    Tail { inputs: usize, min_bytes: u64, max_bytes: u64 },
}

impl MemoryPolicy {
    #[inline]
    pub fn compact_prepopulate(self, inputs: usize, gc_sections: bool) -> Option<CompactPrepopulateRoute> {
        if inputs > self.compact_general_max_inputs {
            None
        } else if gc_sections && inputs <= self.compact_gc_max_inputs {
            Some(CompactPrepopulateRoute::Gc)
        } else if !gc_sections && inputs <= self.compact_archive_max_inputs {
            Some(CompactPrepopulateRoute::Archive)
        } else if !gc_sections {
            Some(CompactPrepopulateRoute::ArchiveWide)
        } else {
            None
        }
    }

    #[inline]
    pub fn moderate_gc_probe(self, inputs: usize) -> Option<ModerateGcProbe> {
        if (self.compact_gc_max_inputs + 1..200).contains(&inputs) {
            Some(ModerateGcProbe::Head { inputs: 64, min_bytes: 96 << 20 })
        } else if (300..=self.moderate_gc_max_inputs).contains(&inputs) {
            Some(ModerateGcProbe::Tail { inputs: 96, min_bytes: 112 << 20, max_bytes: 128 << 20 })
        } else {
            None
        }
    }

    #[inline]
    pub fn compact_wide_arena(self, input_count: usize, small_link: bool, expansion_workers: usize) -> bool {
        expansion_workers > 32 && input_count <= 64 && small_link
    }

    pub fn compact_gc_prepopulate_mib(self, inputs: usize, total_input_bytes: u64) -> Option<usize> {
        if inputs > self.compact_gc_max_inputs || total_input_bytes < self.compact_gc_min_bytes {
            return None;
        }
        let headroom = if total_input_bytes < 96 << 20 { 8 << 20 } else { 16 << 20 };
        let predicted_mib = total_input_bytes.saturating_div(4).saturating_add(headroom).div_ceil(1 << 20);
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
        let headroom = if head_input_bytes <= 8 << 20 { 8 << 20 } else { 24 << 20 };
        let predicted_mib = total_input_bytes.saturating_div(4).saturating_add(headroom).div_ceil(1 << 20);
        Some(predicted_mib.next_multiple_of(16).clamp(112, 192) as usize)
    }

    pub fn compact_archive_prepopulate_mib(self, archive_bytes: u64) -> Option<usize> {
        if archive_bytes < self.compact_archive_min_bytes {
            return None;
        }
        let predicted_mib = archive_bytes.saturating_div(4).saturating_add(48 << 20).div_ceil(1 << 20);
        Some(predicted_mib.next_multiple_of(16).clamp(80, 192) as usize)
    }

    /// `compact_archive_prepopulate_mib` for the wide route: none when the
    /// archives predict more than the cap. Godot release (138 inputs, 450
    /// MiB of archives, a 158 MB image) wrote 31 ms faster prepared; its
    /// debug build (4.4 GB of archives) keeps its own route.
    pub fn compact_archive_wide_prepopulate_mib(self, archive_bytes: u64) -> Option<usize> {
        let mib = self.compact_archive_prepopulate_mib(archive_bytes)?;
        let unclamped = archive_bytes.saturating_div(4).saturating_add(48 << 20).div_ceil(1 << 20);
        (unclamped <= mib as u64).then_some(mib)
    }

    /// The wide route's reservation for archives the cap declines (Godot's
    /// debug link, 4.4 GB): reserve the prediction, but prepare only the cap
    /// until COMDAT dedup prices the live input. (reserved MiB, held MiB).
    pub fn held_archive_wide_prepopulate_mib(self, archive_bytes: u64) -> Option<(usize, usize)> {
        let unclamped = archive_bytes.saturating_div(4).saturating_add(48 << 20).div_ceil(1 << 20);
        (unclamped > 192).then(|| (unclamped.next_multiple_of(64).min(2_048) as usize, 192))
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
        let tail_bytes = (tail_start..inputs).fold(0u64, |bytes, index| bytes.saturating_add(price_input(index)));
        let mut priced = tail_bytes;
        let mut head_end = 0;
        if tail_bytes < self.giant_min_tail_bytes {
            // A light tail can still follow a heavy head; price it next.
            head_end = tail_start.min(GIANT_HEAD_INPUTS);
            priced = (0..head_end).fold(priced, |bytes, index| bytes.saturating_add(price_input(index)));
            if priced - tail_bytes < self.giant_min_head_bytes {
                return None;
            }
        }
        let total_bytes = (head_end..tail_start).fold(priced, |bytes, index| bytes.saturating_add(price_input(index)));
        (total_bytes >= self.giant_min_total_bytes).then_some(total_bytes)
    }

    #[inline]
    pub fn giant_head_sample(self, index: usize) -> bool {
        index < GIANT_HEAD_INPUTS
    }

    #[inline]
    pub fn giant_tail_sample(self, inputs: usize, index: usize) -> bool {
        index >= inputs.saturating_sub(self.giant_endpoint_inputs)
    }

    /// Whether a priced giant link qualified by its head, its tail being light.
    #[inline]
    pub fn giant_light_tail(self, tail_bytes: u64) -> bool {
        tail_bytes < self.giant_min_tail_bytes
    }

    fn layout_prepopulate_mib(self, total_input_bytes: u64) -> usize {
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
            predicted_mib.div_ceil(256).saturating_mul(256).clamp(512, 2_048)
        };
        if bucketed == 1_280 { 1_024 } else { bucketed as usize }
    }

    pub fn layout_prepopulate_mib_for_shape(
        self,
        inputs: usize,
        total_input_bytes: u64,
        head_input_bytes: u64,
    ) -> usize {
        if (300..500).contains(&inputs) && head_input_bytes <= 1 << 20 {
            total_input_bytes.div_ceil(8 << 20).saturating_add(2).next_multiple_of(2).clamp(80, 128) as usize
        } else {
            self.layout_prepopulate_mib(total_input_bytes)
        }
    }

    #[inline]
    fn streaming_prepopulate(self, mib: usize) -> bool {
        // Mid-size links (PyTorch, Clang and Firefox release) estimate at
        // least this much and are faster streamed (PyTorch by 4%).
        mib >= 256
    }

    /// Bytes of a fresh reservation prepared before liveness is known.
    /// Reservations of up to 256 MiB overshoot their images most, and pages
    /// past the final size are truncated serially, so they prepare a quarter
    /// until GC prices the live input. Larger reservations sit near their
    /// images, and holding them back costs more than it saves. The GC
    /// routes' smallest reservation, 32 MiB, is their floor rather than a
    /// priced image, and a quarter of it can already exceed the image (a
    /// synthetic link whose GC kept 4 MB prepared 8 MB, 8% slower), so it
    /// prepares nothing before GC. Rust's 48 MiB release link still gains
    /// from its quarter.
    #[inline]
    pub fn prepopulate_hold(self, len: usize) -> usize {
        if len <= 32 << 20 {
            0
        } else if len <= 256 << 20 {
            len / 4
        } else {
            len
        }
    }

    /// Bound speculative faults until liveness prices a large estimate.
    /// Known existing outputs are already priced and retain their overlap.
    /// The caller releases this budget after COMDAT selection or section GC.
    pub fn speculative_output_hold(
        self,
        len: usize,
        cpus: usize,
        siblings: usize,
        performance: Option<usize>,
        early_liveness: bool,
    ) -> Option<usize> {
        // Growing reservations need their first chunk ready before extending.
        // Hold them only when COMDAT selection can price the image early.
        (len >= 1 << 30
            && (len < 2 << 30 || early_liveness)
            && (1..=16).contains(&cpus)
            && siblings == 1
            && performance.is_none())
        .then(|| cpus.saturating_mul(32 << 20).min(len))
    }

    /// On a fully occupied compact host, avoid output faults while input
    /// mapping and archive parsing take the mmap write lock. Wide, SMT,
    /// hybrid and explicitly narrow foreground pools keep their overlap.
    pub fn defer_output_until_inputs(
        self,
        foreground: usize,
        available: usize,
        inherited: usize,
        siblings: usize,
        performance: Option<usize>,
    ) -> bool {
        available > 0
            && available <= inherited
            && (1..=16).contains(&inherited)
            && foreground >= available
            && siblings == 1
            && performance.is_none()
    }

    /// Amortize deferred startup over at least 1,024 input mappings per
    /// available CPU. Other topology classes retain their measured overlap.
    pub fn defer_layout_prepopulate(
        self,
        inputs: usize,
        cpus: usize,
        siblings: usize,
        performance: Option<usize>,
    ) -> bool {
        (1..=16).contains(&cpus) && siblings == 1 && performance.is_none() && inputs >= cpus.saturating_mul(1024)
    }

    /// Where a GC link's larger, sub-giant reservation pauses until GC prices
    /// the live input, and how fast preparation must get there (bytes per
    /// second) to pause: a fast host fills an oversized reservation before
    /// GC finishes, and truncating the excess costs more than a pause; on a
    /// slow host the pause itself costs.
    #[inline]
    pub fn fast_prepopulate_hold(self, len: usize, gc_sections: bool) -> Option<(usize, usize)> {
        (gc_sections && (512 << 20..2 << 30).contains(&len)).then_some((len / 20 * 9, 4_000_000_000))
    }

    /// How far preparation may continue once GC has fixed the live input.
    /// Copied section bytes predict the image before symbol tables and
    /// merge deduplication; the margin covers the tables. A small image's
    /// margin scales with it: pages prepared past the image are truncated
    /// again, serially, beside the write, and layout's data-end hook still
    /// extends preparation to where the image is known to reach. A 16 MiB
    /// margin on a 4 MB image cost a synthetic link with mostly collected
    /// sections 2 ms (10%).
    #[inline]
    pub fn prepopulate_after_gc(self, live_bytes: u64) -> usize {
        let margin = (live_bytes / 4).min(16 << 20);
        live_bytes.saturating_add(live_bytes / 4).saturating_add(margin) as usize
    }

    /// Limit shared-file dirty-page contention while a full SMT host links.
    pub fn smt_prepopulate_workers(
        self,
        workers: usize,
        foreground: usize,
        bytes: usize,
        (cpus, siblings, performance): (usize, usize, Option<usize>),
        full_affinity: bool,
    ) -> usize {
        if bytes >= 512 << 20
            && foreground == 16
            && cpus == 32
            && siblings == 2
            && performance.is_none()
            && full_affinity
        {
            workers.min(4)
        } else {
            workers
        }
    }

    /// Helpers and bytes for the arena's populated stock (see
    /// `bald_arena_stock`). Links with tens of thousands of inputs spend
    /// input opening queued on mmap_lock with SMT siblings idle, which
    /// helpers can use; links with few inputs keep their workers busy and
    /// lose from it. Thin archives hide input bytes at this point, so the
    /// stock scales with the command's inputs.
    pub fn smt_arena_stock(
        self,
        inputs: usize,
        foreground: usize,
        (cpus, siblings, performance): (usize, usize, Option<usize>),
        full_affinity: bool,
    ) -> (usize, usize) {
        if inputs >= 8192 && foreground == 16 && cpus == 32 && siblings == 2 && performance.is_none() && full_affinity {
            (4, inputs.saturating_mul(40 << 10).min(1 << 30))
        } else {
            (0, 0)
        }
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

    /// Whether a hybrid (P/E-core) host prepares a fresh output early.
    /// There the faults compete with input expansion: on the i9, reservations
    /// below 1 GiB (release links up to 520 MB) linked 7-14% faster without
    /// it on ext4, while ClickHouse release (1.5 GiB of a 1.9 GB image) gained.
    /// Links admitted by a heavy head (librustc_driver) were not measured on
    /// a hybrid host and keep their preparation.
    #[inline]
    pub fn hybrid_fresh_prepopulate(self, mib: usize) -> bool {
        mib >= 1_024
    }
}

#[cfg(test)]
mod deferred_preparation_tests {
    use super::PRODUCTION;

    #[test]
    fn mapping_density_defers_only_compact_homogeneous_hosts() {
        for cpus in [1usize, 2, 4, 6, 8, 12, 16] {
            assert!(!PRODUCTION.defer_layout_prepopulate(cpus * 1024 - 1, cpus, 1, None));
            assert!(PRODUCTION.defer_layout_prepopulate(cpus * 1024, cpus, 1, None));
            assert!(!PRODUCTION.defer_layout_prepopulate(usize::MAX, cpus, 2, None));
            assert!(!PRODUCTION.defer_layout_prepopulate(usize::MAX, cpus, 1, Some(cpus)));
        }
        for cpus in [0, 17, 24, 32, 48, 64, 96] {
            assert!(!PRODUCTION.defer_layout_prepopulate(usize::MAX, cpus, 1, None));
        }
        assert!(!PRODUCTION.defer_layout_prepopulate(6000, 8, 1, None));
        assert!(PRODUCTION.defer_layout_prepopulate(19000, 8, 1, None));
    }

    #[test]
    fn hybrid_hosts_prepare_only_large_fresh_outputs() {
        assert!(!PRODUCTION.hybrid_fresh_prepopulate(768));
        assert!(!PRODUCTION.hybrid_fresh_prepopulate(1_023));
        assert!(PRODUCTION.hybrid_fresh_prepopulate(1_024));
        assert!(PRODUCTION.hybrid_fresh_prepopulate(2_048));
    }

    #[test]
    fn a_light_giant_tail_marks_the_heavy_head_route() {
        assert!(!PRODUCTION.giant_tail_sample(300, 203));
        assert!(PRODUCTION.giant_tail_sample(300, 204));
        assert!(PRODUCTION.giant_tail_sample(50, 0));
        assert!(PRODUCTION.giant_light_tail((96 << 20) - 1));
        assert!(!PRODUCTION.giant_light_tail(96 << 20));
    }
}

#[cfg(test)]
mod input_phase_tests {
    use super::*;

    #[test]
    fn fresh_faults_wait_only_when_a_compact_budget_is_fully_occupied() {
        for cpus in [1usize, 2, 4, 8, 16] {
            assert!(PRODUCTION.defer_output_until_inputs(cpus, cpus, cpus, 1, None));
            assert!(!PRODUCTION.defer_output_until_inputs(cpus - 1, cpus, cpus, 1, None));
            assert!(!PRODUCTION.defer_output_until_inputs(cpus, cpus, cpus, 2, None));
            assert!(!PRODUCTION.defer_output_until_inputs(cpus, cpus, cpus, 1, Some(cpus)));
        }
        assert!(PRODUCTION.defer_output_until_inputs(4, 4, 5, 1, None));
        assert!(!PRODUCTION.defer_output_until_inputs(4, 4, 32, 1, None));
        assert!(!PRODUCTION.defer_output_until_inputs(0, 0, 0, 1, None));
    }
}

#[cfg(test)]
mod smt_preparation_tests {
    use super::PRODUCTION;

    #[test]
    fn shared_file_budget_preserves_resource_boundaries() {
        let budget = |workers, foreground, bytes, host, full| {
            PRODUCTION.smt_prepopulate_workers(workers, foreground, bytes, host, full)
        };
        for workers in [0, 1, 2, 4, 8, 16, 32] {
            let host = (32, 2, None);
            for bytes in [512 << 20, 2 << 30, usize::MAX] {
                assert_eq!(budget(workers, 16, bytes, host, true), workers.min(4));
            }
            assert_eq!(budget(workers, 16, (512 << 20) - 1, host, true), workers);
            assert_eq!(budget(workers, 16, 2 << 30, host, false), workers);
            for foreground in [0, 1, 4, 8, 15, 17, 24, 32] {
                assert_eq!(budget(workers, foreground, 2 << 30, host, true), workers);
            }
            for host in [(16, 2, None), (32, 1, None), (64, 2, None), (32, 2, Some(16))] {
                assert_eq!(budget(workers, 16, 2 << 30, host, true), workers);
            }
        }
    }

    #[test]
    fn giant_output_reservation_tracks_total_input_volume() {
        assert_eq!(PRODUCTION.layout_prepopulate_mib(1 << 30), 448);
        assert_eq!(PRODUCTION.layout_prepopulate_mib(2300 << 20), 1024);
        assert_eq!(PRODUCTION.layout_prepopulate_mib(3 << 30), 1024);
        assert_eq!(PRODUCTION.layout_prepopulate_mib(4600 << 20), 1792);
        assert_eq!(PRODUCTION.layout_prepopulate_mib(23 << 30), 2048);
    }
}
