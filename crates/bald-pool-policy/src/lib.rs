//! Pure, allocation-free worker-routing policy.
//!
//! Host discovery, affinity changes, environment overrides, and Rayon pool
//! construction live in `bald-pool`. Keeping the production decision table in
//! this crate makes its workload and capacity boundaries reviewable and lets
//! tests exercise arbitrary host capacities without pretending that one host
//! can reproduce another host's cache or memory system.

/// Physical-core budget for an already-priced large, non-GC link.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InputPlacement {
    pub cores: usize,
    pub requires_reused_output: bool,
}

impl InputPlacement {
    pub fn accepts_reused_output(self, bytes: u64) -> bool {
        self.requires_reused_output && ((128 << 20)..(512 << 20)).contains(&bytes)
    }
}

/// A cheap workload description available before input expansion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Workload {
    pub command_inputs: usize,
    pub estimated_bytes: Option<u64>,
}

/// Extra facts needed only by the single-pool fallback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SinglePoolWorkload {
    pub workload: Workload,
    pub two_direct_files: bool,
    pub small_dynamic_link: bool,
}

/// Exact work discovered after archives and other compound inputs expand.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExpandedWorkload {
    pub command_inputs: usize,
    pub units: usize,
    pub bytes: u64,
}

/// PE links with modest command fan-in can expand on a narrow pool,
/// then price their remaining work from the selected COFF bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeRoute {
    pub bootstrap_workers: usize,
    full_workers: usize,
}

impl PeRoute {
    pub const SMALL_INPUT_BYTES: u64 = 1 << 20;

    pub fn for_capacity(inputs: usize, capacity: usize) -> Option<Self> {
        ((1..=128).contains(&inputs) && capacity > 8).then_some(Self {
            bootstrap_workers: 8,
            full_workers: capacity,
        })
    }

    /// Conservative Linux cold-link admission; larger or unknown inputs keep
    /// the established pool. Expansion can still restore the full width.
    pub fn small_for_capacity(inputs: usize, bytes: Option<u64>, capacity: usize) -> Option<Self> {
        if !bytes.is_some_and(|bytes| bytes <= Self::SMALL_INPUT_BYTES) {
            return None;
        }
        Self::for_capacity(inputs, capacity)
    }

    pub fn finish_workers(self, selected_bytes: u64) -> usize {
        if selected_bytes <= 128 << 20 {
            self.bootstrap_workers
        } else {
            self.full_workers
        }
    }
}

/// A default two-stage ELF execution plan selected before input expansion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AutomaticRoute {
    pub bootstrap_workers: usize,
    pub post_workers: usize,
    pub late_post: Option<LatePostRoute>,
}

/// A post-expand refinement whose input is already produced by expansion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LatePostRoute {
    min_command_inputs: usize,
    min_expanded_units: usize,
    min_expanded_bytes: u64,
    volume_only_bytes: u64,
    pub workers: usize,
}

impl LatePostRoute {
    #[inline]
    pub fn applies(
        self,
        command_inputs: usize,
        expanded_units: usize,
        expanded_bytes: u64,
    ) -> bool {
        expanded_units >= self.min_expanded_units
            && ((command_inputs >= self.min_command_inputs
                && expanded_bytes >= self.min_expanded_bytes)
                || expanded_bytes >= self.volume_only_bytes)
    }
}

#[derive(Clone, Copy)]
struct WorkerWidths {
    minimum: usize,
    bootstrap: usize,
    narrow: usize,
    wide: usize,
    dense_fan_in: usize,
    expanded: usize,
    smt_ceiling: usize,
}

#[derive(Clone, Copy)]
struct PreExpansionThresholds {
    small_link_bytes: u64,
    smt_link_bytes: u64,
    smt_min_inputs: usize,
    smt_min_bytes_per_input: u64,
    inputs_per_worker: usize,
    moderate_min_inputs: usize,
    moderate_max_inputs: usize,
    min_byte_route_inputs: usize,
}

#[derive(Clone, Copy)]
struct ExplicitWideThresholds {
    min_inputs: usize,
    moderate_inputs: usize,
    large_inputs: usize,
    wide_pool: usize,
    moderate_wide_pool: usize,
}

#[derive(Clone, Copy)]
struct ExpandedThresholds {
    min_command_inputs: usize,
    min_units: usize,
    min_bytes: u64,
}

#[derive(Clone, Copy)]
struct LatePostThresholds {
    min_command_inputs: usize,
    min_units: usize,
    min_bytes: u64,
    volume_only_bytes: u64,
}

/// One coherent production routing policy.
///
/// Its fields stay private deliberately: callers describe a workload and ask
/// for an action instead of coupling themselves to individual cutoffs. The
/// value is plain immutable data and every method is small enough to inline;
/// this abstraction adds no allocation, indirection, or hot-loop work.
#[derive(Clone, Copy)]
pub struct RoutingPolicy {
    widths: WorkerWidths,
    pre: PreExpansionThresholds,
    explicit: ExplicitWideThresholds,
    expanded: ExpandedThresholds,
    late: LatePostThresholds,
}

/// The measured policy shipped by Bald.
pub const PRODUCTION: RoutingPolicy = RoutingPolicy {
    widths: WorkerWidths {
        minimum: 4,
        bootstrap: 4,
        narrow: 8,
        wide: 12,
        dense_fan_in: 16,
        expanded: 16,
        smt_ceiling: 24,
    },
    pre: PreExpansionThresholds {
        small_link_bytes: 8 << 20,
        smt_link_bytes: 24 << 20,
        smt_min_inputs: 512,
        smt_min_bytes_per_input: 4_096,
        inputs_per_worker: 16,
        moderate_min_inputs: 300,
        moderate_max_inputs: 500,
        min_byte_route_inputs: 16,
    },
    explicit: ExplicitWideThresholds {
        min_inputs: 64,
        moderate_inputs: 300,
        large_inputs: 512,
        wide_pool: 32,
        moderate_wide_pool: 64,
    },
    expanded: ExpandedThresholds {
        min_command_inputs: 96,
        min_units: 512,
        min_bytes: 64 << 20,
    },
    late: LatePostThresholds {
        min_command_inputs: 336,
        min_units: 1_024,
        min_bytes: 64 << 20,
        volume_only_bytes: 256 << 20,
    },
};

impl RoutingPolicy {
    pub fn input_placement(self, bytes: u64) -> Option<InputPlacement> {
        (bytes >= 512 << 20).then_some(InputPlacement {
            cores: if bytes >= 2 << 30 { 32 } else { 16 },
            requires_reused_output: bytes < 2 << 30,
        })
    }

    #[inline]
    pub fn is_byte_large(self, bytes: u64) -> bool {
        bytes >= self.pre.smt_link_bytes
    }

    #[inline]
    pub fn is_small_link(self, bytes: u64) -> bool {
        bytes < self.pre.small_link_bytes
    }

    #[inline]
    fn byte_large(self, workload: Workload) -> bool {
        workload
            .estimated_bytes
            .is_some_and(|bytes| self.is_byte_large(bytes))
    }

    #[inline]
    fn moderate(self, inputs: usize) -> bool {
        (self.pre.moderate_min_inputs..self.pre.moderate_max_inputs).contains(&inputs)
    }

    /// Bytes at which `inputs` objects are dense enough to repay SMT.
    #[inline]
    fn dense_bytes(self, inputs: usize) -> u64 {
        (inputs as u64).saturating_mul(self.pre.smt_min_bytes_per_input)
    }

    #[inline]
    fn dense_fan_in(self, workload: Workload) -> bool {
        workload.command_inputs >= self.pre.smt_min_inputs
            && workload
                .estimated_bytes
                .is_some_and(|bytes| bytes >= self.dense_bytes(workload.command_inputs))
    }

    /// Bound an explicitly very wide pool during input expansion.
    #[inline]
    pub fn explicit_wide_route(
        self,
        requested_workers: Option<usize>,
        workload: Workload,
    ) -> Option<AutomaticRoute> {
        if workload.command_inputs < self.explicit.min_inputs {
            return None;
        }
        let requested_workers = requested_workers?;
        let transition_floor = if workload.command_inputs < self.explicit.large_inputs {
            self.explicit.moderate_wide_pool
        } else {
            self.explicit.wide_pool
        };
        if requested_workers <= transition_floor {
            return None;
        }
        let post_workers = if workload.command_inputs < self.explicit.large_inputs {
            self.widths.wide.min(requested_workers)
        } else {
            requested_workers
        };
        let bootstrap_workers = if workload.command_inputs < self.explicit.moderate_inputs {
            self.widths.narrow
        } else if workload.command_inputs < self.explicit.large_inputs {
            if self.byte_large(workload) {
                self.widths.wide
            } else {
                self.widths.bootstrap
            }
        } else {
            let byte_light = workload
                .estimated_bytes
                .is_some_and(|bytes| bytes < self.dense_bytes(workload.command_inputs));
            if byte_light {
                self.widths.narrow
            } else {
                self.widths.smt_ceiling
            }
        }
        .min(post_workers);
        (bootstrap_workers < requested_workers).then_some(AutomaticRoute {
            bootstrap_workers,
            post_workers,
            late_post: None,
        })
    }

    /// Select the post-expand width for a pre-expansion workload shape.
    #[inline]
    pub fn automatic_post_workers(self, workload: Workload) -> Option<usize> {
        let byte_large = self.byte_large(workload);
        let moderate = self.moderate(workload.command_inputs);
        if self.dense_fan_in(workload) || (byte_large && moderate) {
            return None;
        }
        if !moderate && !(byte_large && workload.command_inputs >= self.pre.min_byte_route_inputs) {
            return None;
        }
        Some(if byte_large {
            self.widths.wide
        } else {
            self.widths.narrow
        })
    }

    /// Whether a complete pre-estimate decision must precede archive rescue.
    #[inline]
    pub fn declines_archive_rescue(self, workload: Workload) -> bool {
        self.moderate(workload.command_inputs)
            || self.dense_fan_in(workload)
            || self.automatic_post_workers(workload).is_some()
    }

    /// Select an automatic two-stage route for a known worker capacity.
    #[inline]
    pub fn automatic_route(self, workload: Workload, capacity: usize) -> Option<AutomaticRoute> {
        if capacity < self.widths.wide {
            return None;
        }
        let post_workers = self.automatic_post_workers(workload)?;
        Some(AutomaticRoute {
            bootstrap_workers: self.widths.narrow.min(capacity),
            post_workers: post_workers.min(capacity),
            late_post: (capacity >= self.widths.expanded).then_some(LatePostRoute {
                min_command_inputs: if post_workers == self.widths.narrow {
                    self.late.min_command_inputs
                } else {
                    usize::MAX
                },
                min_expanded_units: self.late.min_units,
                min_expanded_bytes: self.late.min_bytes,
                // The pre-expansion estimate stops at 24 MiB. Use actual
                // expanded bytes before widening the ordinary 12-worker route.
                // The article corpus benefits on multi-GiB Godot inputs;
                // widening sub-GiB Clang inputs regresses full-link latency.
                volume_only_bytes: if post_workers == self.widths.narrow {
                    self.late.volume_only_bytes
                } else {
                    1 << 30
                },
                workers: self.widths.expanded,
            }),
        })
    }

    /// Refine a four-worker fallback after compound inputs expand.
    #[inline]
    pub fn expanded_refinement(
        self,
        current_workers: usize,
        workload: ExpandedWorkload,
        capacity: usize,
    ) -> Option<usize> {
        if current_workers > self.widths.minimum
            || workload.command_inputs < self.expanded.min_command_inputs
            || workload.units < self.expanded.min_units
            || workload.bytes < self.expanded.min_bytes
        {
            return None;
        }
        let workers = self.widths.expanded.min(capacity);
        (workers > current_workers).then_some(workers)
    }

    /// A complete input census can repay one pool from the start, avoiding
    /// bootstrap/post transitions chosen from a short prefix.
    #[inline]
    pub fn full_input_single_pool(
        self,
        bytes: u64,
        inputs: usize,
        capacity: usize,
    ) -> Option<usize> {
        // Staged routing kept 1-2 GiB Chrome release links at 16 workers; 32
        // measured 15% faster. Tens of thousands of small objects keep 40
        // busy (1-7% faster); byte-heavy links of that shape lose to memory
        // bandwidth (Chrome debug, 5.6 GiB: 4-11% slower at 40).
        let workers = if bytes >= 1 << 30 {
            if inputs >= 16_384 && bytes < 4 << 30 {
                40
            } else {
                32
            }
        } else if bytes >= 512 << 20 {
            self.widths.expanded
        } else {
            return None;
        };
        // Giant and many-object links take every core of a narrower host (i9).
        if capacity < workers && capacity >= 24 && (bytes >= 4 << 30 || inputs >= 16_384) {
            return Some(capacity);
        }
        (capacity >= workers).then_some(workers)
    }

    /// Refine sustained multi-GiB work after its actual size is known.
    #[inline]
    pub fn large_expansion(self, current: usize, bytes: u64, capacity: usize) -> Option<usize> {
        if current != self.widths.expanded || bytes < 2 << 30 {
            return None;
        }
        let workers = 32.min(capacity);
        (workers > current).then_some(workers)
    }

    /// Whether a shape has enough sustained parallel work to repay SMT.
    #[inline]
    pub fn smt_worthy(self, workload: Workload) -> bool {
        workload.estimated_bytes.is_some_and(|bytes| {
            bytes >= self.pre.smt_link_bytes
                || (workload.command_inputs >= self.pre.smt_min_inputs
                    && bytes >= self.dense_bytes(workload.command_inputs))
        })
    }

    /// Apply the measured SMT sibling ceiling without capping physical cores.
    #[inline]
    /// The byte-large route's width.
    pub fn wide_workers(self) -> usize {
        self.widths.wide
    }

    #[inline]
    pub fn cap_default_workers(self, workers: usize, logical_per_core: usize) -> usize {
        if logical_per_core > 1 {
            workers.min(self.widths.smt_ceiling)
        } else {
            workers
        }
    }

    /// Select the fallback single-pool width for a known full width.
    #[inline]
    pub fn single_workers(self, shape: SinglePoolWorkload, full: usize) -> usize {
        let Workload {
            command_inputs: inputs,
            estimated_bytes: bytes,
        } = shape.workload;
        if inputs == 2
            && shape.two_direct_files
            && bytes.is_some_and(|value| value < self.pre.small_link_bytes / 2)
        {
            return 2.min(full);
        }
        if shape.small_dynamic_link {
            return self.widths.minimum.min(full);
        }
        if self.dense_fan_in(shape.workload) {
            return self.widths.dense_fan_in.min(full);
        }
        if self.byte_large(shape.workload) && self.moderate(inputs) {
            return self.widths.wide.min(full);
        }
        if bytes.is_some_and(|value| value >= self.pre.small_link_bytes) {
            return full;
        }
        if inputs < self.pre.moderate_min_inputs
            && bytes.is_some_and(|value| value < self.pre.small_link_bytes / 2)
        {
            return self.widths.minimum.min(full);
        }
        let workers = (inputs / self.pre.inputs_per_worker)
            .max(self.widths.minimum)
            .min(full);
        if inputs >= self.pre.smt_min_inputs
            && bytes.is_some_and(|value| value < self.dense_bytes(inputs))
        {
            return workers.min(self.widths.narrow);
        }
        workers
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn input_placement_separates_reused_mid_sized_and_giant_links() {
        assert_eq!(PRODUCTION.input_placement((512 << 20) - 1), None);
        for bytes in [512 << 20, (2 << 30) - 1] {
            let route = PRODUCTION.input_placement(bytes).unwrap();
            assert_eq!(route.cores, 16);
            assert!(route.requires_reused_output);
            assert!(!route.accepts_reused_output((128 << 20) - 1));
            assert!(route.accepts_reused_output(128 << 20));
            assert!(route.accepts_reused_output((512 << 20) - 1));
            assert!(!route.accepts_reused_output(512 << 20));
        }
        for bytes in [2 << 30, u64::MAX] {
            let route = PRODUCTION.input_placement(bytes).unwrap();
            assert_eq!(route.cores, 32);
            assert!(!route.requires_reused_output);
        }
    }

    #[test]
    fn small_pe_route_requires_known_small_bytes_and_spare_capacity() {
        for bytes in [None, Some((1 << 20) + 1), Some(u64::MAX)] {
            assert_eq!(super::PeRoute::small_for_capacity(1, bytes, 48), None);
        }
        for capacity in [1, 4, 8] {
            assert_eq!(
                super::PeRoute::small_for_capacity(1, Some(1024), capacity),
                None
            );
        }
        for inputs in [0, 129] {
            assert_eq!(
                super::PeRoute::small_for_capacity(inputs, Some(1024), 48),
                None
            );
        }
        for bytes in [0, (1 << 20) - 1, 1 << 20] {
            let route = super::PeRoute::small_for_capacity(47, Some(bytes), 48).unwrap();
            assert_eq!(route.bootstrap_workers, 8);
            assert_eq!(route.finish_workers((128 << 20) + 1), 48);
        }
    }

    #[test]
    fn pe_route_uses_selected_bytes_and_preserves_small_host_capacity() {
        for capacity in [1, 4, 8] {
            assert_eq!(super::PeRoute::for_capacity(5, capacity), None);
        }
        for inputs in [0, 129, usize::MAX] {
            assert_eq!(super::PeRoute::for_capacity(inputs, 32), None);
        }
        for inputs in [1, 5, 128] {
            for capacity in [9, 16, 32, 96] {
                let route = super::PeRoute::for_capacity(inputs, capacity).unwrap();
                assert_eq!(route.bootstrap_workers, 8);
                assert_eq!(route.finish_workers(0), 8);
                assert_eq!(route.finish_workers(128 << 20), 8);
                assert_eq!(route.finish_workers((128 << 20) + 1), capacity);
                assert_eq!(route.finish_workers(u64::MAX), capacity);
            }
        }
    }

    use super::*;

    fn workload(command_inputs: usize, estimated_bytes: Option<u64>) -> Workload {
        Workload {
            command_inputs,
            estimated_bytes,
        }
    }

    fn single(command_inputs: usize, bytes: u64, capacity: usize) -> usize {
        PRODUCTION.single_workers(
            SinglePoolWorkload {
                workload: workload(command_inputs, Some(bytes)),
                two_direct_files: false,
                small_dynamic_link: false,
            },
            capacity,
        )
    }

    #[test]
    fn measured_affinity_matrix_is_stable() {
        // These are workload shapes from the frozen 2/4/8/12-capacity audit.
        let shapes = [
            ("tmux", workload(159, Some(1_121_976)), [2, 4, 4, 4]),
            ("nginx", workload(129, Some(4_810_281)), [2, 4, 8, 8]),
            ("w1", workload(2_001, Some(3_149_574)), [2, 4, 8, 8]),
            ("mid201", workload(201, Some(271_551)), [2, 4, 4, 4]),
        ];
        for (name, shape, expected) in shapes {
            for (capacity, workers) in [2, 4, 8, 12].into_iter().zip(expected) {
                assert_eq!(
                    single(
                        shape.command_inputs,
                        shape.estimated_bytes.unwrap(),
                        capacity
                    ),
                    workers,
                    "{name} at capacity {capacity}"
                );
            }
        }

        let w5 = workload(301, Some(12 << 20));
        let w10 = workload(33, Some(64 << 20));
        for capacity in [2, 4, 8] {
            assert_eq!(PRODUCTION.automatic_route(w5, capacity), None);
            assert_eq!(PRODUCTION.automatic_route(w10, capacity), None);
            assert_eq!(
                single(w5.command_inputs, w5.estimated_bytes.unwrap(), capacity),
                capacity
            );
            assert_eq!(
                single(w10.command_inputs, w10.estimated_bytes.unwrap(), capacity),
                capacity
            );
        }
        assert_eq!(
            PRODUCTION.automatic_route(w5, 12),
            Some(AutomaticRoute {
                bootstrap_workers: 8,
                post_workers: 8,
                late_post: None,
            })
        );
        assert_eq!(
            PRODUCTION.automatic_route(w10, 12),
            Some(AutomaticRoute {
                bootstrap_workers: 8,
                post_workers: 12,
                late_post: None,
            })
        );
    }

    #[test]
    fn every_input_and_byte_boundary_has_two_sided_coverage() {
        let input_boundaries = [16, 64, 96, 300, 336, 500, 512];
        let byte_boundaries = [4 << 20, 8 << 20, 24 << 20, 64 << 20, 256 << 20];
        for boundary in input_boundaries {
            for inputs in [boundary - 1, boundary, boundary + 1] {
                for bytes in byte_boundaries {
                    let shape = workload(inputs, Some(bytes));
                    let _ = PRODUCTION.automatic_route(shape, 48);
                    let _ = PRODUCTION.explicit_wide_route(Some(96), shape);
                    let _ = PRODUCTION.single_workers(
                        SinglePoolWorkload {
                            workload: shape,
                            two_direct_files: inputs == 2,
                            small_dynamic_link: false,
                        },
                        48,
                    );
                }
            }
        }
        for boundary in byte_boundaries {
            let below = boundary - 1;
            let at = boundary;
            let above = boundary + 1;
            for bytes in [below, at, above] {
                let _ = PRODUCTION.automatic_route(workload(300, Some(bytes)), 48);
                let _ = single(299, bytes, 48);
                let _ = single(512, bytes, 48);
            }
        }
    }

    #[test]
    fn many_small_inputs_widen_the_full_input_pool() {
        for bytes in [1 << 30, (4 << 30) - 1] {
            assert_eq!(
                PRODUCTION.full_input_single_pool(bytes, 16_384, 48),
                Some(40)
            );
        }
        assert_eq!(
            PRODUCTION.full_input_single_pool(4 << 30, 19_000, 48),
            Some(32)
        );
        assert_eq!(
            PRODUCTION.full_input_single_pool(2 << 30, 16_383, 48),
            Some(32)
        );
        let narrow = [39, 23].map(|c| PRODUCTION.full_input_single_pool(2 << 30, 19_000, c));
        assert_eq!(narrow, [Some(39), None]);
    }

    #[test]
    fn full_input_single_pool_requires_complete_volume_and_capacity() {
        let pool = |bytes, capacity| PRODUCTION.full_input_single_pool(bytes, 1_000, capacity);
        for bytes in [0, (512 << 20) - 1] {
            assert_eq!(pool(bytes, 48), None);
        }
        for bytes in [512 << 20, (1 << 30) - 1] {
            assert_eq!(
                (pool(bytes, 15), pool(bytes, 16), pool(bytes, 48)),
                (None, Some(16), Some(16))
            );
        }
        for bytes in [1 << 30, 2 << 30, (4 << 30) - 1, 4 << 30, u64::MAX] {
            assert_eq!(
                (pool(bytes, 23), pool(bytes, 32), pool(bytes, 48)),
                (None, Some(32), Some(32))
            );
            let giant = bytes >= 4 << 30;
            assert_eq!(
                (pool(bytes, 24), pool(bytes, 31)),
                (giant.then_some(24), giant.then_some(31))
            );
        }
    }

    #[test]
    fn large_expansion_requires_sustained_work_and_available_capacity() {
        for current in [1, 4, 8, 12, 24, 32, 48] {
            assert_eq!(PRODUCTION.large_expansion(current, 8 << 30, 48), None);
        }
        assert_eq!(PRODUCTION.large_expansion(16, (2 << 30) - 1, 48), None);
        for capacity in [1, 8, 16] {
            assert_eq!(PRODUCTION.large_expansion(16, 2 << 30, capacity), None);
        }
        for capacity in [24, 32, 48, 96] {
            assert_eq!(
                PRODUCTION.large_expansion(16, 2 << 30, capacity),
                Some(capacity.min(32))
            );
        }
    }

    #[test]
    fn moderate_and_dense_boundaries_keep_their_actions() {
        assert_eq!(
            PRODUCTION.automatic_route(workload(299, Some(12 << 20)), 48),
            None
        );
        assert_eq!(
            PRODUCTION.automatic_route(workload(300, Some(12 << 20)), 48),
            Some(AutomaticRoute {
                bootstrap_workers: 8,
                post_workers: 8,
                late_post: Some(LatePostRoute {
                    min_command_inputs: 336,
                    min_expanded_units: 1_024,
                    min_expanded_bytes: 64 << 20,
                    volume_only_bytes: 256 << 20,
                    workers: 16,
                }),
            })
        );
        assert_eq!(
            PRODUCTION.automatic_route(workload(499, Some(24 << 20)), 48),
            None
        );
        assert_eq!(
            PRODUCTION.automatic_route(workload(500, Some(24 << 20)), 12),
            Some(AutomaticRoute {
                bootstrap_workers: 8,
                post_workers: 12,
                late_post: None,
            })
        );
        assert_eq!(
            PRODUCTION.automatic_route(workload(512, Some(24 << 20)), 48),
            None
        );
    }

    #[test]
    fn automatic_route_preserves_every_production_gate() {
        for (inputs, bytes, capacity) in [
            (299, 20 << 20, 48),
            (3, 24 << 20, 48),
            (500, 1, 48),
            (2_000, 4 << 20, 48),
            (299, 12 << 20, 48),
            (300, 32 << 20, 8),
            (300, 32 << 20, 11),
            (192, 16 << 20, 48),
            (299, 16 << 20, 48),
            (499, 24 << 20, 48),
            (512, 24 << 20, 48),
        ] {
            assert_eq!(
                PRODUCTION.automatic_route(workload(inputs, Some(bytes)), capacity),
                None
            );
        }

        for (inputs, capacity, post_workers) in [
            (16, 48, 12),
            (96, 48, 12),
            (192, 48, 12),
            (299, 48, 12),
            (500, 48, 12),
            (511, 48, 12),
        ] {
            let route = PRODUCTION
                .automatic_route(workload(inputs, Some(24 << 20)), capacity)
                .unwrap();
            assert_eq!(
                (route.bootstrap_workers, route.post_workers),
                (8, post_workers)
            );
            let late = route.late_post.unwrap();
            assert!(!late.applies(inputs, 10_000, (1 << 30) - 1));
            assert!(!late.applies(inputs, 1_023, 1 << 30));
            assert!(late.applies(inputs, 1_024, 1 << 30));
            assert_eq!(late.workers, 16);
        }
        assert_eq!(
            PRODUCTION.automatic_route(workload(499, None), 12),
            Some(AutomaticRoute {
                bootstrap_workers: 8,
                post_workers: 8,
                late_post: None,
            })
        );
        assert!(PRODUCTION.declines_archive_rescue(workload(300, Some(12 << 20))));
        assert!(PRODUCTION.declines_archive_rescue(workload(499, Some(24 << 20))));
        assert!(PRODUCTION.declines_archive_rescue(workload(512, Some(24 << 20))));
        assert!(!PRODUCTION.declines_archive_rescue(workload(299, Some(12 << 20))));
    }

    #[test]
    fn large_expansion_refinement_respects_capacity_and_explicit_widths() {
        let shape = workload(133, Some(24 << 20));
        for capacity in [12, 15] {
            assert!(
                PRODUCTION
                    .automatic_route(shape, capacity)
                    .unwrap()
                    .late_post
                    .is_none()
            );
        }
        let route = PRODUCTION.automatic_route(shape, 16).unwrap();
        assert_eq!(route.late_post.unwrap().workers, 16);
        assert_eq!(PRODUCTION.explicit_wide_route(Some(16), shape), None);
        assert_eq!(PRODUCTION.explicit_wide_route(Some(8), shape), None);
    }

    #[test]
    fn late_and_archive_refinements_are_stable() {
        let late = PRODUCTION
            .automatic_route(workload(300, Some(12 << 20)), 48)
            .unwrap()
            .late_post
            .unwrap();
        assert!(!late.applies(335, 1_024, 64 << 20));
        assert!(!late.applies(336, 1_023, 64 << 20));
        assert!(!late.applies(336, 1_024, (64 << 20) - 1));
        assert!(late.applies(336, 1_024, 64 << 20));
        assert!(!late.applies(300, 1_023, 256 << 20));
        assert!(late.applies(300, 1_024, 256 << 20));

        assert_eq!(
            PRODUCTION.expanded_refinement(
                4,
                ExpandedWorkload {
                    command_inputs: 161,
                    units: 1_235,
                    bytes: 149 << 20,
                },
                48,
            ),
            Some(16)
        );
        for shape in [
            ExpandedWorkload {
                command_inputs: 95,
                units: 1_235,
                bytes: 149 << 20,
            },
            ExpandedWorkload {
                command_inputs: 161,
                units: 511,
                bytes: 149 << 20,
            },
            ExpandedWorkload {
                command_inputs: 161,
                units: 1_235,
                bytes: 63 << 20,
            },
        ] {
            assert_eq!(PRODUCTION.expanded_refinement(4, shape, 48), None);
        }
        assert_eq!(
            PRODUCTION.expanded_refinement(
                8,
                ExpandedWorkload {
                    command_inputs: 161,
                    units: 1_235,
                    bytes: 149 << 20,
                },
                48,
            ),
            None
        );
    }

    #[test]
    fn explicit_wide_route_preserves_measured_lifecycles() {
        let cases = [
            (81, 24 << 20, 8, 12),
            (301, 5 << 20, 4, 12),
            (321, 29 << 20, 12, 12),
            (715, 5 << 20, 24, 96),
            (2_000, 3 << 20, 8, 96),
        ];
        for (inputs, bytes, bootstrap_workers, post_workers) in cases {
            assert_eq!(
                PRODUCTION.explicit_wide_route(Some(96), workload(inputs, Some(bytes))),
                Some(AutomaticRoute {
                    bootstrap_workers,
                    post_workers,
                    late_post: None,
                })
            );
        }
        assert_eq!(
            PRODUCTION.explicit_wide_route(Some(32), workload(715, Some(5 << 20))),
            None
        );
        assert_eq!(
            PRODUCTION.explicit_wide_route(Some(64), workload(301, Some(5 << 20))),
            None
        );
        assert_eq!(
            PRODUCTION.explicit_wide_route(Some(96), workload(63, Some(24 << 20))),
            None
        );
    }

    #[test]
    fn smt_ceiling_applies_only_to_siblings() {
        assert_eq!(PRODUCTION.cap_default_workers(56, 2), 24);
        assert_eq!(PRODUCTION.cap_default_workers(24, 2), 24);
        assert_eq!(PRODUCTION.cap_default_workers(56, 1), 56);
    }

    #[test]
    fn single_pool_preserves_measured_special_cases() {
        let cases = [
            (94, 4_141_734, 24, 4),
            (201, 271_551, 24, 4),
            (219, 2_118_387, 24, 4),
            (2_001, 3_149_574, 24, 8),
            (129, 4_810_281, 24, 8),
            (137, 5_600_149, 24, 8),
            (715, 5 << 20, 32, 16),
            (512, 2 << 20, 32, 16),
            (511, 2 << 20, 32, 31),
            (293, 12 << 20, 24, 24),
            (191, 16 << 20, 56, 56),
            (192, 16 << 20, 56, 56),
            (299, 16 << 20, 56, 56),
            (300, 16 << 20, 56, 56),
            (499, 24 << 20, 56, 12),
            (500, 24 << 20, 56, 56),
            (300, 24 << 20, 8, 8),
        ];
        for (inputs, bytes, capacity, expected) in cases {
            assert_eq!(single(inputs, bytes, capacity), expected, "inputs={inputs}");
        }

        assert_eq!(
            PRODUCTION.single_workers(
                SinglePoolWorkload {
                    workload: workload(23, Some(19 << 20)),
                    two_direct_files: false,
                    small_dynamic_link: true,
                },
                24,
            ),
            4
        );
    }

    #[test]
    fn two_worker_route_requires_two_priced_direct_files() {
        let workers = |inputs, bytes, direct, capacity| {
            PRODUCTION.single_workers(
                SinglePoolWorkload {
                    workload: workload(inputs, Some(bytes)),
                    two_direct_files: direct,
                    small_dynamic_link: false,
                },
                capacity,
            )
        };
        assert_eq!(workers(1, 1, true, 24), 4);
        assert_eq!(workers(2, (8 << 20) / 2 - 1, true, 24), 2);
        assert_eq!(workers(3, 1, true, 24), 4);
        assert_eq!(workers(2, 1, false, 24), 4);
        assert_eq!(workers(2, (8 << 20) / 2, true, 24), 4);
        assert_eq!(workers(2, 1, true, 1), 1);
    }
}
