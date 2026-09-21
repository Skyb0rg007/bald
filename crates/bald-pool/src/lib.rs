//! Worker-pool sizing.
//!
//! rayon's default is one worker per *logical* CPU. On a big SMT host that is
//! measurably the wrong number for this linker: every phase alternates short
//! parallel bursts with serial stretches, and an idle rayon worker spins and
//! yields before it sleeps — 4,209 `sched_yield` calls in a 32-thread mold
//! self-link at 8 workers, 16,211 at 32. The spin does not just waste CPU, it
//! *slows the serial stretches down*, because the spinners are competing for
//! the same physical cores (and, on SMT, the same execution ports). The
//! measured effect on an i9-14900K (8 P-cores + 16 E-cores, 32 logical),
//! paired interleaved A/B of 32 workers vs 16, wall-clock ratio 16/32:
//!
//! ```text
//!   musl static     0.72     W5 C++ -g       0.77
//!   W1 many-object  0.83     W7 -ffunction-sections  0.72
//!   W6 mold link    0.84     W8 + --gc-sections      0.86
//! ```
//!
//! Every workload, small and large. The curve is a plateau from ~16 to ~24
//! workers on that host (16 vs 24 is a tie, 12 is 2-6% worse), so the policy
//! only has to land inside it, not hit a precise optimum.
//!
//! The baseline remains one worker per physical core, inferred from a single
//! sysfs read rather than a per-CPU topology walk. That avoids the worst spin
//! tax on small/many-tiny-object links. Large-byte links leave useful SMT
//! capacity idle during their longer parallel passes, however. On the same
//! i9, under a 16-logical-CPU P-core affinity, an interleaved 51-run sweep
//! found 12 workers consistently best:
//!
//! ```text
//!                 8 workers   12 workers   16 workers
//!   mold link       25.48        24.46        25.30 ms
//!   +gc-sections    25.94        25.00        25.57 ms
//!   Rust debug      27.85        27.40        27.07 ms
//! ```
//!
//! `build_sized` therefore adds a bounded half-core SMT reserve for either
//! a byte-large link or hundreds of non-trivial objects: physical +
//! physical/2, with the bonus capped at eight workers. Thus a substantial
//! link under 16 allowed logical CPUs uses 12 workers and the unrestricted
//! 32-CPU hybrid host uses 24 (already measured in the old 16-24 plateau).
//! Round 247 reproduced that plateau on a uniform 48-core/96-thread host, so
//! automatic SMT pools also stop at 24 instead of scaling the physical-core
//! baseline without bound. Small and non-SMT hosts remain uncapped: halving a
//! 4-core CI container would be a real loss, while independent physical cores
//! need not share the cold-faulting ceiling measured for siblings.
//!
//! Overridable, in precedence order: `--threads=N` / `--no-threads`, then
//! `RAYON_NUM_THREADS`, then this policy.

use bald_pool_policy::{
    AutomaticRoute, ExpandedWorkload, PRODUCTION, SinglePoolWorkload, Workload,
};
use bald_pool_topology::TopologySnapshot;
use bald_process_lifetime::ProcessLifetime;

use bald_pool_policy::PeRoute;

pub fn pe_route(
    environment: bald_env::WorkerConfig,
    requested: Option<usize>,
    inputs: usize,
) -> Option<PeRoute> {
    if !allows_automatic_route(environment, requested) || !(1..=128).contains(&inputs) {
        return None;
    }
    PeRoute::for_capacity(inputs, threads(environment, requested))
}

/// Route small cold PE links without overriding invocation-level controls.
pub fn pe_small_route(
    environment: bald_env::WorkerConfig,
    requested: Option<usize>,
    inputs: usize,
    bytes: Option<u64>,
) -> Option<PeRoute> {
    if !allows_automatic_route(environment, requested)
        || bytes.is_none_or(|bytes| bytes > PeRoute::SMALL_INPUT_BYTES)
    {
        return None;
    }
    PeRoute::small_for_capacity(
        inputs,
        bytes,
        automatic_threads(TopologySnapshot::place_on_performance_cores()),
    )
}

/// Bound an explicitly very wide pool on moderate and large fan-in links.
///
/// Opening and faulting hundreds of independent files saturates well before
/// the later compute-heavy phases do. At 96 requested workers W8 expands in
/// roughly 18 ms versus 11 ms at 24, while resolution and layout still repay
/// the wider pool once the inputs are resident. The same cliff is steeper on
/// moderate commands: at 96 requested workers a 301-input C++ release link
/// expands in 20.6 ms versus 1.8 ms at four. A two-stage route lets large links
/// honor the explicit width later without making expansion pay that
/// kernel-contention cliff. Moderate links finish sooner without restoring
/// the oversized pool: an 81-input Rust release link's post-expand
/// work measures 23.1 ms at twelve workers versus 38.8 ms at 96. Large fan-in
/// links retain the requested width because their later phases do repay it.
/// Command fan-in, rather than the direct-byte estimate, admits the lower
/// band: archive-heavy links can estimate only 2--9 MiB before expanding to
/// 94--308 MiB, and the captured corpus still consistently prefers 8 -> 12.
pub fn explicit_wide_route(
    environment: bald_env::WorkerConfig,
    requested: Option<usize>,
    inputs: usize,
    bytes: Option<u64>,
) -> Option<AutomaticRoute> {
    let requested_workers = requested.or_else(|| environment.threads());
    PRODUCTION.explicit_wide_route(
        requested_workers,
        Workload {
            command_inputs: inputs,
            estimated_bytes: bytes,
        },
    )
}

pub fn automatic_post_workers(inputs: usize, bytes: Option<u64>) -> Option<usize> {
    PRODUCTION.automatic_post_workers(Workload {
        command_inputs: inputs,
        estimated_bytes: bytes,
    })
}

fn automatic_route_for_capacity(
    inputs: usize,
    bytes: Option<u64>,
    capacity: usize,
) -> Option<AutomaticRoute> {
    PRODUCTION.automatic_route(
        Workload {
            command_inputs: inputs,
            estimated_bytes: bytes,
        },
        capacity,
    )
}

/// Select the normal automatic ELF route when no explicit width overrides it.
///
/// `--threads=N` and any `RAYON_NUM_THREADS` setting retain their historical
/// single-pool meaning. The two-stage policy is therefore automatic rather
/// than opt-in, while existing build configurations remain authoritative.
pub fn automatic_route(
    environment: bald_env::WorkerConfig,
    requested: Option<usize>,
    inputs: usize,
    bytes: Option<u64>,
) -> Option<AutomaticRoute> {
    if !allows_automatic_route(environment, requested) {
        return None;
    }
    // Reject ineligible shapes before topology reads. This is the normal path
    // for small links, so routing adds only integer comparisons there.
    automatic_post_workers(inputs, bytes)?;
    // Capture the kernel-reported mask after heterogeneous-core placement.
    // Failed placement therefore routes from the original allowed CPUs rather
    // than a performance-core count that was never actually applied.
    let capacity = TopologySnapshot::place_on_performance_cores().worker_capacity();
    automatic_route_for_capacity(inputs, bytes, capacity)
}

/// Whether invocation-level controls leave the automatic router authoritative.
///
/// This deliberately does not inspect host capacity or workload shape. The
/// pre-expansion estimator uses it only to avoid archive-rescue metadata probes
/// when an explicit width will suppress automatic routing regardless.
pub fn allows_automatic_route(
    environment: bald_env::WorkerConfig,
    requested: Option<usize>,
) -> bool {
    requested.is_none() && !environment.configured()
}

/// Workers to run the parallel phases with.
pub fn threads(environment: bald_env::WorkerConfig, requested: Option<usize>) -> usize {
    if let Some(n) = requested {
        return n.max(1);
    }
    if let Some(n) = environment.threads() {
        return n;
    }
    automatic_threads(TopologySnapshot::current())
}

/// Restrict eligible automatic non-GC links before any worker pools exist.
pub fn prefer_output_placement(input_bytes: u64, output: &std::path::Path) {
    let Some(route) = PRODUCTION.input_placement(input_bytes) else {
        return;
    };
    if route.requires_reused_output
        && !reusable_ext4_output_bytes(output)
            .is_some_and(|bytes| route.accepts_reused_output(bytes))
    {
        return;
    }
    TopologySnapshot::prefer_distinct_physical_cores(route.cores);
}

fn reusable_ext4_output_bytes(path: &std::path::Path) -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        use std::os::{fd::AsRawFd, unix::fs::OpenOptionsExt};
        // This is only a scheduling hint. A replaced/truncated output is still
        // opened and validated normally by the output transaction later.
        if !reusable_placement_metadata(&std::fs::symlink_metadata(path).ok()?) {
            return None;
        }
        // Probe the writer's read/write access without changing bytes. This
        // also declines running executables (ETXTBSY), which require replacement.
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(path)
            .ok()?;
        let metadata = file.metadata().ok()?;
        if !reusable_placement_metadata(&metadata) {
            return None;
        }
        let mut information = std::mem::MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: fstatfs initializes the correctly sized record on success.
        if unsafe { libc::fstatfs(file.as_raw_fd(), information.as_mut_ptr()) } != 0 {
            return None;
        }
        // SAFETY: the successful call above initialized the record.
        (unsafe { information.assume_init() }.f_type == 0xef53).then_some(metadata.len())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        None
    }
}

#[cfg(target_os = "linux")]
fn reusable_placement_metadata(metadata: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    // Match bald_output_io::reusable_metadata's executable-output rules,
    // then exclude sparse files whose allocation still needs fresh work.
    metadata.is_file()
        && metadata.mode() & 0o7777 == 0o755
        && metadata.nlink() == 1
        && metadata
            .blocks()
            .checked_mul(512)
            .is_some_and(|bytes| bytes >= metadata.len())
}

fn automatic_threads(topology: TopologySnapshot) -> usize {
    // A verified performance-only mask deliberately excludes efficiency cores.
    if let Some(p) = topology.performance_cores() {
        return p.max(1);
    }
    let logical = topology.logical_cpus();
    // Below the oversubscription threshold the spin tax is small and the
    // cores are worth more than the quiet: keep them all.
    if logical <= 8 {
        return logical;
    }
    topology.physical_cores().max(8).min(logical)
}

/// Pool width for a link with `inputs` input arguments totalling roughly
/// `bytes`, when the caller could price them.
///
/// A full-width pool costs more than it returns on a small link: every
/// parallel region is tenths of a millisecond, and a twelve-worker fan-out
/// pays twelve wake-ups to save less, on top of ~25 us per thread to spawn
/// them. Measured minima, cold links:
///
///   musl-static (3 inputs)    4 thr 2.281 ms   8 thr 2.392   12 thr 2.644
///   9 objects                 4 thr 2.054      8 thr 3.128   12 thr 3.219
///   61 objects                4 thr 3.088      8 thr 3.329   12 thr 3.403
///   201 objects               4 thr 3.785      8 thr 3.976   12 thr 3.247
///   300 C++ TUs               4 thr 7.309      8 thr 6.274   12 thr 6.249
///   2000 objects              4 thr 9.954      8 thr 8.436   12 thr 8.688
///
/// The baseline width therefore tracks the count, one worker per sixteen
/// inputs, floored at four and capped at the machine. Exactly two directly
/// named inputs below 4 MiB are a measured exception and use two workers;
/// count-first eligibility keeps every other command's inactive path cheap.
/// Later repository links exposed two more byte-light exceptions: the count
/// ramp over-sizes sub-300-input links such as Toybox and NeoMutt, while
/// thousands of ultra-tiny objects do not repay the physical-core width.
/// Those shapes are kept at four and eight workers respectively. Byte-large
/// links retain the full pool.
///
/// Refine an underpriced archive-heavy link once expansion reveals its exact
/// unit stream. A command can name only small archive files while those
/// archives expand to hundreds of substantial objects; the pre-expansion
/// stat sample then selects four workers even though the remaining phases
/// have enough parallel work for a wider pool.
pub fn expanded_refinement_workers(
    environment: bald_env::WorkerConfig,
    requested: Option<usize>,
    current: usize,
    command_inputs: usize,
    units: usize,
    bytes: u64,
) -> Option<usize> {
    expanded_refinement_workers_for_capacity(
        environment,
        requested,
        current,
        command_inputs,
        units,
        bytes,
        TopologySnapshot::current().worker_capacity(),
    )
}

fn expanded_refinement_workers_for_capacity(
    environment: bald_env::WorkerConfig,
    requested: Option<usize>,
    current: usize,
    command_inputs: usize,
    units: usize,
    bytes: u64,
    capacity: usize,
) -> Option<usize> {
    if !allows_automatic_route(environment, requested) {
        return None;
    }
    PRODUCTION.expanded_refinement(
        current,
        ExpandedWorkload {
            command_inputs,
            units,
            bytes,
        },
        capacity,
    )
}

/// Widen measured multi-GiB non-GC work while respecting explicit controls.
pub fn large_expansion_workers(
    environment: bald_env::WorkerConfig,
    requested: Option<usize>,
    current: usize,
    bytes: u64,
    gc_sections: bool,
) -> Option<usize> {
    if gc_sections || !allows_automatic_route(environment, requested) {
        return None;
    }
    PRODUCTION.large_expansion(current, bytes, usize::MAX)?;
    PRODUCTION.large_expansion(current, bytes, TopologySnapshot::current().physical_cores())
}

/// Select a single pool from the full census already priced for large non-GC
/// inputs. None denotes that this more expensive census was not collected.
pub fn full_input_single_workers(
    environment: bald_env::WorkerConfig,
    requested: Option<usize>,
    bytes: Option<u64>,
) -> Option<usize> {
    if !allows_automatic_route(environment, requested) {
        return None;
    }
    let bytes = bytes?;
    PRODUCTION.full_input_single_pool(bytes, usize::MAX)?;
    PRODUCTION.full_input_single_pool(bytes, TopologySnapshot::current().physical_cores())
}

pub fn build_sized(
    environment: bald_env::WorkerConfig,
    requested: Option<usize>,
    inputs: usize,
    bytes: Option<u64>,
    two_direct_files: bool,
    small_dynamic_link: bool,
) -> Result<rayon::ThreadPool, rayon::ThreadPoolBuildError> {
    sized_builder(
        environment,
        requested,
        inputs,
        bytes,
        two_direct_files,
        small_dynamic_link,
    )
    .build()
}

/// Apply the same placement and worker budget before configuring pool lifetime
/// or caller participation. Worker threads inherit the selected affinity.
pub fn sized_builder(
    environment: bald_env::WorkerConfig,
    requested: Option<usize>,
    inputs: usize,
    bytes: Option<u64>,
    two_direct_files: bool,
    small_dynamic_link: bool,
) -> rayon::ThreadPoolBuilder {
    let explicit = requested.is_some() || environment.configured();
    // Before the pool exists, so the workers inherit the verified mask. An
    // explicit worker count suppresses both placement and topology discovery.
    let topology = (!explicit).then(TopologySnapshot::place_on_performance_cores);
    let mut full = topology.map_or_else(|| threads(environment, requested), automatic_threads);
    // Two shapes have enough sustained parallel work to repay SMT siblings:
    // a byte-large/archive-heavy link, or hundreds of non-trivial objects.
    // The density gate deliberately excludes W1's 2000 ultra-tiny objects
    // (1.5 KiB each), where extra workers only amplify open/fault contention,
    // while admitting W6/W8's 715 relocation-heavy objects (~6 KiB each).
    let workload = Workload {
        command_inputs: inputs,
        estimated_bytes: bytes,
    };
    let smt_worthy = PRODUCTION.smt_worthy(workload);
    if let Some(topology) = topology {
        if smt_worthy && topology.logical_per_core() > 1 {
            full = (full + (full / 2).min(8)).min(topology.logical_cpus());
        }
        full = PRODUCTION.cap_default_workers(full, topology.logical_per_core());
    }
    let mut n = full;
    if !explicit {
        n = PRODUCTION.single_workers(
            SinglePoolWorkload {
                workload,
                two_direct_files,
                small_dynamic_link,
            },
            full,
        );
    }
    rayon::ThreadPoolBuilder::new().num_threads(n)
}

pub fn build(
    environment: bald_env::WorkerConfig,
    requested: Option<usize>,
) -> Result<rayon::ThreadPool, rayon::ThreadPoolBuildError> {
    let n = if requested.is_none() && !environment.configured() {
        automatic_threads(TopologySnapshot::place_on_performance_cores())
    } else {
        threads(environment, requested)
    };
    build_n(n)
}

fn build_n(n: usize) -> Result<rayon::ThreadPool, rayon::ThreadPoolBuildError> {
    rayon::ThreadPoolBuilder::new().num_threads(n).build()
}

/// Run one link stage in an explicitly owned pool, then keep its workers alive
/// past the caller-visible completion boundary. Bald is a one-shot process;
/// dropping the executor here would put thread teardown on the critical path.
pub fn install_one_shot<OP, R>(pool: rayon::ThreadPool, operation: OP) -> R
where
    OP: FnOnce() -> R + Send,
    R: Send,
{
    let pool = ProcessLifetime::new(pool);
    pool.value().install(operation)
}

/// Few direct objects cannot feed a wide executor between serial layout phases.
/// Keep the full requested width, but park its unused workers sooner.
pub fn short_direct_search(few_direct_files: bool, bytes: Option<u64>, workers: usize) -> bool {
    workers > 32 && few_direct_files && bytes.is_some_and(|bytes| PRODUCTION.is_small_link(bytes))
}

// No link work is published until caller-owned pool construction returns.
// Hold wide workers out of empty-queue searches while their siblings start.
// Release them on every exit, including partial thread-spawn failure/unwind.
struct StartupGuard(std::sync::Arc<std::sync::OnceLock<()>>);

/// How workers wait until caller-owned pool construction publishes work.
#[derive(Clone, Copy)]
pub enum StartupWait {
    /// Let the pool's existing idle search park workers as they start.
    WorkerIdle,
    Park,
    Backoff,
}

/// Small direct links cannot feed SMT siblings during pool construction.
/// Let their existing short idle search park workers independently, avoiding
/// both startup spinning and a gate that wakes every worker at once. Pools
/// within physical capacity retain the lower-latency spinning startup.
pub fn direct_startup_wait(short_search: bool, workers: usize) -> StartupWait {
    if short_search && workers > TopologySnapshot::current().physical_cores() {
        StartupWait::WorkerIdle
    } else {
        StartupWait::Backoff
    }
}

impl StartupWait {
    fn wait(self, ready: &std::sync::OnceLock<()>) {
        match self {
            Self::WorkerIdle => unreachable!("worker idle startup does not use a gate"),
            Self::Park => {
                ready.wait();
            }
            Self::Backoff => {
                let backoff = crossbeam_utils::Backoff::new();
                while ready.get().is_none() {
                    backoff.spin();
                }
            }
        }
    }
}

impl Drop for StartupGuard {
    fn drop(&mut self) {
        let _ = self.0.set(());
    }
}

/// Build a pool with compact first arenas installed as its workers start.
/// This is the shared Wasm/ELF startup path: seeding needs no broadcast or
/// second synchronization after construction. Caller participation is only
/// appropriate for process-lifetime pools because Rayon retains its registry.
pub fn build_seeded(
    builder: rayon::ThreadPoolBuilder,
    seed: Option<bald_input_storage::CompactArenaSeed>,
    use_caller: bool,
    startup_wait: StartupWait,
) -> Result<rayon::ThreadPool, rayon::ThreadPoolBuildError> {
    let use_caller = use_caller && rayon::current_thread_index().is_none();
    let startup = (use_caller
        && builder.get_num_threads() > 32
        && !matches!(startup_wait, StartupWait::WorkerIdle))
    .then(|| StartupGuard(std::sync::Arc::new(std::sync::OnceLock::new())));
    let seed = seed.map(std::sync::Arc::new);
    let builder = if seed.is_some() || startup.is_some() {
        let worker_seed = seed.clone();
        let ready = startup.as_ref().map(|guard| guard.0.clone());
        builder.start_handler(move |index| {
            if let Some(seed) = &worker_seed {
                seed.install_worker(index);
            }
            if let Some(ready) = &ready {
                startup_wait.wait(ready);
            }
        })
    } else {
        builder
    };
    if use_caller {
        let pool = builder.use_current_thread().build()?;
        // Rayon's caller-owned lane does not run the start handler.
        if let Some(seed) = seed {
            seed.install_worker(0);
        }
        Ok(pool)
    } else {
        builder.build()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn full_input_single_pool_preserves_user_worker_choices() {
        let automatic = bald_env::WorkerConfig::default();
        for requested in [0, 1, 4, 16, 32, 96] {
            assert_eq!(
                super::full_input_single_workers(automatic, Some(requested), Some(768 << 20)),
                None
            );
        }
        assert_eq!(
            super::full_input_single_workers(automatic, None, None),
            None
        );
    }

    #[test]
    fn large_expansion_preserves_explicit_widths_and_gc_routes() {
        let environment = bald_env::WorkerConfig::default();
        for requested in [0, 1, 4, 16, 32, 96] {
            assert_eq!(
                super::large_expansion_workers(environment, Some(requested), 16, 8 << 30, false),
                None
            );
        }
        assert_eq!(
            super::large_expansion_workers(environment, None, 16, 8 << 30, true),
            None
        );
    }

    #[test]
    fn small_pe_route_preserves_explicit_workers() {
        for requested in [0, 1, 4, 16, 96] {
            assert_eq!(
                super::pe_small_route(
                    bald_env::WorkerConfig::default(),
                    Some(requested),
                    1,
                    Some(512)
                ),
                None
            );
        }
    }

    #[test]
    fn startup_guard_releases_waiters_on_unwind() {
        let ready = std::sync::Arc::new(std::sync::OnceLock::new());
        let (send, receive) = std::sync::mpsc::channel();
        let waiting = ready.clone();
        let waiter = std::thread::spawn(move || {
            waiting.wait();
            send.send(()).unwrap();
        });
        let result = std::panic::catch_unwind(|| {
            let _guard = super::StartupGuard(ready);
            panic!("simulate failed construction");
        });
        assert!(result.is_err());
        receive
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        waiter.join().unwrap();
    }

    #[test]
    fn wide_seeded_pool_runs_every_worker_and_wakes_after_idle() {
        for short_search in [false, true] {
            for startup_wait in [
                super::StartupWait::Park,
                super::StartupWait::Backoff,
                super::StartupWait::WorkerIdle,
            ] {
                std::thread::spawn(move || {
                    let pool = super::build_seeded(
                        rayon::ThreadPoolBuilder::new()
                            .num_threads(48)
                            .short_idle_search(short_search)
                            .skip_empty_stealers(short_search),
                        None,
                        true,
                        startup_wait,
                    )
                    .unwrap();
                    assert_eq!(pool.current_num_threads(), 48);
                    for _ in 0..2 {
                        assert_eq!(
                            pool.broadcast(|context| context.index()),
                            (0..48).collect::<Vec<_>>()
                        );
                        std::thread::sleep(std::time::Duration::from_millis(20));
                    }
                })
                .join()
                .unwrap();
            }
        }
    }

    #[test]
    fn seeded_pool_preserves_width_arenas_and_nested_install() {
        for use_caller in [false, true] {
            // A caller-owned Rayon registry belongs to this thread's lifetime.
            std::thread::spawn(move || {
                let storage = bald_input_storage::LinkStorage::new();
                let seed = bald_input_storage::CompactArenaSeed::reserve_with_block(
                    storage.clone(),
                    4,
                    512 * 1024,
                );
                let pool = super::build_seeded(
                    rayon::ThreadPoolBuilder::new().num_threads(4),
                    seed,
                    use_caller,
                    super::StartupWait::Park,
                )
                .unwrap();
                assert_eq!(pool.current_num_threads(), 4);
                assert_eq!(rayon::current_thread_index(), use_caller.then_some(0));
                let blocks = pool.broadcast(|context| {
                    storage.with_arena(|arena| {
                        let block = arena.alloc(8);
                        assert_eq!(block, &[0; 8]);
                        block.fill(context.index() as u8 + 1);
                        &*block
                    })
                });
                for (index, block) in blocks.iter().enumerate() {
                    assert_eq!(*block, &[index as u8 + 1; 8]);
                }
                pool.install(|| {
                    // Reusing this entry point inside Rayon must build a
                    // regular nested pool, not try to claim the caller twice.
                    let nested = super::build_seeded(
                        rayon::ThreadPoolBuilder::new().num_threads(2),
                        None,
                        true,
                        super::StartupWait::Park,
                    )
                    .unwrap();
                    assert_eq!(nested.install(|| rayon::join(|| 17, || 25)), (17, 25));
                });
            })
            .join()
            .unwrap();
        }
    }
}
