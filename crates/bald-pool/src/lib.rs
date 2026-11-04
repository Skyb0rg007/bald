//! Worker-pool sizing and lifecycle.
//!
//! Explicit thread options take precedence over `RAYON_NUM_THREADS`, then
//! automatic policy. `bald-pool-policy` chooses widths from workload shape;
//! `bald-pool-topology` supplies the available CPUs and physical-core count.
//! Narrow pools limit wake-up and spin costs between short parallel phases.
//! Input expansion can refine the estimate before later phases begin.

use bald_pool_policy::{AutomaticRoute, ExpandedWorkload, PRODUCTION, PeRoute, SinglePoolWorkload, Workload};
use bald_pool_topology::TopologySnapshot;
use bald_process_lifetime::LinkLifetime;

fn workload(inputs: usize, bytes: Option<u64>) -> Workload {
    Workload { command_inputs: inputs, estimated_bytes: bytes }
}

pub fn pe_route(environment: bald_env::WorkerConfig, requested: Option<usize>, inputs: usize) -> Option<PeRoute> {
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
    if !allows_automatic_route(environment, requested) || bytes.is_none_or(|bytes| bytes > PeRoute::SMALL_INPUT_BYTES) {
        return None;
    }
    PeRoute::small_for_capacity(inputs, bytes, automatic_threads(TopologySnapshot::place_on_performance_cores()))
}

/// Bound an explicitly very wide pool on moderate and large fan-in links.
///
/// Opening and faulting hundreds of independent files saturates well before
/// the later compute-heavy phases do, so a wide pool makes expansion pay a
/// kernel-contention cliff (W8: 18 ms at 96 workers versus 11 ms at 24). A
/// two-stage route expands narrow; large fan-in links then restore the
/// requested width, which their later phases repay, while moderate links
/// finish at twelve workers. Command fan-in rather than the direct-byte
/// estimate admits the lower band, since archive-heavy links can estimate only
/// a few MiB before expanding to hundreds.
pub fn explicit_wide_route(
    environment: bald_env::WorkerConfig,
    requested: Option<usize>,
    inputs: usize,
    bytes: Option<u64>,
) -> Option<AutomaticRoute> {
    // A staged route must preserve the same bound as the initial pool.
    // Otherwise a huge embedding/environment request is clamped for input
    // loading, then restored unbounded for the post-expansion pool.
    let requested_workers =
        requested.or_else(|| environment.threads()).map(|workers| workers.clamp(1, bald_pool_policy::MAX_THREADS));
    PRODUCTION.explicit_wide_route(requested_workers, workload(inputs, bytes))
}

fn automatic_post_workers(inputs: usize, bytes: Option<u64>) -> Option<usize> {
    PRODUCTION.automatic_post_workers(workload(inputs, bytes))
}

fn automatic_route_for_capacity(inputs: usize, bytes: Option<u64>, capacity: usize) -> Option<AutomaticRoute> {
    PRODUCTION.automatic_route(workload(inputs, bytes), capacity)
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
    output: &std::path::Path,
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
    let topology = TopologySnapshot::place_on_performance_cores();
    let capacity = topology.worker_capacity();
    let route = automatic_route_for_capacity(inputs, bytes, capacity)?;
    let widest = PRODUCTION.cap_default_workers(capacity, topology.logical_per_core());
    // Probe the output only for the shapes that would use it.
    Some(
        reused_output_route(route, bytes, widest)
            .filter(|_| reusable_ext4_output_bytes(output).is_some())
            .unwrap_or(route),
    )
}

/// Fresh byte-large link and writer widths. Compact homogeneous SMT hosts
/// keep one narrow pool: extra workers slowed the archive-heavy front end.
/// Other hosts retain the wider front end and bounded writer. Reused outputs
/// are widened before this point and do not take this route.
pub fn fresh_output_widths(post_workers: usize) -> Option<(usize, usize)> {
    if post_workers != PRODUCTION.wide_workers() {
        return None;
    }
    let topology = TopologySnapshot::place_on_performance_cores();
    let widest = PRODUCTION.cap_default_workers(topology.worker_capacity(), topology.logical_per_core());
    let link = bald_performance_policy::pool::fresh_route_link_workers(
        widest,
        post_workers,
        topology.physical_cores(),
        topology.logical_per_core(),
        topology.performance_cores().is_some() || bald_pool_topology::linux_hybrid_host(),
    );
    (widest > post_workers).then_some((link, post_workers))
}

/// Widen a route for inputs of at least 256 MiB when its output is reused:
/// rewriting existing pages scales with workers, allocating a fresh output's
/// does not. Godot release (404 MB) otherwise gets the 12-worker byte-large
/// width; 24 measured 5.5% faster reused and 3% slower fresh.
fn reused_output_route(route: AutomaticRoute, bytes: Option<u64>, widest: usize) -> Option<AutomaticRoute> {
    (bytes.is_some_and(|bytes| bytes >= 256 << 20) && widest > route.post_workers).then_some(AutomaticRoute {
        post_workers: widest,
        late_post: None,
        ..route
    })
}

/// Whether invocation-level controls leave the automatic router authoritative.
///
/// This deliberately does not inspect host capacity or workload shape. The
/// pre-expansion estimator uses it only to avoid archive-rescue metadata probes
/// when an explicit width will suppress automatic routing regardless.
pub fn allows_automatic_route(environment: bald_env::WorkerConfig, requested: Option<usize>) -> bool {
    requested.is_none() && !environment.configured()
}

/// An explicit `--threads` request as the link honors it. Asking for every
/// CPU this process may run on asks for the fastest link, and the automatic
/// router picks better per-phase widths than all CPUs (SMT siblings slow the
/// memory-bound phases), never wider than requested: such a request routes
/// automatically. Smaller requests, which limit CPU use, are kept exactly.
/// One worker always stays explicit: automatic routing cannot use fewer, and
/// checking host capacity would add unnecessary topology and cgroup probes.
pub fn effective_request(requested: Option<usize>) -> Option<usize> {
    requested.filter(|&n| n == 1 || std::thread::available_parallelism().map_or(true, |cpus| n < cpus.get()))
}

/// Whether the whole link is a few small relocatable objects and archives:
/// one worker runs it faster than a pool, and with no pool to tear down,
/// forking to hide teardown costs more than it saves. Reads at most 18 bytes
/// of each of at most 8 inputs; anything else (libraries named by `-l`,
/// shared objects, scripts, thin archives, bitcode) is not tiny.
pub fn tiny_link(inputs: &[bald_args_common::Input<'_>]) -> bool {
    use std::io::Read as _;
    const ET_REL: u16 = 1;
    if inputs.is_empty() || inputs.len() > PRODUCTION.tiny_link_max_inputs() {
        return false;
    }
    let (mut total, mut loose) = (0u64, 0u64);
    for input in inputs {
        let path: &std::path::Path = match &input.kind {
            bald_args_common::InputKind::File(path) => std::path::Path::new(path.as_ref()),
            bald_args_common::InputKind::NativeFile(path) => path,
            bald_args_common::InputKind::ScriptFile(_)
            | bald_args_common::InputKind::Lib(_)
            | bald_args_common::InputKind::Framework(_) => return false,
        };
        let Ok(mut file) = std::fs::File::open(path) else {
            return false;
        };
        let Ok(metadata) = file.metadata() else {
            return false;
        };
        let mut head = [0u8; 18];
        if !metadata.is_file() || file.read_exact(&mut head).is_err() {
            return false;
        }
        total = total.saturating_add(metadata.len());
        if head.starts_with(b"!<arch>\n") {
            continue;
        }
        let kind = if head[5] == 2 {
            u16::from_be_bytes([head[16], head[17]])
        } else {
            u16::from_le_bytes([head[16], head[17]])
        };
        if !head.starts_with(b"\x7fELF") || kind != ET_REL {
            return false;
        }
        loose = loose.saturating_add(metadata.len());
    }
    PRODUCTION.tiny_link(total, loose)
}

/// Workers to run the parallel phases with.
pub fn threads(environment: bald_env::WorkerConfig, requested: Option<usize>) -> usize {
    if let Some(n) = requested {
        return bald_execution::limit(n.clamp(1, bald_pool_policy::MAX_THREADS));
    }
    if let Some(n) = environment.threads() {
        return bald_execution::limit(n.clamp(1, bald_pool_policy::MAX_THREADS));
    }
    automatic_threads(TopologySnapshot::current())
}

/// Restrict eligible automatic non-GC links before any worker pools exist.
pub fn prefer_output_placement(input_bytes: u64, inputs: usize, output: &std::path::Path) {
    // Tens of thousands of objects keep every core of a hybrid host busy:
    // Chrome release (1.3 GB, 19k inputs) linked 8-15% faster on the i9's
    // 24 cores than on its performance cores alone.
    if inputs >= 16_384 && input_bytes >= 1 << 30 {
        TopologySnapshot::welcome_efficiency_cores();
    }
    if compact_smt_workers(input_bytes).is_some() || reused_medium_single_workers(input_bytes, inputs, output).is_some()
    {
        return;
    }
    let Some(route) = PRODUCTION.input_placement(input_bytes) else {
        return;
    };
    if route.requires_reused_output
        && !reusable_ext4_output_bytes(output).is_some_and(|bytes| route.accepts_reused_output(bytes))
    {
        return;
    }
    if route.requires_reused_output {
        TopologySnapshot::prefer_distinct_physical_cores(route.cores);
    } else {
        TopologySnapshot::prefer_distinct_physical_cores_for_output(route.cores);
    }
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
    // bald_output_stage::reusable_metadata's executable-output rules, then
    // exclude sparse files whose allocation still needs fresh work.
    bald_output_stage::reusable_metadata(metadata, true)
        && metadata.blocks().checked_mul(512).is_some_and(|bytes| bytes >= metadata.len())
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

/// Refine the worker count after expansion reveals the materialized unit
/// stream, including work hidden behind archive arguments.
/// Explicit thread overrides remain authoritative.
pub fn expanded_refinement_workers(
    environment: bald_env::WorkerConfig,
    requested: Option<usize>,
    current: usize,
    command_inputs: usize,
    units: usize,
    bytes: u64,
) -> Option<usize> {
    if !allows_automatic_route(environment, requested) {
        return None;
    }
    PRODUCTION.expanded_refinement(
        current,
        ExpandedWorkload { command_inputs, units, bytes },
        TopologySnapshot::current().worker_capacity(),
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
    inputs: usize,
) -> Option<usize> {
    if !allows_automatic_route(environment, requested) {
        return None;
    }
    let bytes = bytes?;
    PRODUCTION.full_input_single_pool(bytes, inputs, usize::MAX)?;
    compact_smt_workers(bytes)
        .or_else(|| PRODUCTION.full_input_single_pool(bytes, inputs, TopologySnapshot::current().physical_cores()))
}

// Keep one worker per physical core without removing its SMT sibling from
// the scheduler's choices. Large links on a 16-core SMT host repay that
// flexibility; forcing the first sibling of every core slows their front end.
fn compact_smt_workers(bytes: u64) -> Option<usize> {
    (bytes >= 2 << 30).then(compact_smt_capacity).flatten()
}

fn compact_smt_capacity() -> Option<usize> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        let topology = TopologySnapshot::current();
        if topology.logical_cpus() == 32
            && topology.logical_per_core() == 2
            && bald_pool_topology::affinity_topology() == Some((32, 16))
            && topology.performance_cores().is_none()
            && !bald_pool_topology::linux_hybrid_host()
        {
            return Some(16);
        }
    }
    None
}

// Rewrites in this band repay one physical-core-width pool while preserving
// SMT placement flexibility. The existing writer can compare canonical bytes
// on this full mask, avoiding stores to unchanged output pages.
fn reused_medium_single_workers(bytes: u64, inputs: usize, output: &std::path::Path) -> Option<usize> {
    if inputs < 64 || !(256 << 20..2 << 30).contains(&bytes) {
        return None;
    }
    let workers = compact_smt_capacity()?;
    reusable_ext4_output_bytes(output).filter(|bytes| (128 << 20..512 << 20).contains(bytes)).map(|_| workers)
}

/// Avoid staged pools for a priced medium rewrite on a full SMT host.
/// Explicit controls and unpriced or fresh outputs retain their existing route.
pub fn full_input_single_workers_for_output(
    environment: bald_env::WorkerConfig,
    requested: Option<usize>,
    bytes: Option<u64>,
    inputs: usize,
    output: &std::path::Path,
) -> Option<usize> {
    if allows_automatic_route(environment, requested)
        && let Some(workers) = bytes.and_then(|bytes| reused_medium_single_workers(bytes, inputs, output))
    {
        return Some(workers);
    }
    let original = full_input_single_workers(environment, requested, bytes, inputs)?;
    #[cfg(all(target_os = "linux", target_arch = "aarch64", target_endian = "little"))]
    if let Some(workers) = bald_performance_policy::pool::arm_fresh_single_workers(bytes?, inputs, original)
        && !output.try_exists().unwrap_or(true)
    {
        return Some(workers);
    }
    Some(original)
}

pub fn build_sized(
    environment: bald_env::WorkerConfig,
    requested: Option<usize>,
    inputs: usize,
    bytes: Option<u64>,
    two_direct_files: bool,
    small_dynamic_link: bool,
) -> Result<rayon::ThreadPool, rayon::ThreadPoolBuildError> {
    bald_execution::build(sized_builder(environment, requested, inputs, bytes, two_direct_files, small_dynamic_link))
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
    let workload = workload(inputs, bytes);
    let smt_worthy = PRODUCTION.smt_worthy(workload);
    if let Some(topology) = topology {
        if smt_worthy && topology.logical_per_core() > 1 {
            full = (full + (full / 2).min(8)).min(topology.logical_cpus());
        }
        full = PRODUCTION.cap_default_workers(full, topology.logical_per_core());
    }
    let n = if explicit {
        full
    } else {
        PRODUCTION.single_workers(SinglePoolWorkload { workload, two_direct_files, small_dynamic_link }, full)
    };
    bald_execution::builder(rayon::ThreadPoolBuilder::new().num_threads(n))
}

/// Size ELF work, refining only priced archive pairs in automatic mode.
pub fn sized_elf_builder(
    environment: bald_env::WorkerConfig,
    requested: Option<usize>,
    inputs: &[bald_args_common::Input<'_>],
    bytes: Option<u64>,
    two_direct_files: bool,
    small_dynamic_link: bool,
) -> rayon::ThreadPoolBuilder {
    let builder = sized_builder(environment, requested, inputs.len(), bytes, two_direct_files, small_dynamic_link);
    let current = builder.get_num_threads();
    if !allows_automatic_route(environment, requested)
        || !two_direct_files
        || PRODUCTION.archive_pair_workers(current, bytes, usize::MAX).is_none()
        || !inputs.iter().any(|input| match &input.kind {
            bald_args_common::InputKind::File(path) => path.ends_with(".a") || path.ends_with(".rlib"),
            bald_args_common::InputKind::ScriptFile(file) => {
                file.path.to_str().is_some_and(|path| path.ends_with(".a") || path.ends_with(".rlib"))
            }
            bald_args_common::InputKind::NativeFile(_)
            | bald_args_common::InputKind::Lib(_)
            | bald_args_common::InputKind::Framework(_) => false,
        })
    {
        return builder;
    }
    match PRODUCTION.archive_pair_workers(current, bytes, threads(environment, None)) {
        Some(workers) => bald_execution::builder(builder.num_threads(workers)),
        None => builder,
    }
}

pub fn build(
    environment: bald_env::WorkerConfig,
    requested: Option<usize>,
) -> Result<rayon::ThreadPool, rayon::ThreadPoolBuildError> {
    let n = if allows_automatic_route(environment, requested) {
        automatic_threads(TopologySnapshot::place_on_performance_cores())
    } else {
        threads(environment, requested)
    };
    bald_execution::build(rayon::ThreadPoolBuilder::new().num_threads(n))
}

/// Run one link stage in an explicitly owned pool. A one-shot link keeps its
/// workers alive past the caller-visible completion boundary: dropping the
/// executor here would put thread teardown on the critical path. Any other
/// link (`one_shot` false) tears the pool down here.
pub fn install_one_shot<OP, R>(pool: rayon::ThreadPool, one_shot: bool, operation: OP) -> R
where
    OP: FnOnce() -> R + Send,
    R: Send,
{
    let pool = LinkLifetime::new(pool, one_shot);
    pool.value().install(operation)
}

/// One-shot pools recruit the caller for one lane, up to eight lanes through
/// one MiB, or four to eight lanes through four MiB. Embedded/nested links
/// retain dedicated workers and their removable registry.
pub fn build_for_link(
    builder: rayon::ThreadPoolBuilder,
    one_shot: bool,
    input_bytes: Option<u64>,
) -> Result<rayon::ThreadPool, rayon::ThreadPoolBuildError> {
    let workers = builder.get_num_threads();
    let caller_bytes = if workers >= 4 { 4 << 20 } else { 1 << 20 };
    let use_caller =
        one_shot && (workers == 1 || (workers <= 8 && input_bytes.is_some_and(|bytes| bytes <= caller_bytes)));
    build_seeded(builder, None, use_caller, StartupWait::Backoff)
}

/// Prepared moderate ELF links can retain four lanes with three worker starts.
/// Cache presence is a startup hint; the relink path must still prove reuse.
pub fn build_for_cached_link(
    builder: rayon::ThreadPoolBuilder,
    one_shot: bool,
    input_bytes: Option<u64>,
    mode: &bald_env::CacheMode,
    output: &std::path::Path,
) -> Result<rayon::ThreadPool, rayon::ThreadPoolBuildError> {
    let cached = cfg!(all(target_os = "linux", target_arch = "x86_64"))
        && one_shot
        && builder.get_num_threads() == 4
        && input_bytes.is_some_and(|bytes| bytes > 4 << 20 && bytes <= 32 << 20)
        && match mode {
            bald_env::CacheMode::Disabled => None,
            bald_env::CacheMode::Default => bald_env::default_cache_path(output),
            bald_env::CacheMode::Path(path) => Some(path.clone()),
        }
        .is_some_and(|path| path.is_file());
    if cached {
        build_seeded(builder, None, true, StartupWait::Backoff)
    } else {
        build_for_link(builder, one_shot, input_bytes)
    }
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
    let builder = bald_execution::builder(builder);
    let use_caller = use_caller && !bald_execution::embedded() && rayon::current_thread_index().is_none();
    let startup = (use_caller && builder.get_num_threads() > 32 && !matches!(startup_wait, StartupWait::WorkerIdle))
        .then(|| StartupGuard(std::sync::Arc::new(std::sync::OnceLock::new())));
    let seed = seed.map(|seed| std::sync::Arc::new(std::sync::Mutex::new((builder.get_num_threads(), Some(seed)))));
    let builder = if seed.is_some() || startup.is_some() {
        let worker_seed = seed.clone();
        let ready = startup.as_ref().map(|guard| guard.0.clone());
        builder.start_handler(move |index| {
            if let Some(seed) = &worker_seed {
                install_seed(seed, index);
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
            install_seed(&seed, 0);
        }
        Ok(pool)
    } else {
        bald_execution::build(builder)
    }
}

// Once all workers have started, discard the start handler's storage owner.
// Otherwise storage -> retained pool -> start handler -> storage forms a cycle.
type SharedSeed = std::sync::Arc<std::sync::Mutex<(usize, Option<bald_input_storage::CompactArenaSeed>)>>;
fn install_seed(shared: &SharedSeed, index: usize) {
    let mut seed = shared.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(value) = &seed.1 {
        value.install_worker(index);
    }
    seed.0 -= 1;
    if seed.0 == 0 {
        seed.1 = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_process_worker_needs_no_spawn_and_drains_parallel_jobs() {
        std::thread::spawn(|| {
            use rayon::prelude::*;
            let caller = std::thread::current().id();
            let starts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let worker_starts = starts.clone();
            let builder = rayon::ThreadPoolBuilder::new().num_threads(1).start_handler(move |_| {
                worker_starts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            });
            let pool = build_for_link(builder, true, Some(8 << 30)).unwrap();
            assert_eq!(pool.current_num_threads(), 1);
            let values = pool.install(|| {
                assert_eq!(std::thread::current().id(), caller);
                assert_eq!(rayon::current_thread_index(), Some(0));
                (0..1024).into_par_iter().map(|n| n * 2).collect::<Vec<_>>()
            });
            assert_eq!(values, (0..1024).map(|n| n * 2).collect::<Vec<_>>());
            assert_eq!(pool.install(|| rayon::join(|| 19, || 23)), (19, 23));
            assert_eq!(starts.load(std::sync::atomic::Ordering::SeqCst), 0);
        })
        .join()
        .unwrap();
    }

    #[test]
    fn embedded_single_worker_leaves_the_caller_outside_rayon() {
        let caller = std::thread::current().id();
        for _ in 0..2 {
            let pool = build_for_link(rayon::ThreadPoolBuilder::new().num_threads(1), false, Some(1024)).unwrap();
            assert_ne!(pool.install(|| std::thread::current().id()), caller);
            drop(pool);
            assert_eq!(rayon::current_thread_index(), None);
        }
    }

    #[test]
    fn narrow_process_pool_retains_its_width_and_runs_on_the_caller() {
        for workers in [2, 3, 4, 8] {
            std::thread::spawn(move || {
                use rayon::prelude::*;
                let caller = std::thread::current().id();
                let starts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
                let worker_starts = starts.clone();
                let pool = build_for_link(
                    rayon::ThreadPoolBuilder::new().num_threads(workers).start_handler(move |_| {
                        worker_starts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }),
                    true,
                    Some(if workers >= 4 { 4 << 20 } else { 1 << 20 }),
                )
                .unwrap();
                assert_eq!(pool.current_num_threads(), workers);
                let values = pool.install(|| {
                    assert_eq!(std::thread::current().id(), caller);
                    (0..1024).into_par_iter().map(|n| n * 2).collect::<Vec<_>>()
                });
                assert_eq!(values, (0..1024).map(|n| n * 2).collect::<Vec<_>>());
                while starts.load(std::sync::atomic::Ordering::SeqCst) < workers - 1 {
                    std::thread::yield_now();
                }
                assert_eq!(starts.load(std::sync::atomic::Ordering::SeqCst), workers - 1);
            })
            .join()
            .unwrap();
        }
    }

    #[test]
    fn wide_process_pool_does_not_recruit_the_caller() {
        let caller = std::thread::current().id();
        let pool = build_for_link(rayon::ThreadPoolBuilder::new().num_threads(16), true, Some(1024)).unwrap();
        assert_eq!(pool.current_num_threads(), 16);
        assert_ne!(pool.install(|| std::thread::current().id()), caller);
        assert_eq!(rayon::current_thread_index(), None);
    }

    #[test]
    fn nested_process_pool_preserves_the_existing_worker_registry() {
        rayon::ThreadPoolBuilder::new().num_threads(2).build().unwrap().install(|| {
            let caller = std::thread::current().id();
            let index = rayon::current_thread_index();
            let pool = build_for_link(rayon::ThreadPoolBuilder::new().num_threads(1), true, Some(1024)).unwrap();
            assert_ne!(pool.install(|| std::thread::current().id()), caller);
            drop(pool);
            assert_eq!(rayon::current_thread_index(), index);
            assert_eq!(rayon::current_num_threads(), 2);
        });
    }

    #[test]
    fn larger_or_unpriced_parallel_links_keep_dedicated_workers() {
        let caller = std::thread::current().id();
        for (workers, bytes) in [(2, Some((1 << 20) + 1)), (4, Some((4 << 20) + 1)), (8, Some(2 << 30)), (4, None)] {
            let pool = build_for_link(rayon::ThreadPoolBuilder::new().num_threads(workers), true, bytes).unwrap();
            assert_ne!(pool.install(|| std::thread::current().id()), caller);
            drop(pool);
            assert_eq!(rayon::current_thread_index(), None);
        }
    }

    #[test]
    fn only_large_routes_widen_for_a_reused_output() {
        let godot = automatic_route_for_capacity(143, Some(404 << 20), 48).unwrap();
        assert_eq!(godot.post_workers, 12);
        let widened = reused_output_route(godot, Some(404 << 20), 24).unwrap();
        assert_eq!((widened.post_workers, widened.late_post), (24, None));
        assert_eq!(reused_output_route(godot, Some(404 << 20), 12), None);
        let smaller = automatic_route_for_capacity(143, Some(200 << 20), 48).unwrap();
        assert_eq!(reused_output_route(smaller, Some(200 << 20), 24), None);
    }

    #[test]
    fn full_input_single_pool_preserves_user_worker_choices() {
        let automatic = bald_env::WorkerConfig::default();
        for requested in [0, 1, 4, 16, 32, 96] {
            for bytes in [768 << 20, 2 << 30, 8 << 30] {
                assert_eq!(super::full_input_single_workers(automatic, Some(requested), Some(bytes), 1_000), None);
            }
        }
        assert_eq!(super::full_input_single_workers(automatic, None, None, 1_000), None);
    }

    #[test]
    fn large_expansion_preserves_explicit_widths_and_gc_routes() {
        let environment = bald_env::WorkerConfig::default();
        for requested in [0, 1, 4, 16, 32, 96] {
            assert_eq!(super::large_expansion_workers(environment, Some(requested), 16, 8 << 30, false), None);
        }
        assert_eq!(super::large_expansion_workers(environment, None, 16, 8 << 30, true), None);
    }

    #[test]
    fn small_pe_route_preserves_explicit_workers() {
        for requested in [0, 1, 4, 16, 96] {
            assert_eq!(super::pe_small_route(bald_env::WorkerConfig::default(), Some(requested), 1, Some(512)), None);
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
        receive.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        waiter.join().unwrap();
    }

    #[test]
    fn wide_seeded_pool_runs_every_worker_and_wakes_after_idle() {
        for short_search in [false, true] {
            for startup_wait in [super::StartupWait::Park, super::StartupWait::Backoff, super::StartupWait::WorkerIdle]
            {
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
                        assert_eq!(pool.broadcast(|context| context.index()), (0..48).collect::<Vec<_>>());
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
                let seed = bald_input_storage::CompactArenaSeed::reserve_with_block(storage.clone(), 4, 512 * 1024);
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
