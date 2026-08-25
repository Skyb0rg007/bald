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
//! `install_sized` therefore adds a bounded half-core SMT reserve for either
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

/// Performance cores, on a CPU whose cores are not all the same speed.
///
/// Apple silicon is the case that matters: an M4 is 4 performance + 6
/// efficiency cores, all "physical", so the physical-core rule above counts
/// 10 and the efficiency cores get a worker each. They should not have one.
/// Cold Mach-O links on that host, interleaved best-of-9, workers vs
/// wall-clock:
///
/// ```text
///   workers            2      3      4      5      6      8     10
///   2000 objects   16.04  13.83  12.61  13.08  18.01  17.13  17.51 ms
///   300 objects     4.85   4.60   4.50   4.92   5.22   5.32   5.48 ms
///   48 C++ TUs      4.52   4.29   4.31   4.36   4.38   4.52   4.52 ms
/// ```
///
/// Four wins or ties everywhere and ten — today's default — is the worst or
/// near-worst everywhere: -28%, -18% and -5%. The cliff past four is not
/// subtle, and it is not really about compute. These links are dominated by
/// opening input files, and that does not scale: a bare open+read+close loop
/// over the same 2001 files peaks at exactly four threads too (14.8 ms at 1,
/// 7.1 at 4, 10.9 at 8, 12.3 at 16), so the extra workers are queueing in the
/// kernel while occupying cores that are individually slower.
///
/// One sysctl pair, ~2 us; skipped entirely on a uniform machine.
#[cfg(target_os = "macos")]
fn performance_cores() -> Option<usize> {
    fn sysctl_usize(name: &[u8]) -> Option<usize> {
        let mut out: u32 = 0;
        let mut len = std::mem::size_of::<u32>();
        // SAFETY: `name` is NUL-terminated, and the out buffer matches the
        // length handed to the kernel.
        let rc = unsafe {
            libc::sysctlbyname(
                name.as_ptr() as *const libc::c_char,
                &mut out as *mut u32 as *mut libc::c_void,
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        (rc == 0 && out > 0).then_some(out as usize)
    }
    // Only meaningful when the machine actually has more than one class of
    // core; on a uniform one perflevel0 is simply every core.
    match sysctl_usize(b"hw.nperflevels\0") {
        Some(n) if n > 1 => sysctl_usize(b"hw.perflevel0.physicalcpu\0"),
        _ => None,
    }
}

/// Logical CPUs belonging to the performance cores of an Intel hybrid part.
///
/// Such a part exposes its two core classes as separate PMUs: `cpu_core` is
/// the P-cores, `cpu_atom` the E-cores. Requiring *both* is what proves the
/// machine is heterogeneous — a uniform host has neither, and answering from
/// `cpu_core` alone would mistake a normal CPU for a hybrid one. One read of
/// a short list ("0-15"), no per-CPU topology walk.
#[cfg(target_os = "linux")]
fn performance_cpu_list() -> Option<Vec<usize>> {
    if !std::path::Path::new("/sys/devices/cpu_atom/cpus").exists() {
        return None;
    }
    let s = std::fs::read_to_string("/sys/devices/cpu_core/cpus").ok()?;
    let mut out = Vec::new();
    for part in s.trim().split(',').filter(|p| !p.is_empty()) {
        match part.split_once('-') {
            Some((a, b)) => {
                let (a, b) = (a.trim().parse().ok()?, b.trim().parse::<usize>().ok()?);
                if b < a || b >= libc::CPU_SETSIZE as usize {
                    return None;
                }
                out.extend(a..=b);
            }
            None => {
                let c: usize = part.trim().parse().ok()?;
                if c >= libc::CPU_SETSIZE as usize {
                    return None;
                }
                out.push(c);
            }
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Physical performance cores, mirroring what `hw.perflevel0.physicalcpu`
/// reports on macOS: the P-core logical CPUs divided by this host's SMT
/// width. The efficiency cores must not be counted — round 163 measured
/// thread placement at 23%, and round 218's `make -j` mix confirmed that
/// giving them workers costs makespan, CPU and co-scheduled compile
/// throughput at once.
#[cfg(target_os = "linux")]
fn performance_cores() -> Option<usize> {
    Some((performance_cpu_list()?.len() / logical_per_core()).max(1))
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn performance_cores() -> Option<usize> {
    None
}

/// Confine this process — and so every rayon worker spawned after it, and
/// the forked teardown child — to the performance cores.
///
/// Sizing the pool correctly is not enough on its own: 12 workers left free
/// to roam measured identical to the 24-worker default, because the
/// scheduler still placed some of them on E-cores, where each one becomes
/// the straggler that gates the next join. The mask is the part that pays.
///
/// An existing affinity mask is honoured, never widened: the intersection is
/// what gets applied, and an empty one leaves the process alone. Set
/// `BALD_PCORE=0` to disable.
#[cfg(target_os = "linux")]
fn pin_to_performance_cores() {
    if std::env::var_os("BALD_PCORE").is_some_and(|v| v == "0") {
        return;
    }
    let Some(pcores) = performance_cpu_list() else {
        return;
    };
    // SAFETY: `cur` is a valid zeroed cpu_set_t of exactly the size passed.
    unsafe {
        let mut cur: libc::cpu_set_t = std::mem::zeroed();
        if libc::sched_getaffinity(0, size_of::<libc::cpu_set_t>(), &mut cur) != 0 {
            return;
        }
        let mut want: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_ZERO(&mut want);
        let mut n = 0;
        for c in pcores {
            if libc::CPU_ISSET(c, &cur) {
                libc::CPU_SET(c, &mut want);
                n += 1;
            }
        }
        // Nothing to do if the caller already excluded every P-core, or if
        // it had already narrowed us to exactly these.
        if n == 0 || libc::CPU_EQUAL(&cur, &want) {
            return;
        }
        // A failure here is not worth reporting: the link is still correct,
        // just scheduled the way it was before.
        let _ = libc::sched_setaffinity(0, size_of::<libc::cpu_set_t>(), &want);
    }
}

#[cfg(not(target_os = "linux"))]
fn pin_to_performance_cores() {}

/// Logical CPUs per core, read from cpu0's sibling list (1 when SMT is off or
/// the topology is unreadable). One open+read, ~5 us.
fn logical_per_core() -> usize {
    let Ok(s) =
        std::fs::read_to_string("/sys/devices/system/cpu/cpu0/topology/thread_siblings_list")
    else {
        return 1;
    };
    // "0,16" (two siblings) or "0-1" (a range) or "0" (no SMT).
    let n: usize = s
        .trim()
        .split(',')
        .map(|part| match part.split_once('-') {
            Some((a, b)) => match (a.parse::<usize>(), b.parse::<usize>()) {
                (Ok(a), Ok(b)) if b >= a => b - a + 1,
                _ => 1,
            },
            None => 1,
        })
        .sum();
    n.max(1)
}

/// Cheap host facts recorded only by opt-in workload-routing experiments.
/// `performance_cores` is present only when the platform proves that the CPU
/// is heterogeneous; on a uniform host the router should use available CPUs
/// and SMT width rather than inventing a core class.
pub fn topology() -> (usize, Option<usize>) {
    (logical_per_core(), performance_cores())
}

fn topology_worker_capacity(
    available: usize,
    performance: Option<usize>,
    siblings: usize,
) -> usize {
    performance
        .map(|cores| cores.saturating_mul(siblings).min(available))
        .unwrap_or(available)
}

fn automatic_worker_capacity() -> usize {
    let available = std::thread::available_parallelism().map_or(1, |n| n.get());
    #[cfg(target_os = "linux")]
    let siblings = logical_per_core();
    #[cfg(not(target_os = "linux"))]
    let siblings = 1;
    topology_worker_capacity(available, performance_cores(), siblings)
}

/// Fixed first-stage width for opt-in workload-routing experiments.
///
/// The normal linker never reads this as policy. `main` only honors it while
/// workload recording is enabled, and then uses a short-lived local pool for
/// expansion followed by a separately-sized local pool for the later phases.
/// That makes a post-expand width sweep a real two-stage measurement instead
/// of a counterfactual whose expansion cache state changed with every arm.
pub fn route_bootstrap_threads() -> Option<usize> {
    std::env::var("BALD_ROUTE_BOOTSTRAP_THREADS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|&value| value > 0)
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
    pub min_command_inputs: usize,
    pub min_expanded_units: usize,
    pub min_expanded_bytes: u64,
    pub volume_only_bytes: u64,
    pub workers: usize,
}

impl LatePostRoute {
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
    requested: Option<usize>,
    inputs: usize,
    bytes: Option<u64>,
) -> Option<AutomaticRoute> {
    const MIN_INPUTS: usize = 64;
    const MODERATE_FAN_IN_INPUTS: usize = 300;
    const LARGE_FAN_IN_INPUTS: usize = 512;
    const WIDE_POOL: usize = 32;
    const MODERATE_WIDE_POOL: usize = 64;

    let byte_large = bytes.is_some_and(|value| value >= SMT_LINK_BYTES);
    if inputs < MIN_INPUTS {
        return None;
    }
    let requested_workers = requested.or_else(|| {
        std::env::var("RAYON_NUM_THREADS")
            .ok()
            .and_then(|value| value.parse().ok())
            .filter(|&value| value > 0)
    })?;
    let transition_floor = if inputs < LARGE_FAN_IN_INPUTS {
        MODERATE_WIDE_POOL
    } else {
        WIDE_POOL
    };
    if requested_workers <= transition_floor {
        return None;
    }
    let post_workers = if inputs < LARGE_FAN_IN_INPUTS {
        ROUTE_WIDE_WORKERS.min(requested_workers)
    } else {
        requested_workers
    };
    let bootstrap_workers = if inputs < MODERATE_FAN_IN_INPUTS {
        ROUTE_NARROW_WORKERS
    } else if inputs < LARGE_FAN_IN_INPUTS {
        if byte_large {
            ROUTE_WIDE_WORKERS
        } else {
            ROUTE_BOOTSTRAP_WORKERS
        }
    } else {
        let byte_light = bytes
            .is_some_and(|value| value < (inputs as u64).saturating_mul(SMT_MIN_BYTES_PER_INPUT));
        if byte_light {
            ROUTE_NARROW_WORKERS
        } else {
            SMT_DEFAULT_MAX_WORKERS
        }
    }
    .min(post_workers);
    (bootstrap_workers < requested_workers).then_some(AutomaticRoute {
        bootstrap_workers,
        post_workers,
        late_post: None,
    })
}

const ROUTE_BOOTSTRAP_WORKERS: usize = 4;
const ROUTE_NARROW_WORKERS: usize = 8;
const ROUTE_WIDE_WORKERS: usize = 12;
const DENSE_FAN_IN_WORKERS: usize = 16;
const ROUTE_EXPANDED_WORKERS: usize = 16;
const ROUTE_MIN_LATE_COMMAND_INPUTS: usize = 336;
const ROUTE_MIN_EXPANDED_UNITS: usize = 1_024;
const ROUTE_MIN_EXPANDED_BYTES: u64 = 64 << 20;
const ROUTE_VOLUME_ONLY_BYTES: u64 = 256 << 20;
// The lower edge is the smallest default-vs-default training point that
// actually won (the 301-input W5 link), not an interpolation toward the
// 201-input small-link check. Stop before 500: larger byte-light mold and
// tiny-object links need the established expansion pool and regressed when a
// four-worker bootstrap was imposed.
const ROUTE_MIN_MODERATE_INPUTS: usize = 300;
const ROUTE_MAX_MODERATE_INPUTS: usize = 500;
// Byte-large 300-499-input repository links consistently prefer one
// twelve-worker pool to paying for a separate four-worker expansion pool.
// Lower-count links retain the established two-stage path: the targeted
// single-eight extension failed its frozen independent-project gate.
// A single large archive says little about how much of it will be selected.
// Require a modest command fan-in before the byte estimate alone replaces the
// single-pool policy; this keeps the measured three-input musl link on its
// established path while admitting the 33-input CMake holdout.
//
// Command fan-in is admitted only in the measured moderate band above. The
// internal routing sweep selected eight workers more broadly, but that compared
// routed actions with each other. A subsequent production comparison found a
// regression in the 293-input bat holdout and in larger mold workloads.
const ROUTE_MIN_BYTE_INPUTS: usize = 16;

pub fn automatic_post_workers(inputs: usize, bytes: Option<u64>) -> Option<usize> {
    let byte_large = bytes.is_some_and(|value| value >= SMT_LINK_BYTES);
    // Hundreds of substantial direct inputs are already a parallel expansion
    // queue; forcing that queue through the four-worker bootstrap only leaves
    // the precreated post pool contending in the background. Current Rust
    // compiler-driver links in this class consistently prefer one 16-worker
    // pool, so let `automatic_single_workers` size them instead.
    if dense_fan_in(inputs, bytes) {
        return None;
    }
    let single_wide =
        byte_large && (ROUTE_MIN_MODERATE_INPUTS..ROUTE_MAX_MODERATE_INPUTS).contains(&inputs);
    if single_wide {
        return None;
    }
    let moderate_fan_in = (ROUTE_MIN_MODERATE_INPUTS..ROUTE_MAX_MODERATE_INPUTS).contains(&inputs);
    if !moderate_fan_in && !(byte_large && inputs >= ROUTE_MIN_BYTE_INPUTS) {
        return None;
    }
    Some(if byte_large {
        ROUTE_WIDE_WORKERS
    } else {
        ROUTE_NARROW_WORKERS
    })
}

/// Whether a complete pre-estimate policy decision must precede archive rescue.
///
/// Archive rescue must leave both moderate decisions untouched. The byte-light
/// route appears in `automatic_post_workers`; the byte-large single-pool action
/// does not, so the complete moderate range is checked explicitly.
pub fn declines_archive_rescue(inputs: usize, bytes: Option<u64>) -> bool {
    (ROUTE_MIN_MODERATE_INPUTS..ROUTE_MAX_MODERATE_INPUTS).contains(&inputs)
        || dense_fan_in(inputs, bytes)
        || automatic_post_workers(inputs, bytes).is_some()
}

fn automatic_route_for_capacity(
    inputs: usize,
    bytes: Option<u64>,
    capacity: usize,
) -> Option<AutomaticRoute> {
    // The two useful actions must both exist on the host. Smaller machines
    // retain the established single-pool policy, which has its own topology
    // and heterogeneous-core handling and has not been validated for a pool
    // replacement on those hosts.
    if capacity < ROUTE_WIDE_WORKERS {
        return None;
    }
    let post_workers = automatic_post_workers(inputs, bytes)?;
    Some(AutomaticRoute {
        bootstrap_workers: ROUTE_BOOTSTRAP_WORKERS.min(capacity),
        post_workers: post_workers.min(capacity),
        // Moderate byte-light commands can hide substantial archive work
        // behind a cheap pre-expansion estimate. Keep the established
        // precreated eight-worker pool for the small side, then permit a
        // fresh wider pool when expansion proves both breadth and volume.
        late_post: (post_workers == ROUTE_NARROW_WORKERS && capacity >= ROUTE_EXPANDED_WORKERS)
            .then_some(LatePostRoute {
                min_command_inputs: ROUTE_MIN_LATE_COMMAND_INPUTS,
                min_expanded_units: ROUTE_MIN_EXPANDED_UNITS,
                min_expanded_bytes: ROUTE_MIN_EXPANDED_BYTES,
                volume_only_bytes: ROUTE_VOLUME_ONLY_BYTES,
                workers: ROUTE_EXPANDED_WORKERS,
            }),
    })
}

/// Select the normal automatic ELF route when no explicit width overrides it.
///
/// `--threads=N` and any `RAYON_NUM_THREADS` setting retain their historical
/// single-pool meaning. The two-stage policy is therefore automatic rather
/// than opt-in, while existing build configurations remain authoritative.
pub fn automatic_route(
    requested: Option<usize>,
    inputs: usize,
    bytes: Option<u64>,
) -> Option<AutomaticRoute> {
    if !allows_automatic_route(requested) {
        return None;
    }
    // Reject ineligible shapes before topology reads. This is the normal path
    // for small links, so routing adds only integer comparisons there.
    automatic_post_workers(inputs, bytes)?;
    // Apply the established heterogeneous-core placement before measuring
    // capacity. On an 8P+16E Intel host `threads(None)` is eight physical
    // P-cores, but the selected P-core mask contains 16 logical CPUs and can
    // run the validated twelve-worker action. Available parallelism reflects
    // both that mask and any narrower caller affinity/cgroup constraint.
    pin_to_performance_cores();
    let capacity = automatic_worker_capacity();
    automatic_route_for_capacity(inputs, bytes, capacity)
}

/// Whether invocation-level controls leave the automatic router authoritative.
///
/// This deliberately does not inspect host capacity or workload shape. The
/// pre-expansion estimator uses it only to avoid archive-rescue metadata probes
/// when an explicit width will suppress automatic routing regardless.
pub fn allows_automatic_route(requested: Option<usize>) -> bool {
    requested.is_none() && std::env::var_os("RAYON_NUM_THREADS").is_none()
}

/// Workers to run the parallel phases with.
pub fn threads(requested: Option<usize>) -> usize {
    if let Some(n) = requested {
        return n.max(1);
    }
    if let Some(n) = std::env::var("RAYON_NUM_THREADS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| n > 0)
    {
        return n;
    }
    // Heterogeneous cores first: the count below would include the efficiency
    // ones, and the `.max(8)` floor would then refuse to come down to four.
    if let Some(p) = performance_cores() {
        return p.max(1);
    }
    let logical = std::thread::available_parallelism().map_or(1, |n| n.get());
    // Below the oversubscription threshold the spin tax is small and the
    // cores are worth more than the quiet: keep them all.
    if logical <= 8 {
        return logical;
    }
    (logical / logical_per_core()).max(8)
}

/// Install the global rayon pool. Must run after the early fork (the child
/// does the linking) and before any rayon use; a failure here is not fatal —
/// rayon falls back to its own default pool.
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
/// Bytes only break the tie for a handful of inputs, where the count says
/// "small" but one `--whole-archive` library could say otherwise.
pub const SMALL_LINK_BYTES: u64 = 8 << 20;
/// Above this input estimate, long parallel phases can profitably use a
/// bounded number of SMT siblings in addition to the physical-core pool.
pub const SMT_LINK_BYTES: u64 = 24 << 20;
const SMT_MIN_INPUTS: usize = 512;
const SMT_MIN_BYTES_PER_INPUT: u64 = 4096;
const MIN_POOL: usize = 4;
const INPUTS_PER_THREAD: usize = 16;
// Cold output faulting and the large-link working sets saturate before a
// many-core SMT host reaches one worker per physical core. On 48C/96T,
// W6/W8 bottom out across 16-24 workers and regress sharply at 40-56; the
// earlier 16C/32T sweep found the same 16-24 plateau. Keep non-SMT machines
// uncapped: this is specifically a sibling/short-phase ceiling, not a claim
// that more than 24 independent cores can never help.
const SMT_DEFAULT_MAX_WORKERS: usize = 24;

/// Refine an underpriced archive-heavy link once expansion reveals its exact
/// unit stream. A command can name only small archive files while those
/// archives expand to hundreds of substantial objects; the pre-expansion
/// stat sample then selects four workers even though the remaining phases
/// have enough parallel work for a wider pool.
pub fn expanded_refinement_workers(
    requested: Option<usize>,
    current: usize,
    command_inputs: usize,
    units: usize,
    bytes: u64,
) -> Option<usize> {
    expanded_refinement_workers_for_capacity(
        requested,
        current,
        command_inputs,
        units,
        bytes,
        automatic_worker_capacity(),
    )
}

fn expanded_refinement_workers_for_capacity(
    requested: Option<usize>,
    current: usize,
    command_inputs: usize,
    units: usize,
    bytes: u64,
    capacity: usize,
) -> Option<usize> {
    const MIN_COMMAND_INPUTS: usize = 96;
    const MIN_EXPANDED_UNITS: usize = 512;
    const MIN_EXPANDED_BYTES: u64 = 64 << 20;
    const REFINED_WORKERS: usize = 16;
    if !allows_automatic_route(requested)
        || current > MIN_POOL
        || command_inputs < MIN_COMMAND_INPUTS
        || units < MIN_EXPANDED_UNITS
        || bytes < MIN_EXPANDED_BYTES
    {
        return None;
    }
    let workers = REFINED_WORKERS.min(capacity);
    (workers > current).then_some(workers)
}

#[inline]
fn dense_fan_in(inputs: usize, bytes: Option<u64>) -> bool {
    inputs >= SMT_MIN_INPUTS
        && bytes
            .is_some_and(|value| value >= (inputs as u64).saturating_mul(SMT_MIN_BYTES_PER_INPUT))
}

#[inline]
fn cap_default_workers(workers: usize, siblings: usize) -> usize {
    if siblings > 1 {
        workers.min(SMT_DEFAULT_MAX_WORKERS)
    } else {
        workers
    }
}

fn automatic_single_workers(
    inputs: usize,
    bytes: Option<u64>,
    full: usize,
    two_direct_files: bool,
    small_dynamic_link: bool,
) -> usize {
    // Count first: every other command declines without consulting extra
    // estimator state. The exact-two leaf then needs no archive probe and
    // never trusts nominal `-l` pricing.
    if inputs == 2 && two_direct_files && bytes.is_some_and(|value| value < SMALL_LINK_BYTES / 2) {
        return 2.min(full);
    }
    if small_dynamic_link {
        return MIN_POOL.min(full);
    }
    let mut workers = (inputs / INPUTS_PER_THREAD).max(MIN_POOL).min(full);
    if dense_fan_in(inputs, bytes) {
        return DENSE_FAN_IN_WORKERS.min(full);
    }
    if bytes.is_some_and(|value| value >= SMT_LINK_BYTES)
        && (ROUTE_MIN_MODERATE_INPUTS..ROUTE_MAX_MODERATE_INPUTS).contains(&inputs)
    {
        return ROUTE_WIDE_WORKERS.min(full);
    }
    if bytes.is_some_and(|value| value >= SMALL_LINK_BYTES) {
        return full;
    }

    // The old count ramp turns upward above the 201-input synthetic boundary,
    // but current exact-profile measurements put that load, Toybox, and the
    // fresh NeoMutt repository link at four workers. Restrict the correction
    // to byte-light commands and stop before the validated moderate route.
    if inputs < ROUTE_MIN_MODERATE_INPUTS && bytes.is_some_and(|value| value < SMALL_LINK_BYTES / 2)
    {
        return MIN_POOL.min(full);
    }

    // The existing SMT density floor identifies W1's thousands of tiny
    // objects as too light for sibling workers. Apply the same signal to its
    // physical-core width and cap it at the established narrow action.
    if inputs >= SMT_MIN_INPUTS
        && bytes
            .is_some_and(|value| value < (inputs as u64).saturating_mul(SMT_MIN_BYTES_PER_INPUT))
    {
        workers = workers.min(ROUTE_NARROW_WORKERS);
    }
    workers
}

pub fn install_sized(
    requested: Option<usize>,
    inputs: usize,
    bytes: Option<u64>,
    two_direct_files: bool,
    small_dynamic_link: bool,
) {
    let explicit = requested.is_some() || std::env::var_os("RAYON_NUM_THREADS").is_some();
    // Before the pool exists, so the workers inherit the mask. An explicit
    // worker count is a deliberate choice about how much machine to use, so
    // it suppresses the placement policy as well.
    if !explicit {
        pin_to_performance_cores();
    }
    let mut full = threads(requested);
    // Two shapes have enough sustained parallel work to repay SMT siblings:
    // a byte-large/archive-heavy link, or hundreds of non-trivial objects.
    // The density gate deliberately excludes W1's 2000 ultra-tiny objects
    // (1.5 KiB each), where extra workers only amplify open/fault contention,
    // while admitting W6/W8's 715 relocation-heavy objects (~6 KiB each).
    let smt_worthy = bytes.is_some_and(|b| {
        b >= SMT_LINK_BYTES
            || (inputs >= SMT_MIN_INPUTS
                && b >= (inputs as u64).saturating_mul(SMT_MIN_BYTES_PER_INPUT))
    });
    if !explicit && smt_worthy && logical_per_core() > 1 {
        let logical = std::thread::available_parallelism().map_or(full, |n| n.get());
        full = (full + (full / 2).min(8)).min(logical);
    }
    if !explicit && full > SMT_DEFAULT_MAX_WORKERS {
        full = cap_default_workers(full, logical_per_core());
    }
    let mut n = full;
    if !explicit {
        n = automatic_single_workers(inputs, bytes, full, two_direct_files, small_dynamic_link);
    }
    install_n(n);
}

pub fn install(requested: Option<usize>) {
    if requested.is_none() && std::env::var_os("RAYON_NUM_THREADS").is_none() {
        pin_to_performance_cores();
    }
    let n = threads(requested);
    install_n(n);
}

fn install_n(n: usize) {
    let _ = rayon::ThreadPoolBuilder::new()
        .num_threads(n)
        .build_global();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_wide_route_bounds_oversubscribed_phases() {
        assert_eq!(
            explicit_wide_route(Some(96), 81, Some(24 << 20)),
            Some(AutomaticRoute {
                bootstrap_workers: 8,
                post_workers: 12,
                late_post: None,
            })
        );
        assert_eq!(
            explicit_wide_route(Some(96), 301, Some(5 << 20)),
            Some(AutomaticRoute {
                bootstrap_workers: 4,
                post_workers: 12,
                late_post: None,
            })
        );
        assert_eq!(
            explicit_wide_route(Some(96), 321, Some(29 << 20)),
            Some(AutomaticRoute {
                bootstrap_workers: 12,
                post_workers: 12,
                late_post: None,
            })
        );
        assert_eq!(
            explicit_wide_route(Some(96), 715, Some(5 << 20)),
            Some(AutomaticRoute {
                bootstrap_workers: 24,
                post_workers: 96,
                late_post: None,
            })
        );
        assert_eq!(
            explicit_wide_route(Some(96), 2_000, Some(3 << 20)),
            Some(AutomaticRoute {
                bootstrap_workers: 8,
                post_workers: 96,
                late_post: None,
            })
        );
        assert_eq!(explicit_wide_route(Some(32), 715, Some(5 << 20)), None);
        assert_eq!(explicit_wide_route(Some(64), 301, Some(5 << 20)), None);
        assert_eq!(explicit_wide_route(Some(96), 63, Some(24 << 20)), None);
        assert_eq!(
            explicit_wide_route(Some(96), 81, Some(20 << 20)),
            Some(AutomaticRoute {
                bootstrap_workers: 8,
                post_workers: 12,
                late_post: None,
            })
        );
        assert_eq!(
            explicit_wide_route(Some(96), 299, Some(5 << 20)),
            Some(AutomaticRoute {
                bootstrap_workers: 8,
                post_workers: 12,
                late_post: None,
            })
        );
    }

    #[test]
    fn automatic_route_preserves_small_and_small_host_policies() {
        assert_eq!(automatic_route_for_capacity(299, Some(20 << 20), 48), None);
        assert_eq!(
            automatic_route_for_capacity(3, Some(SMT_LINK_BYTES), 48),
            None
        );
        assert_eq!(automatic_route_for_capacity(500, Some(1), 48), None);
        assert_eq!(automatic_route_for_capacity(2_000, Some(4 << 20), 48), None);
        assert_eq!(automatic_route_for_capacity(299, Some(12 << 20), 48), None);
        assert_eq!(automatic_route_for_capacity(300, Some(32 << 20), 8), None);
        assert_eq!(automatic_route_for_capacity(300, Some(32 << 20), 11), None);
    }

    #[test]
    fn automatic_route_uses_the_production_gated_actions() {
        assert_eq!(
            automatic_route_for_capacity(300, Some(12 << 20), 48),
            Some(AutomaticRoute {
                bootstrap_workers: 4,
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
            automatic_route_for_capacity(499, None, 12),
            Some(AutomaticRoute {
                bootstrap_workers: 4,
                post_workers: 8,
                late_post: None,
            })
        );
        assert!(declines_archive_rescue(300, Some(12 << 20)));
        assert!(declines_archive_rescue(499, Some(SMT_LINK_BYTES)));
        assert!(!declines_archive_rescue(299, Some(12 << 20)));
        assert_eq!(
            automatic_route_for_capacity(16, Some(SMT_LINK_BYTES), 48),
            Some(AutomaticRoute {
                bootstrap_workers: 4,
                post_workers: 12,
                late_post: None,
            })
        );
        assert_eq!(
            automatic_route_for_capacity(96, Some(SMT_LINK_BYTES), 48),
            Some(AutomaticRoute {
                bootstrap_workers: 4,
                post_workers: 12,
                late_post: None,
            })
        );
        assert_eq!(automatic_route_for_capacity(192, Some(16 << 20), 48), None);
        assert_eq!(automatic_route_for_capacity(299, Some(16 << 20), 48), None);
        assert_eq!(
            automatic_route_for_capacity(192, Some(SMT_LINK_BYTES), 48),
            Some(AutomaticRoute {
                bootstrap_workers: 4,
                post_workers: 12,
                late_post: None,
            })
        );
        assert_eq!(
            automatic_route_for_capacity(299, Some(SMT_LINK_BYTES), 48),
            Some(AutomaticRoute {
                bootstrap_workers: 4,
                post_workers: 12,
                late_post: None,
            })
        );
        assert_eq!(
            automatic_route_for_capacity(499, Some(SMT_LINK_BYTES), 48),
            None
        );
        assert_eq!(
            automatic_route_for_capacity(500, Some(SMT_LINK_BYTES), 48),
            Some(AutomaticRoute {
                bootstrap_workers: 4,
                post_workers: 12,
                late_post: None,
            })
        );
        assert_eq!(
            automatic_route_for_capacity(511, Some(SMT_LINK_BYTES), 48),
            Some(AutomaticRoute {
                bootstrap_workers: 4,
                post_workers: 12,
                late_post: None,
            })
        );
        assert_eq!(
            automatic_route_for_capacity(512, Some(SMT_LINK_BYTES), 48),
            None
        );
        assert!(declines_archive_rescue(512, Some(SMT_LINK_BYTES)));
    }

    #[test]
    fn expanded_refinement_recovers_underpriced_archive_links() {
        assert_eq!(
            expanded_refinement_workers_for_capacity(None, 4, 161, 1_235, 149 << 20, 48),
            Some(16)
        );
        assert_eq!(
            expanded_refinement_workers_for_capacity(None, 4, 95, 1_235, 149 << 20, 48),
            None
        );
        assert_eq!(
            expanded_refinement_workers_for_capacity(None, 4, 161, 511, 149 << 20, 48),
            None
        );
        assert_eq!(
            expanded_refinement_workers_for_capacity(None, 4, 161, 1_235, 63 << 20, 48),
            None
        );
        assert_eq!(
            expanded_refinement_workers_for_capacity(None, 8, 161, 1_235, 149 << 20, 48),
            None
        );
        assert_eq!(
            expanded_refinement_workers_for_capacity(Some(4), 4, 161, 1_235, 149 << 20, 48),
            None
        );
    }

    #[test]
    fn automatic_capacity_excludes_efficiency_cores() {
        assert_eq!(topology_worker_capacity(10, Some(4), 1), 4);
        assert_eq!(topology_worker_capacity(32, Some(8), 2), 16);
        assert_eq!(topology_worker_capacity(48, None, 2), 48);
    }

    #[test]
    fn moderate_byte_light_route_refines_only_when_the_wide_action_exists() {
        assert_eq!(
            automatic_route_for_capacity(300, Some(12 << 20), 48),
            Some(AutomaticRoute {
                bootstrap_workers: 4,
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
        let late = automatic_route_for_capacity(300, Some(12 << 20), 48)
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
            automatic_route_for_capacity(300, Some(12 << 20), 15),
            Some(AutomaticRoute {
                bootstrap_workers: 4,
                post_workers: 8,
                late_post: None,
            })
        );
    }

    #[test]
    fn automatic_single_pool_keeps_byte_light_shapes_narrow() {
        assert_eq!(
            automatic_single_workers(201, Some(271_551), 2, false, false),
            2
        );
        assert_eq!(
            automatic_single_workers(94, Some(4_141_734), 24, false, false),
            4
        );
        assert_eq!(
            automatic_single_workers(201, Some(271_551), 24, false, false),
            4
        );
        assert_eq!(
            automatic_single_workers(219, Some(2_118_387), 24, false, false),
            4
        );
        assert_eq!(
            automatic_single_workers(2_001, Some(3_149_574), 24, false, false),
            8
        );

        // Nginx and Vim sit above the byte-light guard. Dense fan-in links
        // use a bounded single pool; the sparser byte-large bat shape retains
        // its established width.
        assert_eq!(
            automatic_single_workers(129, Some(4_810_281), 24, false, false),
            8
        );
        assert_eq!(
            automatic_single_workers(137, Some(5_600_149), 24, false, false),
            8
        );
        assert_eq!(
            automatic_single_workers(715, Some(5 << 20), 32, false, false),
            16
        );
        assert_eq!(
            automatic_single_workers(512, Some(2 << 20), 32, false, false),
            16
        );
        assert_eq!(
            automatic_single_workers(511, Some(2 << 20), 32, false, false),
            31
        );
        assert_eq!(
            automatic_single_workers(293, Some(12 << 20), 24, false, false),
            24
        );

        // The validated upper moderate lifecycle correction retains twelve
        // useful workers but avoids a separate expansion pool. The byte-light
        // band retains its established precreated 4 -> 8 route because the
        // single-eight candidate did not obtain an independent verdict.
        assert_eq!(
            automatic_single_workers(191, Some(16 << 20), 56, false, false),
            56
        );
        assert_eq!(
            automatic_single_workers(192, Some(16 << 20), 56, false, false),
            56
        );
        assert_eq!(
            automatic_single_workers(299, Some(16 << 20), 56, false, false),
            56
        );
        assert_eq!(
            automatic_single_workers(300, Some(16 << 20), 56, false, false),
            56
        );
        assert_eq!(
            automatic_single_workers(499, Some(SMT_LINK_BYTES), 56, false, false),
            12
        );
        assert_eq!(
            automatic_single_workers(500, Some(SMT_LINK_BYTES), 56, false, false),
            56
        );
        assert_eq!(
            automatic_single_workers(300, Some(SMT_LINK_BYTES), 8, false, false),
            8
        );

        // Nominal dynamic-library pricing must not turn a tiny concrete
        // object set into a full-machine pool.
        assert_eq!(
            automatic_single_workers(23, Some(19 << 20), 24, false, true),
            4
        );
    }

    #[test]
    fn automatic_single_pool_uses_two_only_for_two_fully_priced_small_files() {
        assert_eq!(automatic_single_workers(1, Some(1), 24, true, false), 4);
        assert_eq!(
            automatic_single_workers(2, Some(SMALL_LINK_BYTES / 2 - 1), 24, true, false),
            2
        );
        assert_eq!(automatic_single_workers(3, Some(1), 24, true, false), 4);
        assert_eq!(automatic_single_workers(2, Some(1), 24, false, false), 4);
        assert_eq!(
            automatic_single_workers(2, Some(SMALL_LINK_BYTES / 2), 24, true, false),
            4
        );
        assert_eq!(automatic_single_workers(2, Some(1), 1, true, false), 1);
    }

    #[test]
    fn automatic_smt_width_has_a_bounded_ceiling() {
        assert_eq!(cap_default_workers(56, 2), 24);
        assert_eq!(cap_default_workers(24, 2), 24);
        assert_eq!(cap_default_workers(56, 1), 56);
    }
}
