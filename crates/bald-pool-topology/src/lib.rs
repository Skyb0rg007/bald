pub mod cache;

/// What happened when performance-core placement was considered.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PerformancePlacement {
    /// Topology was inspected without changing affinity.
    NotAttempted,
    /// This host or the caller's affinity exposes no usable performance cores.
    Unavailable,
    /// The current affinity was already confined to performance cores.
    AlreadyApplied,
    /// Affinity was changed and the kernel-reported result was verified.
    Applied,
    /// Affinity could not be changed or its result could not be verified.
    Failed,
}

/// The CPUs that this process can actually schedule on at one point in time.
///
/// Counts are captured together so routing cannot combine a pre-placement CPU
/// count with a post-placement core classification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TopologySnapshot {
    logical_cpus: usize,
    logical_per_core: usize,
    performance_cores: Option<usize>,
    placement: PerformancePlacement,
}

impl TopologySnapshot {
    /// Inspect the current affinity without changing it.
    pub fn current() -> Self {
        current_topology().capped(cpu_budget())
    }

    /// Prefer performance cores, then report the affinity the kernel applied.
    pub fn place_on_performance_cores() -> Self {
        if bald_execution::embedded() { Self::current() } else { placed_topology().capped(cpu_budget()) }
    }

    /// At most `cpus` workers' worth of CPUs, whatever the affinity mask
    /// allows: a cgroup quota (`docker --cpus=2`, systemd `CPUQuota=`) grants
    /// less CPU time than the mask has CPUs, and the extra workers would only
    /// be throttled.
    fn capped(mut self, cpus: usize) -> Self {
        self.logical_cpus = bald_execution::limit(self.logical_cpus.min(cpus).max(1));
        self.performance_cores = self.performance_cores.map(|cores| bald_execution::limit(cores.min(cpus).max(1)));
        self
    }

    /// Prefer the requested budget of 16–32 physical cores on homogeneous SMT hosts.
    /// Call before creating workers, which inherit the calling thread's mask.
    /// Explicit thread choices and workload eligibility belong to the caller.
    pub fn prefer_distinct_physical_cores(cores: usize) {
        if bald_execution::embedded() {
            return;
        }
        let _ = cores;
        #[cfg(target_os = "linux")]
        {
            // Hybrid placement has its own measured policy. Keep at least
            // sixteen runnable cores for the large-link worker pools.
            if performance_cpu_mask().is_some() {
                return;
            }
            let Some(current) = CpuMask::current() else {
                return;
            };
            if logical_per_core(&current) <= 1 {
                return;
            }
            let Some(desired) = distinct_core_mask(&current, cores.clamp(16, 32), thread_siblings) else {
                return;
            };
            if desired.count() >= 16 && desired.count() < current.count() {
                // This only narrows the inherited mask. Subsequent pool sizing
                // takes a new kernel snapshot, including when installation fails.
                let _ = desired.set_current();
            }
        }
    }

    /// [`Self::prefer_distinct_physical_cores`] for the output write alone
    /// (bound by page-cache locks): until [`Self::enter_output_placement`],
    /// workers spread over every physical core.
    pub fn prefer_distinct_physical_cores_for_output(cores: usize) {
        if bald_execution::embedded() {
            return;
        }
        let _ = cores;
        #[cfg(target_os = "linux")]
        {
            if performance_cpu_mask().is_some() {
                // A hybrid host keeps small links on its performance cores, where
                // efficiency cores only straggle, but a giant link's front end is
                // throughput-bound.
                EFFICIENCY_CORES_WELCOME.store(true, std::sync::atomic::Ordering::Relaxed);
                return;
            }
            let Some(current) = CpuMask::current() else {
                return;
            };
            if logical_per_core(&current) <= 1 {
                return;
            }
            // Both selections take each core's first CPU in ascending order,
            // so the write's is a prefix of the front end's: read the sysfs
            // topology once rather than once per selection.
            let Some(front) = distinct_core_mask(&current, usize::MAX, thread_siblings) else {
                return;
            };
            let output = front.prefix(cores.clamp(16, 32));
            if output.count() < 16 || output.count() >= current.count() {
                return;
            }
            if front.count() > output.count() && front.set_current() {
                let _ = OUTPUT_MASK.set(output);
            } else {
                let _ = output.set_current();
            }
        }
    }

    /// On a hybrid host, run on every allowed core, efficiency cores included,
    /// counting one worker per core. Other hosts are unaffected.
    pub fn welcome_efficiency_cores() {
        #[cfg(target_os = "linux")]
        if bald_execution::embedded() {
            return;
        }
        #[cfg(target_os = "linux")]
        if performance_cpu_mask().is_some() {
            EFFICIENCY_CORES_WELCOME.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// Run the whole link on one last-level-cache domain (see
    /// [`bald_cache_domain::largest`]) while the host is otherwise idle: on
    /// a Ryzen 9 7950X3D, its 96 MB-cache CCD with SMT linked rustc's driver
    /// 7% faster, mid-sized Rust and C++ links 7-12%, small ones 3-13%. A
    /// busy host keeps both dies for the links running beside this one.
    /// Call before creating workers, which inherit the calling thread's mask.
    pub fn prefer_cache_domain() {
        #[cfg(target_os = "linux")]
        if !bald_execution::embedded()
            && performance_cpu_mask().is_none()
            && let Some(domain) = CpuMask::current().and_then(|current| largest_cache(&current))
            && bald_cache_domain::quiet(domain.count() / 4)
        {
            domain.set_all_threads();
        }
    }

    /// Narrow every thread to the placement the output write prefers, if
    /// [`Self::prefer_distinct_physical_cores_for_output`] deferred one.
    /// Otherwise an output of [`SINGLE_CACHE_OUTPUT`] bytes or more is written
    /// on one last-level-cache domain (see [`bald_cache_domain::largest`]).
    /// Threads created afterwards inherit it from their creator.
    pub fn enter_output_placement(output_bytes: u64) {
        #[cfg(target_os = "linux")]
        if bald_execution::embedded() {
            return;
        }
        #[cfg(not(target_os = "linux"))]
        let _ = output_bytes;
        #[cfg(target_os = "linux")]
        match OUTPUT_MASK.get() {
            Some(mask) => mask.set_all_threads(),
            None if output_bytes >= SINGLE_CACHE_OUTPUT => {
                if let Some(domain) = CpuMask::current().and_then(|current| largest_cache(&current)) {
                    domain.set_all_threads();
                }
            }
            None => {}
        }
    }

    pub fn logical_cpus(self) -> usize {
        self.logical_cpus
    }

    pub fn logical_per_core(self) -> usize {
        self.logical_per_core
    }

    pub fn performance_cores(self) -> Option<usize> {
        self.performance_cores
    }

    #[cfg(all(test, target_os = "linux"))]
    fn placement(self) -> PerformancePlacement {
        self.placement
    }

    /// Physical cores suitable for the default non-SMT pool.
    pub fn physical_cores(self) -> usize {
        self.performance_cores
            .unwrap_or_else(|| self.logical_cpus.div_ceil(self.logical_per_core))
            .min(self.logical_cpus)
            .max(1)
    }

    /// Logical workers that can run under the captured affinity.
    pub fn worker_capacity(self) -> usize {
        self.performance_cores
            .map(|cores| cores.saturating_mul(self.logical_per_core))
            .unwrap_or(self.logical_cpus)
            .min(self.logical_cpus)
            .max(1)
    }

    fn new(
        logical_cpus: usize,
        logical_per_core: usize,
        performance_cores: Option<usize>,
        placement: PerformancePlacement,
    ) -> Self {
        Self {
            logical_cpus: logical_cpus.max(1),
            logical_per_core: logical_per_core.max(1),
            performance_cores,
            placement,
        }
    }
}

fn available_parallelism() -> usize {
    std::thread::available_parallelism().map_or(1, |value| value.get())
}

/// The CPUs this process may use, cgroup CPU quota included, read once: std
/// reads the quota from the cgroup files on every call.
fn cpu_budget() -> usize {
    static BUDGET: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *BUDGET.get_or_init(available_parallelism)
}

#[cfg(target_os = "macos")]
fn macos_performance_cores() -> Option<usize> {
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

    match sysctl_usize(b"hw.nperflevels\0") {
        Some(n) if n > 1 => sysctl_usize(b"hw.perflevel0.physicalcpu\0"),
        _ => None,
    }
}

#[cfg(target_os = "macos")]
fn current_topology() -> TopologySnapshot {
    TopologySnapshot::new(available_parallelism(), 1, macos_performance_cores(), PerformancePlacement::NotAttempted)
}

#[cfg(target_os = "macos")]
fn placed_topology() -> TopologySnapshot {
    current_topology()
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn current_topology() -> TopologySnapshot {
    TopologySnapshot::new(available_parallelism(), 1, None, PerformancePlacement::NotAttempted)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn placed_topology() -> TopologySnapshot {
    current_topology()
}

#[cfg(target_os = "linux")]
struct CpuMask(libc::cpu_set_t);

/// The CPUs this process was started with, captured before bald first
/// narrows its own affinity.
#[cfg(target_os = "linux")]
static INHERITED: std::sync::OnceLock<Option<Vec<usize>>> = std::sync::OnceLock::new();

#[cfg(target_os = "linux")]
fn remember_inherited() {
    INHERITED.get_or_init(|| {
        let mask = CpuMask::current()?;
        Some((0..libc::CPU_SETSIZE as usize).filter(|&cpu| mask.contains(cpu)).collect())
    });
}

/// Logical CPUs and physical cores in the kernel affinity mask, without
/// CPU-quota capping. Unknown topology remains distinct from a measured mask.
pub fn affinity_topology() -> Option<(usize, usize)> {
    #[cfg(target_os = "linux")]
    {
        let current = CpuMask::current()?;
        mask_topology(&current, thread_siblings)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

#[cfg(target_os = "linux")]
fn mask_topology(current: &CpuMask, siblings: impl FnMut(usize) -> Option<CpuMask>) -> Option<(usize, usize)> {
    let cores = distinct_core_mask(current, usize::MAX, siblings)?;
    Some((current.count(), cores.count()))
}

/// The CPUs the process was started with, if bald has since narrowed its
/// own affinity (to the performance cores, say). Compilers and other tools
/// it starts should run on these, not inherit bald's own placement.
pub fn inherited_cpus() -> Option<&'static [usize]> {
    #[cfg(target_os = "linux")]
    {
        INHERITED.get()?.as_deref()
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

#[cfg(target_os = "linux")]
impl CpuMask {
    fn empty() -> Self {
        // SAFETY: An all-zero `cpu_set_t` is a valid empty set.
        Self(unsafe { std::mem::zeroed() })
    }

    fn current() -> Option<Self> {
        let mut mask = Self::empty();
        // SAFETY: `mask` has exactly the size reported to the kernel.
        let result = unsafe { libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mut mask.0) };
        (result == 0).then_some(mask)
    }

    fn set_thread(&self, tid: libc::pid_t) -> bool {
        remember_inherited();
        // SAFETY: `self.0` is a valid cpu_set_t of exactly the reported size.
        unsafe { libc::sched_setaffinity(tid, std::mem::size_of::<libc::cpu_set_t>(), &self.0) == 0 }
    }

    fn set_current(&self) -> bool {
        remember_inherited();
        // SAFETY: `self.0` is a valid cpu_set_t of exactly the reported size.
        unsafe { libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &self.0) == 0 }
    }

    /// Apply this mask to every thread of the process.
    fn set_all_threads(&self) {
        let Ok(tasks) = std::fs::read_dir("/proc/self/task") else {
            return;
        };
        for task in tasks.flatten() {
            if let Some(tid) = task.file_name().to_str().and_then(|t| t.parse().ok()) {
                let _ = self.set_thread(tid);
            }
        }
    }

    fn insert(&mut self, cpu: usize) {
        // SAFETY: All parsed CPU indices are checked against CPU_SETSIZE.
        unsafe { libc::CPU_SET(cpu, &mut self.0) };
    }

    fn contains(&self, cpu: usize) -> bool {
        // SAFETY: Every caller iterates only through CPU_SETSIZE.
        unsafe { libc::CPU_ISSET(cpu, &self.0) }
    }

    fn count(&self) -> usize {
        (0..libc::CPU_SETSIZE as usize).filter(|&cpu| self.contains(cpu)).count()
    }

    /// The first `count` CPUs of this mask.
    fn prefix(&self, count: usize) -> Self {
        let mut out = Self::empty();
        for cpu in (0..libc::CPU_SETSIZE as usize).filter(|&cpu| self.contains(cpu)).take(count) {
            out.insert(cpu);
        }
        out
    }

    fn first(&self) -> Option<usize> {
        (0..libc::CPU_SETSIZE as usize).find(|&cpu| self.contains(cpu))
    }

    fn intersection(&self, other: &Self) -> Self {
        let mut out = Self::empty();
        for cpu in 0..libc::CPU_SETSIZE as usize {
            if self.contains(cpu) && other.contains(cpu) {
                out.insert(cpu);
            }
        }
        out
    }

    fn is_subset_of(&self, other: &Self) -> bool {
        (0..libc::CPU_SETSIZE as usize).all(|cpu| !self.contains(cpu) || other.contains(cpu))
    }
}

#[cfg(target_os = "linux")]
fn parse_cpu_list(input: &str) -> Option<CpuMask> {
    let mut mask = CpuMask::empty();
    let mut count = 0;
    for part in input.trim().split(',').filter(|part| !part.is_empty()) {
        let (first, last) = match part.split_once('-') {
            Some((first, last)) => (first.trim().parse().ok()?, last.trim().parse().ok()?),
            None => {
                let cpu = part.trim().parse().ok()?;
                (cpu, cpu)
            }
        };
        if last < first || last >= libc::CPU_SETSIZE as usize {
            return None;
        }
        for cpu in first..=last {
            if !mask.contains(cpu) {
                count += 1;
                mask.insert(cpu);
            }
        }
    }
    (count != 0).then_some(mask)
}

/// Output size from which the write runs on one last-level-cache domain.
/// Every first store to a page of a fresh ext4 output takes the file's
/// page-cache and buffer locks; spinning on them from two CCDs of a Ryzen 9
/// 7950X3D bounced each lock between dies. Writing on the 96 MB-cache CCD
/// (with SMT) took mold's debug link from 221 to 175 ms (-22%), 4.7 MB
/// outputs 10%, Zed's debug link 1.2%; Bevy's dylib and rustc's driver were
/// unchanged, and below about 1 MB re-pinning cost more than it saved.
pub const SINGLE_CACHE_OUTPUT: u64 = 4 << 20;

/// [`bald_cache_domain::largest`] of `current`, as a mask.
#[cfg(target_os = "linux")]
fn largest_cache(current: &CpuMask) -> Option<CpuMask> {
    let cpus: Vec<usize> = (0..libc::CPU_SETSIZE as usize).filter(|&cpu| current.contains(cpu)).collect();
    let mut domain = CpuMask::empty();
    for cpu in bald_cache_domain::largest(&cpus, bald_cache_domain::l3)? {
        domain.insert(cpu);
    }
    Some(domain)
}

/// The output write's placement, deferred until it begins.
#[cfg(target_os = "linux")]
static OUTPUT_MASK: std::sync::OnceLock<CpuMask> = std::sync::OnceLock::new();

#[cfg(target_os = "linux")]
fn distinct_core_mask(
    current: &CpuMask,
    maximum: usize,
    mut siblings: impl FnMut(usize) -> Option<CpuMask>,
) -> Option<CpuMask> {
    let mut selected = CpuMask::empty();
    let mut seen = CpuMask::empty();
    for cpu in 0..libc::CPU_SETSIZE as usize {
        if !current.contains(cpu) || seen.contains(cpu) {
            continue;
        }
        let group = siblings(cpu)?.intersection(current);
        // Fail closed on incomplete or inconsistent topology rather than
        // accidentally selecting two siblings or dropping an unknown core.
        if !group.contains(cpu) || group.intersection(&seen).count() != 0 {
            return None;
        }
        selected.insert(cpu);
        // The caller prices overlap needs and the output's allocation state.
        if selected.count() == maximum {
            break;
        }
        for member in 0..libc::CPU_SETSIZE as usize {
            if group.contains(member) {
                seen.insert(member);
            }
        }
    }
    Some(selected)
}

#[cfg(target_os = "linux")]
fn performance_cpu_mask() -> Option<CpuMask> {
    if !linux_hybrid_host() {
        return None;
    }
    parse_cpu_list(&std::fs::read_to_string("/sys/devices/cpu_core/cpus").ok()?)
}

#[cfg(target_os = "linux")]
static LINUX_HYBRID_HOST: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

/// Read an earlier hybrid-host decision without probing files or affinity.
pub fn cached_linux_hybrid_host() -> Option<bool> {
    #[cfg(target_os = "linux")]
    {
        LINUX_HYBRID_HOST.get().copied()
    }
    #[cfg(not(target_os = "linux"))]
    {
        Some(false)
    }
}

/// Whether Linux exposes distinct performance and efficiency CPU sets.
/// This hardware fact survives placement that deliberately welcomes both.
/// Other platforms keep their existing snapshot classification.
pub fn linux_hybrid_host() -> bool {
    #[cfg(target_os = "linux")]
    {
        *LINUX_HYBRID_HOST.get_or_init(|| std::path::Path::new("/sys/devices/cpu_atom/cpus").exists())
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

#[cfg(target_os = "linux")]
fn thread_siblings(cpu: usize) -> Option<CpuMask> {
    let path = format!("/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list");
    parse_cpu_list(&std::fs::read_to_string(path).ok()?)
}

#[cfg(target_os = "linux")]
fn logical_per_core(mask: &CpuMask) -> usize {
    mask.first().and_then(thread_siblings).map_or(1, |siblings| siblings.intersection(mask).count().max(1))
}

#[cfg(target_os = "linux")]
enum AffinityInstall {
    Rejected,
    AcceptedUnverified,
    Verified(CpuMask),
}

#[cfg(target_os = "linux")]
struct PlacementResolution {
    actual: CpuMask,
    performance_only: bool,
    placement: PerformancePlacement,
}

#[cfg(target_os = "linux")]
fn resolve_performance_placement(
    current: CpuMask,
    preferred: Option<CpuMask>,
    install: impl FnOnce(&CpuMask) -> AffinityInstall,
) -> PlacementResolution {
    let Some(preferred) = preferred else {
        return PlacementResolution {
            actual: current,
            performance_only: false,
            placement: PerformancePlacement::Unavailable,
        };
    };
    if current.is_subset_of(&preferred) {
        return PlacementResolution {
            actual: current,
            performance_only: true,
            placement: PerformancePlacement::AlreadyApplied,
        };
    }
    let desired = current.intersection(&preferred);
    if desired.count() == 0 {
        return PlacementResolution {
            actual: current,
            performance_only: false,
            placement: PerformancePlacement::Unavailable,
        };
    }
    match install(&desired) {
        AffinityInstall::Rejected => {
            PlacementResolution { actual: current, performance_only: false, placement: PerformancePlacement::Failed }
        }
        // The kernel accepted `desired`; retain that conservative requested
        // width, but do not claim performance-core placement without a readback.
        AffinityInstall::AcceptedUnverified => {
            PlacementResolution { actual: desired, performance_only: false, placement: PerformancePlacement::Failed }
        }
        AffinityInstall::Verified(actual) if actual.count() != 0 && actual.is_subset_of(&preferred) => {
            PlacementResolution { actual, performance_only: true, placement: PerformancePlacement::Applied }
        }
        AffinityInstall::Verified(actual) => PlacementResolution {
            actual: if actual.count() == 0 { current } else { actual },
            performance_only: false,
            placement: PerformancePlacement::Failed,
        },
    }
}

#[cfg(target_os = "linux")]
fn snapshot_from_resolution(resolution: PlacementResolution) -> TopologySnapshot {
    let logical_cpus = resolution.actual.count().max(1);
    let logical_per_core = logical_per_core(&resolution.actual);
    let performance_cores = resolution.performance_only.then_some(logical_cpus.div_ceil(logical_per_core));
    TopologySnapshot::new(logical_cpus, logical_per_core, performance_cores, resolution.placement)
}

#[cfg(target_os = "linux")]
fn current_topology() -> TopologySnapshot {
    // With the efficiency cores in play, one worker per core: they have no SMT
    // siblings, so the first CPU's sibling count would halve the pool.
    if EFFICIENCY_CORES_WELCOME.load(std::sync::atomic::Ordering::Relaxed)
        && let Some(cores) =
            CpuMask::current().and_then(|current| distinct_core_mask(&current, usize::MAX, thread_siblings))
    {
        return TopologySnapshot::new(cores.count().max(1), 1, None, PerformancePlacement::NotAttempted);
    }
    let Some(current) = CpuMask::current() else {
        return TopologySnapshot::new(available_parallelism(), 1, None, PerformancePlacement::NotAttempted);
    };
    let performance_only = performance_cpu_mask().as_ref().is_some_and(|preferred| current.is_subset_of(preferred));
    let placement =
        if performance_only { PerformancePlacement::AlreadyApplied } else { PerformancePlacement::NotAttempted };
    snapshot_from_resolution(PlacementResolution { actual: current, performance_only, placement })
}

/// Set for giant links on hybrid hosts: run on every allowed core.
#[cfg(target_os = "linux")]
static EFFICIENCY_CORES_WELCOME: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(target_os = "linux")]
fn placed_topology() -> TopologySnapshot {
    if EFFICIENCY_CORES_WELCOME.load(std::sync::atomic::Ordering::Relaxed) {
        return current_topology();
    }
    let Some(current) = CpuMask::current() else {
        return TopologySnapshot::new(available_parallelism(), 1, None, PerformancePlacement::Failed);
    };
    let resolution = resolve_performance_placement(current, performance_cpu_mask(), |desired| {
        if !desired.set_current() {
            return AffinityInstall::Rejected;
        }
        CpuMask::current().map_or(AffinityInstall::AcceptedUnverified, AffinityInstall::Verified)
    });
    snapshot_from_resolution(resolution)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cpu_quota_caps_the_worker_counts() {
        let snapshot = TopologySnapshot::new(32, 2, Some(16), PerformancePlacement::NotAttempted);
        let capped = snapshot.capped(2);
        assert_eq!(capped.logical_cpus(), 2);
        assert_eq!(capped.performance_cores(), Some(2));
        assert_eq!(snapshot.capped(64).logical_cpus(), 32);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn affinity_shape_preserves_wide_and_partly_paired_masks() {
        let snapshot = TopologySnapshot::new(96, 2, None, PerformancePlacement::NotAttempted);
        assert_eq!(snapshot.capped(32).logical_cpus(), 32);
        for (cpus, expected) in [("0-95", (96, 48)), ("0-31", (32, 16)), ("0-23,32,34,36,38,40,42,44,46", (32, 20))] {
            let current = parse_cpu_list(cpus).unwrap();
            let shape = mask_topology(&current, |cpu| parse_cpu_list(&format!("{}-{}", cpu & !1, (cpu & !1) + 1)));
            assert_eq!(shape, Some(expected));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn distinct_cores_stay_inside_the_inherited_mask() {
        let current = parse_cpu_list("1,3,8-9").unwrap();
        let selected = distinct_core_mask(&current, 32, |cpu| {
            parse_cpu_list(match cpu {
                1 => "0-1",
                3 => "2-3",
                8 => "8-9",
                _ => panic!("already-seen sibling was queried"),
            })
        })
        .unwrap();
        assert_eq!(selected.count(), 3);
        assert!(selected.is_subset_of(&current));
        assert!(selected.contains(1) && selected.contains(3) && selected.contains(8));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn incomplete_or_inconsistent_siblings_do_not_produce_a_mask() {
        let current = parse_cpu_list("0-3").unwrap();
        assert!(distinct_core_mask(&current, 32, |_| None).is_none());
        assert!(distinct_core_mask(&current, 32, |_| parse_cpu_list("1-3")).is_none());
        assert!(
            distinct_core_mask(&current, 32, |cpu| { parse_cpu_list(if cpu == 0 { "0-1" } else { "1-3" }) }).is_none()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn distinct_core_budget_keeps_at_most_32_cores() {
        let current = parse_cpu_list("0-79").unwrap();
        let selected =
            distinct_core_mask(&current, 32, |cpu| parse_cpu_list(&format!("{}-{}", cpu & !1, (cpu & !1) + 1)))
                .unwrap();
        assert_eq!(selected.count(), 32);
        assert!(selected.is_subset_of(&current));
        assert!(selected.contains(62));
        assert!(!selected.contains(63) && !selected.contains(64));
        let selected =
            distinct_core_mask(&current, 16, |cpu| parse_cpu_list(&format!("{}-{}", cpu & !1, (cpu & !1) + 1)))
                .unwrap();
        assert_eq!(selected.count(), 16);
        assert!(selected.is_subset_of(&current));
        assert!(selected.contains(30) && !selected.contains(31) && !selected.contains(32));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn placement_does_not_change_the_calling_threads_parent_mask() {
        let before = CpuMask::current().unwrap();
        std::thread::spawn(|| {
            let before = CpuMask::current().unwrap();
            TopologySnapshot::prefer_distinct_physical_cores(32);
            let after = CpuMask::current().unwrap();
            assert!(after.count() > 0 && after.is_subset_of(&before));
            assert!(after.count() == before.count() || (16..=32).contains(&after.count()));
        })
        .join()
        .unwrap();
        let after = CpuMask::current().unwrap();
        assert!(before.is_subset_of(&after) && after.is_subset_of(&before));
    }

    #[test]
    fn capacity_uses_the_captured_affinity() {
        let topology = TopologySnapshot::new(16, 2, Some(8), PerformancePlacement::Applied);
        assert_eq!(topology.physical_cores(), 8);
        assert_eq!(topology.worker_capacity(), 16);

        let fallback = TopologySnapshot::new(32, 2, None, PerformancePlacement::Failed);
        assert_eq!(fallback.physical_cores(), 16);
        assert_eq!(fallback.worker_capacity(), 32);
    }

    #[cfg(target_os = "linux")]
    fn mask(cpus: &[usize]) -> CpuMask {
        let mut mask = CpuMask::empty();
        for &cpu in cpus {
            mask.insert(cpu);
        }
        mask
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn rejected_placement_keeps_the_verified_original_mask() {
        let resolution =
            resolve_performance_placement(mask(&[0, 1, 2, 3]), Some(mask(&[0, 1])), |_| AffinityInstall::Rejected);
        let topology = snapshot_from_resolution(resolution);
        assert_eq!(topology.logical_cpus(), 4);
        assert_eq!(topology.worker_capacity(), 4);
        assert_eq!(topology.performance_cores(), None);
        assert_eq!(topology.placement(), PerformancePlacement::Failed);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_placement_uses_the_post_syscall_mask() {
        let resolution = resolve_performance_placement(mask(&[0, 1, 2, 3]), Some(mask(&[0, 1])), |_| {
            AffinityInstall::Verified(mask(&[0]))
        });
        assert_eq!(resolution.actual.count(), 1);
        assert!(resolution.performance_only);
        assert_eq!(resolution.placement, PerformancePlacement::Applied);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parser_rejects_out_of_range_cpu_indices() {
        assert_eq!(parse_cpu_list("0,2-4").unwrap().count(), 4);
        assert!(parse_cpu_list(&libc::CPU_SETSIZE.to_string()).is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn current_snapshot_respects_affinity_and_cpu_budget() {
        let Some(current) = CpuMask::current() else {
            return;
        };
        assert_eq!(
            TopologySnapshot::current().logical_cpus(),
            bald_execution::limit(current.count().min(cpu_budget()).max(1))
        );
    }
}
