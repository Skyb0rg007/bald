//! Link-phase timing, resource accounting, and Chrome trace output.

use anyhow::{Context, Result};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// Wall clock at process entry. `--stats` reports everything before the
/// first phase as `startup`, which is otherwise invisible.
static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();

/// Start the process-relative wall clock.
pub fn mark_start() {
    let _ = START.set(Instant::now());
}

/// Wall time since [`mark_start`].
pub fn elapsed_since_start() -> Duration {
    START.get().copied().unwrap_or_else(Instant::now).elapsed()
}

/// One measured link phase.
#[derive(Clone)]
pub struct PhaseSample {
    pub name: String,
    pub wall_ns: u64,
    /// CPU charged to Bald and all reaped descendants during this phase.
    pub cpu_ns: u64,
    /// The descendant-only portion of `cpu_ns` (principally LTO compilers).
    pub child_cpu_ns: u64,
    /// Minor faults charged to Bald and all reaped descendants.
    pub minor_faults: u64,
    /// The descendant-only portion of `minor_faults`.
    pub child_minor_faults: u64,
    pub arena_bytes: u64,
    pub total_wall_ns: u64,
}

pub struct Timer {
    print: bool,
    capture: bool,
    trace: bool,
    start: Instant,
    last: Instant,
    last_usage: ResourceUsage,
    last_arena: usize,
    samples: Vec<PhaseSample>,
    arena_total: &'static AtomicUsize,
}

#[derive(Clone, Copy, Default)]
pub struct Usage {
    cpu_secs: f64,
    minor_faults: i64,
}

#[derive(Clone, Copy, Default)]
struct ResourceUsage {
    own: Usage,
    children: Usage,
}

/// Resource work done by the original coordinator before it forked the link
/// child. The child inherits this value in memory, while its kernel rusage
/// counters restart at zero.
static PRE_FORK_USAGE: std::sync::OnceLock<Usage> = std::sync::OnceLock::new();

/// CPU and faults charged so far to either this process or its reaped
/// descendants. GCC's LTO plugin runs its backend in child processes; looking
/// only at RUSAGE_SELF made a many-core LTO phase appear almost CPU-idle.
#[cfg(unix)]
const USAGE_SELF: i32 = libc::RUSAGE_SELF;
#[cfg(unix)]
const USAGE_CHILDREN: i32 = libc::RUSAGE_CHILDREN;
#[cfg(windows)]
const USAGE_SELF: i32 = 0;
#[cfg(windows)]
const USAGE_CHILDREN: i32 = -1;

#[cfg(unix)]
fn usage(who: i32) -> Usage {
    unsafe {
        let mut ru: libc::rusage = std::mem::zeroed();
        libc::getrusage(who, &mut ru);
        let t = |tv: libc::timeval| tv.tv_sec as f64 + tv.tv_usec as f64 * 1e-6;
        Usage {
            cpu_secs: t(ru.ru_utime) + t(ru.ru_stime),
            minor_faults: ru.ru_minflt,
        }
    }
}

#[cfg(windows)]
fn usage(who: i32) -> Usage {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::ProcessStatus::{
        K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};

    // Windows has no fork descendants in this process model. Keep the same
    // two-bucket interface so diagnostic collection adds no runtime branch to
    // the linker proper.
    if who != USAGE_SELF {
        return Usage::default();
    }
    unsafe {
        let process = GetCurrentProcess();
        let mut creation = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        let cpu_secs = if GetProcessTimes(process, &mut creation, &mut exit, &mut kernel, &mut user)
            != 0
        {
            let ticks = |t: FILETIME| ((t.dwHighDateTime as u64) << 32) | t.dwLowDateTime as u64;
            (ticks(kernel) + ticks(user)) as f64 * 1e-7
        } else {
            0.0
        };

        let mut memory = PROCESS_MEMORY_COUNTERS::default();
        memory.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        let minor_faults = if K32GetProcessMemoryInfo(process, &mut memory, memory.cb) != 0 {
            memory.PageFaultCount as i64
        } else {
            0
        };
        Usage {
            cpu_secs,
            minor_faults,
        }
    }
}

/// Snapshot the current process's CPU and minor-fault counters.
pub fn own_usage() -> Usage {
    usage(USAGE_SELF)
}

/// Carry a pre-fork coordinator snapshot into the link child.
pub fn set_pre_fork_usage(usage: Usage) {
    let _ = PRE_FORK_USAGE.set(usage);
}

/// CPU seconds consumed by the current process.
pub fn process_cpu_secs() -> f64 {
    usage(USAGE_SELF).cpu_secs
}

fn resource_usage() -> ResourceUsage {
    ResourceUsage {
        own: usage(USAGE_SELF),
        children: usage(USAGE_CHILDREN),
    }
}

impl Timer {
    pub fn new(print: bool, capture: bool, arena_total: &'static AtomicUsize) -> Self {
        let now = START.get().copied().unwrap_or_else(Instant::now);
        let trace = TRACING.load(Ordering::Relaxed);
        // Kernel resource counters start at exec (and therefore include the
        // loader/pre-main work that START's wall clock cannot observe). In a
        // forked link they restart in the child, so a negative baseline adds
        // coordinator work through the snapshot immediately before fork to
        // phase one. The record explicitly excludes the coordinator after
        // that snapshot; recovering those few instructions would require a
        // second parent-to-child accounting pipe on a diagnostic-only path.
        let mut last_usage = ResourceUsage::default();
        if (print || capture || trace)
            && let Some(startup) = PRE_FORK_USAGE.get()
        {
            last_usage.own.cpu_secs = -startup.cpu_secs;
            last_usage.own.minor_faults = -startup.minor_faults;
        }
        Timer {
            print,
            capture,
            trace,
            start: now,
            last: now,
            last_usage,
            last_arena: 0,
            samples: Vec::new(),
            arena_total,
        }
    }

    pub fn captures(&self) -> bool {
        self.capture
    }

    pub fn samples(&self) -> &[PhaseSample] {
        &self.samples
    }

    pub fn phase(&mut self, name: &str) {
        if self.print || self.capture || self.trace {
            let now = Instant::now();
            let usage = resource_usage();
            let wall = now.duration_since(self.last).as_secs_f64();
            let own_cpu = (usage.own.cpu_secs - self.last_usage.own.cpu_secs).max(0.0);
            let child_cpu = (usage.children.cpu_secs - self.last_usage.children.cpu_secs).max(0.0);
            let cpu = own_cpu + child_cpu;
            let util = if wall > 0.0 { cpu / wall } else { 0.0 };
            // Minor-fault delta per phase: kernel page-fault work is real
            // CPU the user/util split doesn't attribute; the counter names
            // which phase's touch pattern causes it.
            let own_faults = (usage.own.minor_faults - self.last_usage.own.minor_faults).max(0);
            let child_faults =
                (usage.children.minor_faults - self.last_usage.children.minor_faults).max(0);
            let faults = own_faults + child_faults;
            let arena = self.arena_total.load(Ordering::Relaxed);
            let total = now.duration_since(self.start);
            if self.print {
                if child_cpu > 0.0 || child_faults > 0 {
                    let child_util = if wall > 0.0 { child_cpu / wall } else { 0.0 };
                    eprintln!(
                        "bald: {name:>8}: {:>8.3} ms  x{util:.2} cpus (child x{child_util:.2})  {faults:>6} flt (child {child_faults})  +{:>5.1}MB (total {:.3} ms)",
                        wall * 1e3,
                        (arena - self.last_arena) as f64 / 1e6,
                        total.as_secs_f64() * 1e3,
                    );
                } else {
                    eprintln!(
                        "bald: {name:>8}: {:>8.3} ms  x{util:.2} cpus  {faults:>6} flt  +{:>5.1}MB (total {:.3} ms)",
                        wall * 1e3,
                        (arena - self.last_arena) as f64 / 1e6,
                        total.as_secs_f64() * 1e3,
                    );
                }
            }
            if self.trace {
                trace_record(PhaseSample {
                    name: name.to_owned(),
                    wall_ns: wall_duration_ns(now.duration_since(self.last)),
                    cpu_ns: (cpu * 1e9) as u64,
                    child_cpu_ns: (child_cpu * 1e9) as u64,
                    minor_faults: faults as u64,
                    child_minor_faults: child_faults as u64,
                    arena_bytes: arena.saturating_sub(self.last_arena) as u64,
                    total_wall_ns: wall_duration_ns(total),
                });
            }
            if self.capture {
                self.samples.push(PhaseSample {
                    name: name.to_owned(),
                    wall_ns: wall_duration_ns(now.duration_since(self.last)),
                    cpu_ns: (cpu * 1e9) as u64,
                    child_cpu_ns: (child_cpu * 1e9) as u64,
                    minor_faults: faults as u64,
                    child_minor_faults: child_faults as u64,
                    arena_bytes: arena.saturating_sub(self.last_arena) as u64,
                    total_wall_ns: wall_duration_ns(total),
                });
            }
            self.last = now;
            self.last_usage = usage;
            self.last_arena = arena;
        }
    }

    /// Run opt-in observation work without charging it to either the current
    /// phase or cumulative link time. Strategy labels must compare the linker,
    /// not a serial feature scan that will eventually be fused into parsing.
    pub fn exclude<T>(&mut self, observe: impl FnOnce() -> T) -> T {
        if !self.print && !self.capture && !self.trace {
            return observe();
        }
        let before_wall = Instant::now();
        let before_usage = resource_usage();
        let before_arena = self.arena_total.load(Ordering::Relaxed);
        let result = observe();
        let after_usage = resource_usage();
        let arena_after = self.arena_total.load(Ordering::Relaxed);
        let elapsed = before_wall.elapsed();
        self.start += elapsed;
        self.last += elapsed;
        self.last_usage.own.cpu_secs +=
            (after_usage.own.cpu_secs - before_usage.own.cpu_secs).max(0.0);
        self.last_usage.children.cpu_secs +=
            (after_usage.children.cpu_secs - before_usage.children.cpu_secs).max(0.0);
        self.last_usage.own.minor_faults +=
            (after_usage.own.minor_faults - before_usage.own.minor_faults).max(0);
        self.last_usage.children.minor_faults +=
            (after_usage.children.minor_faults - before_usage.children.minor_faults).max(0);
        self.last_arena = self
            .last_arena
            .saturating_add(arena_after.saturating_sub(before_arena));
        result
    }
}

/// `--time-trace`. The phases a `--stats` run prints are exactly the spans a
/// trace viewer wants; recording them globally keeps every exit path covered
/// by one writer.
static TRACING: AtomicBool = AtomicBool::new(false);
static TRACE: std::sync::Mutex<Vec<PhaseSample>> = std::sync::Mutex::new(Vec::new());

pub fn enable_trace() {
    TRACING.store(true, Ordering::Relaxed);
}

fn trace_record(sample: PhaseSample) {
    TRACE.lock().unwrap_or_else(|p| p.into_inner()).push(sample);
}

/// Write Chrome Trace Event JSON, as consumed by Chrome, Perfetto, speedscope,
/// and lld-compatible `--time-trace` tooling.
pub fn write_time_trace(path: &std::path::Path, granularity_us: u64) -> Result<()> {
    use std::io::Write as _;
    let samples = std::mem::take(&mut *TRACE.lock().unwrap_or_else(|p| p.into_inner()));
    let pid = std::process::id();
    let epoch_us = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0);
    let mut out = std::io::BufWriter::new(
        std::fs::File::create(path)
            .with_context(|| format!("cannot write --time-trace {}", path.display()))?,
    );
    write!(out, "{{\"traceEvents\":[")?;
    let mut first = true;
    let event = |out: &mut std::io::BufWriter<std::fs::File>,
                 first: &mut bool,
                 body: std::fmt::Arguments|
     -> Result<()> {
        if !*first {
            write!(out, ",")?;
        }
        *first = false;
        write!(out, "{body}")?;
        Ok(())
    };
    let total_us = samples.last().map_or(0, |s| s.total_wall_ns / 1000);
    event(
        &mut out,
        &mut first,
        format_args!(
            "{{\"pid\":{pid},\"tid\":{pid},\"ph\":\"X\",\"ts\":0,\"dur\":{total_us},\"name\":\"link\"}}"
        ),
    )?;
    for s in &samples {
        let dur_us = s.wall_ns / 1000;
        if dur_us < granularity_us {
            continue;
        }
        let ts_us = (s.total_wall_ns.saturating_sub(s.wall_ns)) / 1000;
        event(
            &mut out,
            &mut first,
            format_args!(
                "{{\"pid\":{pid},\"tid\":{pid},\"ph\":\"X\",\"ts\":{ts_us},\"dur\":{dur_us},\"name\":\"{}\",\"args\":{{\"cpu ms\":{:.3},\"minor faults\":{},\"arena MB\":{:.1}}}}}",
                json_escape(&s.name),
                s.cpu_ns as f64 / 1e6,
                s.minor_faults,
                s.arena_bytes as f64 / 1e6,
            ),
        )?;
    }
    for (name, value) in [("process_name", "bald"), ("thread_name", "bald")] {
        event(
            &mut out,
            &mut first,
            format_args!(
                "{{\"cat\":\"\",\"pid\":{pid},\"tid\":{pid},\"ts\":0,\"ph\":\"M\",\"name\":\"{name}\",\"args\":{{\"name\":\"{value}\"}}}}"
            ),
        )?;
    }
    writeln!(out, "],\"beginningOfTime\":{epoch_us}}}")?;
    out.flush()?;
    Ok(())
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn wall_duration_ns(duration: Duration) -> u64 {
    duration.as_nanos().min(u64::MAX as u128) as u64
}
