//! Host topology discovery and performance-core placement.

/// Performance cores, on a CPU whose cores are not all the same speed.
#[cfg(target_os = "macos")]
pub fn performance_cores() -> Option<usize> {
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

#[cfg(target_os = "linux")]
pub fn performance_cores() -> Option<usize> {
    Some((performance_cpu_list()?.len() / logical_per_core()).max(1))
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn performance_cores() -> Option<usize> {
    None
}

/// Confine this process and subsequently spawned workers to performance cores.
#[cfg(target_os = "linux")]
pub fn pin_to_performance_cores() {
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
        if n == 0 || libc::CPU_EQUAL(&cur, &want) {
            return;
        }
        let _ = libc::sched_setaffinity(0, size_of::<libc::cpu_set_t>(), &want);
    }
}

#[cfg(not(target_os = "linux"))]
pub fn pin_to_performance_cores() {}

/// Logical CPUs per physical core, or one when topology is unavailable.
pub fn logical_per_core() -> usize {
    let Ok(s) =
        std::fs::read_to_string("/sys/devices/system/cpu/cpu0/topology/thread_siblings_list")
    else {
        return 1;
    };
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

/// Cheap host facts used by opt-in workload-routing experiments.
pub fn topology() -> (usize, Option<usize>) {
    (logical_per_core(), performance_cores())
}

pub fn topology_worker_capacity(
    available: usize,
    performance: Option<usize>,
    siblings: usize,
) -> usize {
    performance
        .map(|cores| cores.saturating_mul(siblings).min(available))
        .unwrap_or(available)
}

pub fn automatic_worker_capacity() -> usize {
    let available = std::thread::available_parallelism().map_or(1, |n| n.get());
    #[cfg(target_os = "linux")]
    let siblings = logical_per_core();
    #[cfg(not(target_os = "linux"))]
    let siblings = 1;
    topology_worker_capacity(available, performance_cores(), siblings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heterogeneous_capacity_excludes_efficiency_cores() {
        assert_eq!(topology_worker_capacity(10, Some(4), 1), 4);
        assert_eq!(topology_worker_capacity(32, Some(8), 2), 16);
        assert_eq!(topology_worker_capacity(48, None, 2), 48);
    }
}
