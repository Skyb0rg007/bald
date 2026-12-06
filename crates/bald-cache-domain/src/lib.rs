//! Last-level-cache domains: which CPUs share an L3 cache, and how large it is.

/// The CPUs of `current` behind its largest last-level cache (then the one
/// with the most of them, then the first), when `current` spans several such
/// caches and that one holds at least half of its CPUs: a host with many small
/// domains keeps them all. `l3` gives a CPU's cache domain and its size.
pub fn largest(current: &[usize], mut l3: impl FnMut(usize) -> Option<(Vec<usize>, u64)>) -> Option<Vec<usize>> {
    let mut seen: Vec<usize> = Vec::new();
    let mut best: Option<(u64, Vec<usize>)> = None;
    let mut domains = 0;
    for &cpu in current {
        if seen.contains(&cpu) {
            continue;
        }
        let (shared, size) = l3(cpu)?;
        let domain: Vec<usize> = current.iter().copied().filter(|member| shared.contains(member)).collect();
        if !domain.contains(&cpu) {
            return None;
        }
        seen.extend(&domain);
        domains += 1;
        if best.as_ref().is_none_or(|(best_size, best_cpus)| (size, domain.len()) > (*best_size, best_cpus.len())) {
            best = Some((size, domain));
        }
    }
    let (_, domain) = best?;
    (domains > 1 && 2 * domain.len() >= current.len()).then_some(domain)
}

/// `cpu`'s level-3 cache domain and its size in KiB, from sysfs.
pub fn l3(cpu: usize) -> Option<(Vec<usize>, u64)> {
    let read =
        |file: &str| std::fs::read_to_string(format!("/sys/devices/system/cpu/cpu{cpu}/cache/index3/{file}")).ok();
    if read("level")?.trim() != "3" {
        return None;
    }
    let kib = read("size")?.trim().strip_suffix('K')?.parse().ok()?;
    Some((cpu_list(&read("shared_cpu_list")?)?, kib))
}

/// Whether at most `others` tasks besides this one are runnable host-wide,
/// from `/proc/loadavg`'s running count. Unknown counts as busy.
pub fn quiet(others: usize) -> bool {
    let Ok(text) = std::fs::read_to_string("/proc/loadavg") else { return false };
    let running = text.split_whitespace().nth(3).and_then(|field| field.split_once('/')?.0.parse::<usize>().ok());
    running.is_some_and(|running| running <= others + 1)
}

/// A kernel CPU list such as `0-7,16-23`.
pub fn cpu_list(text: &str) -> Option<Vec<usize>> {
    let mut cpus = Vec::new();
    for part in text.trim().split(',').filter(|part| !part.is_empty()) {
        let (first, last) = part.split_once('-').unwrap_or((part, part));
        let (first, last): (usize, usize) = (first.trim().parse().ok()?, last.trim().parse().ok()?);
        if last < first || last - first > 1 << 16 {
            return None;
        }
        cpus.extend(first..=last);
    }
    (!cpus.is_empty()).then_some(cpus)
}

#[cfg(test)]
mod tests {
    use super::{cpu_list, largest};

    #[test]
    fn output_writes_on_the_largest_cache_domain_holding_half_the_cpus() {
        let list = |text: &str| cpu_list(text).unwrap();
        // A 7950X3D: a 96 MB domain and a 32 MB one, each with SMT siblings.
        let x3d =
            |cpu: usize| Some(if cpu % 16 < 8 { (list("0-7,16-23"), 98_304) } else { (list("8-15,24-31"), 32_768) });
        assert_eq!(largest(&list("0-31"), x3d), Some(list("0-7,16-23")));
        // Equal caches: the domain with more allowed CPUs, then the first.
        let even = |cpu: usize| Some(if cpu < 8 { (list("0-7"), 32_768) } else { (list("8-15"), 32_768) });
        assert_eq!(largest(&list("2-15"), even), Some(list("8-15")));
        assert_eq!(largest(&list("0-15"), even), Some(list("0-7")));
        // One domain, a domain under half of the CPUs, or unknown caches: none.
        assert_eq!(largest(&list("0-7"), even), None);
        let big_first = |cpu: usize| Some(if cpu < 8 { (list("0-7"), 98_304) } else { (list("8-15"), 32_768) });
        assert_eq!(largest(&list("0-1,8-15"), big_first), None);
        assert_eq!(largest(&list("0-31"), |_| None), None);
    }
}
