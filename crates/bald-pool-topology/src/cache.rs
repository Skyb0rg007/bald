//! Optional shared cache capacity; unknown topology keeps existing policies.

/// A unified last-level cache covering the inherited CPU mask, or the
/// current mask when Bald has not changed placement. Multiple cache domains,
/// missing metadata, and unsupported hosts return `None`. This only reads
/// topology; it never changes affinity or placement.
pub fn shared_last_level_bytes() -> Option<usize> {
    #[cfg(target_os = "linux")]
    {
        let cpus = match crate::inherited_cpus() {
            Some(cpus) => cpus.to_vec(),
            None => {
                let mask = crate::CpuMask::current()?;
                (0..libc::CPU_SETSIZE as usize).filter(|&cpu| mask.contains(cpu)).collect()
            }
        };
        let first = cpus.first()?;
        read_shared_cache(&std::path::PathBuf::from(format!("/sys/devices/system/cpu/cpu{first}/cache")), &cpus)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Whether `bytes` exceeds the unified last-level cache of every CPU in the
/// inherited (or current) mask, across cache domains; `false` when none is
/// known. It stops at the first CPU whose cache is large enough.
pub fn exceeds_every_last_level(bytes: usize) -> bool {
    #[cfg(target_os = "linux")]
    {
        let cpus = match crate::inherited_cpus() {
            Some(cpus) => cpus.to_vec(),
            None => match crate::CpuMask::current() {
                Some(mask) => (0..libc::CPU_SETSIZE as usize).filter(|&cpu| mask.contains(cpu)).collect(),
                None => return false,
            },
        };
        let root = std::path::Path::new("/sys/devices/system/cpu");
        let mut known = false;
        for cpu in cpus {
            if let Some(cache) = last_level_bytes(&root.join(format!("cpu{cpu}/cache"))) {
                if bytes <= cache {
                    return false;
                }
                known = true;
            }
        }
        known
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = bytes;
        false
    }
}

/// The highest-level unified cache's size under one CPU's `cache` directory.
#[cfg(target_os = "linux")]
fn last_level_bytes(root: &std::path::Path) -> Option<usize> {
    let mut best: Option<(u32, usize)> = None;
    for entry in std::fs::read_dir(root).ok()? {
        let path = entry.ok()?.path();
        if !path.file_name()?.to_str()?.starts_with("index")
            || std::fs::read_to_string(path.join("type")).ok()?.trim() != "Unified"
        {
            continue;
        }
        let level: u32 = std::fs::read_to_string(path.join("level")).ok()?.trim().parse().ok()?;
        let bytes = size_bytes(&std::fs::read_to_string(path.join("size")).ok()?)?;
        if level >= 3 && best.is_none_or(|(prior, _)| level > prior) {
            best = Some((level, bytes));
        }
    }
    best.map(|(_, bytes)| bytes)
}

#[cfg(target_os = "linux")]
fn size_bytes(text: &str) -> Option<usize> {
    let text = text.trim();
    let (number, scale) = [('K', 1usize << 10), ('M', 1 << 20), ('G', 1 << 30)]
        .into_iter()
        .find_map(|(suffix, scale)| text.strip_suffix(suffix).map(|number| (number, scale)))
        .unwrap_or((text, 1));
    let bytes = number.trim().parse::<usize>().ok()?.checked_mul(scale)?;
    (bytes != 0).then_some(bytes)
}

#[cfg(target_os = "linux")]
fn read_shared_cache(root: &std::path::Path, cpus: &[usize]) -> Option<usize> {
    let mut best: Option<(u32, usize, crate::CpuMask)> = None;
    for entry in std::fs::read_dir(root).ok()? {
        let path = entry.ok()?.path();
        if !path.file_name()?.to_str()?.starts_with("index") {
            continue;
        }
        let level = std::fs::read_to_string(path.join("level")).ok()?.trim().parse().ok()?;
        if level < 3 || std::fs::read_to_string(path.join("type")).ok()?.trim() != "Unified" {
            continue;
        }
        let bytes = size_bytes(&std::fs::read_to_string(path.join("size")).ok()?)?;
        let shared = crate::parse_cpu_list(&std::fs::read_to_string(path.join("shared_cpu_list")).ok()?)?;
        if best.as_ref().is_some_and(|&(prior, ..)| prior == level) {
            return None;
        }
        if best.as_ref().is_none_or(|&(prior, ..)| level > prior) {
            best = Some((level, bytes, shared));
        }
    }
    let (_, bytes, shared) = best?;
    (!cpus.is_empty() && cpus.iter().all(|&cpu| shared.contains(cpu))).then_some(bytes)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::{last_level_bytes, read_shared_cache, size_bytes};

    #[test]
    fn cache_units_and_unknown_or_overflowing_sizes() {
        assert_eq!(size_bytes("16384K\n"), Some(16 << 20));
        assert_eq!(size_bytes("32M"), Some(32 << 20));
        assert_eq!(size_bytes("1G"), Some(1 << 30));
        for unknown in ["0", "0K", "", "16KiB", "unknown", "18446744073709551615G"] {
            assert_eq!(size_bytes(unknown), None);
        }
    }

    #[test]
    fn only_a_known_last_level_shared_by_every_inherited_cpu_qualifies() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        std::fs::write(root.join("uevent"), "").unwrap();
        let cache = root.join("index3");
        std::fs::create_dir(&cache).unwrap();
        for (name, value) in [("level", "3"), ("type", "Unified"), ("size", "16384K"), ("shared_cpu_list", "0-7")] {
            std::fs::write(cache.join(name), value).unwrap();
        }
        assert_eq!(read_shared_cache(root, &[0, 3, 7]), Some(16 << 20));
        assert_eq!(read_shared_cache(root, &[0, 8]), None);
        assert_eq!(read_shared_cache(root, &[]), None);
        std::fs::write(cache.join("shared_cpu_list"), "0-3").unwrap();
        assert_eq!(read_shared_cache(root, &[0, 7]), None);
        std::fs::write(cache.join("size"), "unknown").unwrap();
        assert_eq!(read_shared_cache(root, &[0, 3]), None);
        std::fs::remove_file(cache.join("size")).unwrap();
        assert_eq!(read_shared_cache(root, &[0, 3]), None);
    }

    #[test]
    fn one_cpus_last_level_is_its_highest_unified_cache() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        for (index, level, kind, size) in
            [("index0", "1", "Data", "32K"), ("index2", "2", "Unified", "1024K"), ("index3", "3", "Unified", "32768K")]
        {
            let cache = root.join(index);
            std::fs::create_dir(&cache).unwrap();
            for (name, value) in [("level", level), ("type", kind), ("size", size)] {
                std::fs::write(cache.join(name), value).unwrap();
            }
        }
        assert_eq!(last_level_bytes(root), Some(32 << 20));
        std::fs::remove_dir_all(root.join("index3")).unwrap();
        // Without a level-3 cache there is no last-level size to compare.
        assert_eq!(last_level_bytes(root), None);
    }
}
