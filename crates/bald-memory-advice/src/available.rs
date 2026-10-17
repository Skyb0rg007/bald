use std::path::{Path, PathBuf};

/// A conservative snapshot including every visible cgroup-v2 limit. Only
/// clean file cache is reclaimable here; tmpfs and dirty pages are excluded.
pub(super) fn memory() -> Option<u64> {
    let info = std::fs::read_to_string("/proc/meminfo").ok()?;
    let available = info.lines().find_map(|line| {
        let rest = line.strip_prefix("MemAvailable:")?;
        rest.split_whitespace()
            .next()?
            .parse::<u64>()
            .ok()?
            .checked_mul(1024)
    })?;
    let membership = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    let current = Path::new(
        membership
            .lines()
            .find_map(|line| line.strip_prefix("0::"))?,
    );
    let mounts = std::fs::read_to_string("/proc/self/mountinfo").ok()?;
    mounts.lines().find_map(|line| {
        let (fields, _) = line.split_once(" - cgroup2 ")?;
        let fields: Vec<_> = fields.split_whitespace().collect();
        let root = unescape(fields.get(3)?);
        let mount = unescape(fields.get(4)?);
        let current = mount.join(current.strip_prefix(&root).ok()?);
        current
            .is_dir()
            .then(|| limited(&mount, &current, available))?
    })
}

fn unescape(path: &str) -> PathBuf {
    PathBuf::from(
        path.replace("\\040", " ")
            .replace("\\011", "\t")
            .replace("\\012", "\n")
            .replace("\\134", "\\"),
    )
}

fn limited(root: &Path, current: &Path, mut available: u64) -> Option<u64> {
    if !current.starts_with(root) {
        return None;
    }
    for path in current
        .ancestors()
        .take_while(|path| path.starts_with(root))
    {
        let max = match std::fs::read_to_string(path.join("memory.max")) {
            Ok(max) => max,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return None,
        };
        if max.trim() == "max" {
            continue;
        }
        let max = max.trim().parse::<u64>().ok()?;
        let used = std::fs::read_to_string(path.join("memory.current")).ok()?;
        let used = used.trim().parse::<u64>().ok()?;
        let stat = std::fs::read_to_string(path.join("memory.stat")).ok()?;
        let value = |key: &str| {
            stat.lines().find_map(|line| {
                let (name, value) = line.split_once(' ')?;
                (name == key).then(|| value.trim().parse::<u64>().ok())?
            })
        };
        let reclaimable = value("file")?
            .saturating_sub(value("shmem")?)
            .saturating_sub(value("file_dirty")?)
            .saturating_sub(value("file_writeback")?);
        available = available.min(
            max.saturating_sub(used.saturating_sub(reclaimable))
                .min(max),
        );
    }
    Some(available)
}

#[cfg(test)]
#[path = "../tests/support/available.rs"]
mod tests;
