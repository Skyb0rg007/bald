use std::path::PathBuf;

/// Earlier paths are redundant exactly when their distinct non-base prefix
/// already begins the script's own distinct non-base paths. These cold lists
/// are usually short, often repetitions of one path; no allocation is needed.
pub(super) fn redundant(base: &[PathBuf], earlier: &[(usize, PathBuf)], own: &[PathBuf]) -> bool {
    let mut own_order = own
        .iter()
        .enumerate()
        .filter(|(index, dir)| !base.contains(dir) && !own[..*index].contains(dir))
        .map(|(_, dir)| dir);
    earlier.iter().enumerate().all(|(index, (_, dir))| {
        base.contains(dir)
            || earlier[..index].iter().any(|(_, previous)| previous == dir)
            || own_order.next() == Some(dir)
    })
}
