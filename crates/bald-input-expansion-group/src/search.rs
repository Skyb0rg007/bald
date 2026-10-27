use std::path::PathBuf;

/// Earlier paths are redundant exactly when their distinct non-base prefix
/// already begins the script's own distinct non-base paths. Compare native
/// spellings: `a/.` and `a` can produce different exact file-selector names.
/// These cold lists are short; the proof allocates nothing.
pub(super) fn redundant(base: &[PathBuf], earlier: &[(usize, PathBuf)], own: &[PathBuf]) -> bool {
    let mut own_order = own
        .iter()
        .enumerate()
        .filter(|(index, dir)| {
            !base.iter().any(|base| base.as_os_str() == dir.as_os_str())
                && !own[..*index]
                    .iter()
                    .any(|own| own.as_os_str() == dir.as_os_str())
        })
        .map(|(_, dir)| dir);
    earlier.iter().enumerate().all(|(index, (_, dir))| {
        base.iter().any(|base| base.as_os_str() == dir.as_os_str())
            || earlier[..index]
                .iter()
                .any(|(_, previous)| previous.as_os_str() == dir.as_os_str())
            || own_order
                .next()
                .is_some_and(|own| own.as_os_str() == dir.as_os_str())
    })
}
