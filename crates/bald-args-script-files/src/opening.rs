//! Remap resolved script paths once, at the parser's file-open boundary.
use anyhow::Result;
use std::path::{Path, PathBuf};
pub type Remap<'a> = Option<&'a (dyn Fn(&Path, usize) -> Option<PathBuf> + Send + Sync)>;

pub fn mapped_name(root: Option<&Path>, found: &str, remap: Remap<'_>) -> Result<Option<String>> {
    let mapped = remap
        .filter(|_| bald_chroot::resolve(root, Path::new(found)).exists())
        .and_then(|remap| remap(Path::new(found), usize::MAX));
    mapped
        .map(|path| {
            path.into_os_string()
                .into_string()
                .map_err(|_| anyhow::anyhow!("remapped linker script filename is not UTF-8"))
        })
        .transpose()
}
