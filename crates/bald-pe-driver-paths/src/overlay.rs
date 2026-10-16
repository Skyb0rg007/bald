//! lld-link's overlay-aware findFile, shared by explicit and default libraries.
use anyhow::{Context, Result};
use bald_input_cache_state::CacheRecorder;
use bald_vfs_overlay::Overlay;
use std::path::{Path, PathBuf};

pub fn read(
    context: &bald_input_load::InputContext<'_>,
    path: Option<&Path>,
) -> Result<Option<Overlay>> {
    path.map(|path| {
        let bytes = bald_input_load::mmap_input(context, path)?;
        Overlay::parse(
            std::str::from_utf8(bytes).context("VFS overlay is not UTF-8")?,
            path,
        )
        .with_context(|| format!("reading VFS overlay {}", path.display()))
    })
    .transpose()
}

pub fn find_file(
    path: &Path,
    dirs: &[PathBuf],
    overlay: &Overlay,
    recorder: CacheRecorder<'_>,
) -> PathBuf {
    let resolve =
        |path: &Path| overlay.resolve(path, |path| bald_input_probe::exists(recorder, path));
    if path.is_absolute() {
        return resolve(path);
    }
    let has_extension = path.to_string_lossy().contains('.');
    for directory in std::iter::once(Path::new("")).chain(dirs.iter().map(PathBuf::as_path)) {
        let candidate = directory.join(path);
        let candidate = resolve(&candidate);
        if bald_input_probe::exists(recorder, &candidate) {
            return candidate;
        }
        if !has_extension {
            let mut with_extension = candidate.into_os_string();
            with_extension.push(".obj");
            let candidate = resolve(Path::new(&with_extension));
            if bald_input_probe::exists(recorder, &candidate) {
                return candidate;
            }
        }
    }
    path.to_path_buf()
}
