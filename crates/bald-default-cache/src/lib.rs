//! Where a link keeps its relink cache when nothing names one: a directory
//! of its own beside the output or outside Cargo's disposable unit out directory.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

/// Whether a relink cache may live at `path`. A device or FIFO
/// (`BALD_CACHE=/dev/null`, `mkfifo out.bald-cache`) holds none: reading a
/// FIFO waits for a writer that never comes, and the rename that stores a
/// cache would replace the node itself.
pub fn holds_cache(path: &Path) -> bool {
    std::fs::metadata(path).ok().is_none_or(|metadata| metadata.is_file() || metadata.is_dir())
}

/// What the directory of an output's default relink cache adds to the
/// output's name.
pub const CACHE_DIRECTORY_SUFFIX: &str = ".bald-cache.d";

/// Cargo's layout is `build/<package>/<16-hex-unit>/out/<artifact>`.
/// Recent Cargo versions remove the entire out directory on every build.
fn cargo_unit(path: &Path) -> bool {
    path.file_name().is_some_and(|name| {
        let bytes = name.as_encoded_bytes();
        bytes.len() == 16 && bytes.iter().all(u8::is_ascii_hexdigit)
    }) && path.parent().and_then(Path::parent).and_then(Path::file_name) == Some(OsStr::new("build"))
}

/// The relink cache of `output` when nothing names one:
/// `<output>.bald-cache.d/<name>.bald-cache`, unless a device or FIFO sits
/// at either name. In a Cargo unit the directory lives one level above `out/`.
/// The cache and the side files named after it (a dozen
/// of them, each written to a temporary and renamed) have a directory of
/// their own: in the output's, a parallel build's links queued on its lock
/// (Firedancer's 497 links at -j96 took 1.29 s instead of 0.92).
pub fn default_cache_path(output: &Path) -> Option<PathBuf> {
    let name = output.file_name()?;
    let parent = output.parent()?;
    let unit = parent.parent().filter(|unit| parent.file_name() == Some(OsStr::new("out")) && cargo_unit(unit));
    let mut directory = unit.map_or_else(|| output.as_os_str().to_owned(), |unit| unit.join(name).into_os_string());
    directory.push(CACHE_DIRECTORY_SUFFIX);
    let directory = PathBuf::from(directory);
    let mut file = name.to_owned();
    file.push(".bald-cache");
    let path = directory.join(file);
    let holds_directory = std::fs::metadata(&directory).ok().is_none_or(|metadata| metadata.is_dir());
    (holds_directory && holds_cache(&path)).then_some(path)
}

/// Make the directory of `cache`, a [`default_cache_path`], if it is
/// missing. Its first link also removes what an older bald kept beside the
/// output (`<output>.bald-cache` and the side files named after it), which
/// no link reads any more. Another cache is left alone. Best effort.
pub fn prepare_cache_directory(cache: &Path) {
    let Some(directory) = cache.parent() else {
        return;
    };
    let Some(output) =
        directory.file_name().and_then(OsStr::to_str).and_then(|name| name.strip_suffix(CACHE_DIRECTORY_SUFFIX))
    else {
        return;
    };
    // Looked up first: making a directory locks its parent, and the links
    // of a parallel build share that.
    if std::fs::symlink_metadata(directory).is_ok() || std::fs::create_dir(directory).is_err() {
        return;
    }
    let parent = directory.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or(Path::new("."));
    // The old caches of Cargo's unit outputs lived inside out/. Files at
    // the unit root are not ours to migrate.
    if cargo_unit(parent) {
        return;
    }
    let earlier = format!("{output}.bald-cache");
    if !std::fs::symlink_metadata(parent.join(&earlier)).is_ok_and(|metadata| metadata.is_file()) {
        return;
    }
    let Ok(entries) = std::fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        // A WebAssembly link's recording lock stays: another link may hold it.
        let side = name.strip_prefix(&earlier).is_some_and(|rest| rest.is_empty() || rest.starts_with('.'));
        if !side || name.ends_with(".lock") || name == directory.file_name().and_then(OsStr::to_str).unwrap_or_default()
        {
            continue;
        }
        let path = entry.path();
        let _ = if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            std::fs::remove_dir_all(path)
        } else {
            std::fs::remove_file(path)
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cargo_cache_survives_recreating_the_unit_output_directory() {
        let root = tempfile_directory("bald-cargo-unit");
        let unit = root.join("target/custom/build/demo/0123456789abcdef");
        let out = unit.join("out");
        std::fs::create_dir_all(&out).unwrap();
        let cache = default_cache_path(&out.join("demo")).unwrap();
        assert_eq!(cache, unit.join("demo.bald-cache.d/demo.bald-cache"));
        let unrelated = unit.join("demo.bald-cache");
        std::fs::write(&unrelated, b"unrelated").unwrap();
        prepare_cache_directory(&cache);
        std::fs::write(&cache, b"state").unwrap();
        std::fs::remove_dir_all(&out).unwrap();
        std::fs::create_dir(&out).unwrap();
        assert_eq!(std::fs::read(default_cache_path(&out.join("demo")).unwrap()).unwrap(), b"state");
        assert!(unrelated.is_file());
        for path in ["build/demo/short/out/demo", "tmp/demo/0123456789abcdef/out/demo"] {
            let output = root.join(path);
            assert_eq!(
                default_cache_path(&output).unwrap(),
                output.parent().unwrap().join("demo.bald-cache.d/demo.bald-cache")
            );
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_device_or_fifo_beside_the_output_disables_the_default_cache() {
        let directory = std::env::temp_dir().join(format!("bald-default-cache-fifo-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let output = directory.join("out");
        assert_eq!(default_cache_path(&output), Some(directory.join("out.bald-cache.d/out.bald-cache")));
        let made = std::process::Command::new("mkfifo")
            .arg(directory.join("out.bald-cache.d"))
            .status()
            .is_ok_and(|status| status.success());
        if made {
            assert_eq!(default_cache_path(&output), None);
        }
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn the_first_link_with_a_cache_directory_removes_the_earlier_layouts_files() {
        let directory = tempfile_directory("bald-default-cache-directory");
        let at = |name: &str| directory.join(name);
        for name in [
            "out",
            "out.bald-cache",
            "out.bald-cache.elf-churn",
            "out.bald-cache.lock",
            "other.bald-cache",
            "out.bald-cachex",
        ] {
            std::fs::write(at(name), b"x").unwrap();
        }
        std::fs::create_dir(at("out.bald-cache.thinlto")).unwrap();
        let cache = default_cache_path(&at("out")).unwrap();
        prepare_cache_directory(&cache);
        assert!(at("out.bald-cache.d").is_dir());
        for (name, kept) in [
            ("out", true),
            ("out.bald-cache", false),
            ("out.bald-cache.elf-churn", false),
            ("out.bald-cache.thinlto", false),
            ("out.bald-cache.lock", true),
            ("other.bald-cache", true),
            ("out.bald-cachex", true),
        ] {
            assert_eq!(at(name).exists(), kept, "{name}");
        }
        // A directory already made is left as it is.
        std::fs::write(cache.with_extension("bald-cache.elf-churn"), b"x").unwrap();
        prepare_cache_directory(&cache);
        assert!(cache.with_extension("bald-cache.elf-churn").exists());
        std::fs::remove_dir_all(&directory).unwrap();
    }

    fn tempfile_directory(name: &str) -> PathBuf {
        let directory = std::env::temp_dir().join(format!("{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        directory
    }
}
