use anyhow::{Context, Result};
use bald_input_storage::par_collect_ok;
#[cfg(test)]
use bald_pe_driver_extract::ArchiveNames;
use bald_pe_driver_extract::ParsedCoff;
use rayon::prelude::*;

use bald_pe_driver_relink::relink;
/// Resolve the filename syntax used by `/DEFAULTLIB:` and `/NODEFAULTLIB:`.
/// MSVC appends `.lib` when the directive has no extension. Bald's PE path is
/// normally driven by MinGW-style GNU arguments, so retain its established
/// `lib<name>.a` fallback after the Windows spelling misses.
pub fn find_pe_default_library(
    name: &[u8],
    dirs: &[std::path::PathBuf],
    recorder: bald_input_cache_state::CacheRecorder<'_>,
) -> Result<std::path::PathBuf> {
    let name = std::str::from_utf8(name).context("/DEFAULTLIB name is not valid UTF-8")?;
    if name.is_empty() {
        anyhow::bail!("/DEFAULTLIB has an empty library name");
    }
    let filename = if name.contains('.') {
        name.to_string()
    } else {
        format!("{name}.lib")
    };
    let path = std::path::PathBuf::from(&filename);
    if path.is_absolute() {
        return Ok(path);
    }
    for dir in dirs {
        let candidate = dir.join(&path);
        if relink::exists(recorder, &candidate) {
            return Ok(candidate);
        }
    }
    if relink::exists(recorder, &path) {
        return Ok(path);
    }

    if !filename.contains(['/', '\\']) {
        let stem = std::path::Path::new(&filename)
            .file_stem()
            .and_then(std::ffi::OsStr::to_str)
            .unwrap_or(&filename);
        let mingw = format!("lib{stem}.a");
        for dir in dirs {
            let candidate = dir.join(&mingw);
            if relink::exists(recorder, &candidate) {
                return Ok(candidate);
            }
        }
        if relink::exists(recorder, std::path::Path::new(&mingw)) {
            return Ok(std::path::PathBuf::from(mingw));
        }
    }
    // Preserve the Windows spelling in the eventual diagnostic.
    Ok(path)
}

/// Stage each path once while preserving every command-line occurrence. Input
/// storage is immutable for a link, so repeated objects can safely share bytes
/// without sharing mutable parser state or changing duplicate-symbol handling.
pub fn load_unique_inputs<'a>(
    paths: &[std::path::PathBuf],
    load: impl Fn(&std::path::Path) -> Result<&'a [u8]> + Sync,
) -> Result<Vec<&'a [u8]>> {
    let mut unique = Vec::new();
    let mut seen = rustc_hash::FxHashMap::default();
    let slots: Vec<_> = paths
        .iter()
        .map(|path| {
            *seen.entry(path).or_insert_with(|| {
                let index = unique.len();
                unique.push(path);
                index
            })
        })
        .collect();
    let loaded = par_collect_ok(unique.par_iter().map(|path| load(path)))?;
    Ok(slots.into_iter().map(|index| loaded[index]).collect())
}

#[cfg(test)]
mod input_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn archive_names_preserve_borrows_and_owned_names_across_growth() {
        let mut names = ArchiveNames::default();
        let borrowed = b"borrowed";
        let id = names.intern_borrowed(borrowed);
        assert_eq!(names.intern(borrowed), id);
        assert_eq!(names.intern_owned(borrowed.to_vec()), id);
        for i in 0..1024 {
            let name = format!("symbol_{i}").into_bytes();
            let id = names.intern_owned(name.clone());
            assert_eq!(names.lookup(&name), Some(id));
            assert_eq!(names.intern(&name), id);
        }
        let entry = names.ids.iter().find(|entry| entry.id == id).unwrap();
        assert!(matches!(entry.name, std::borrow::Cow::Borrowed(_)));
        assert_eq!(entry.name.as_ptr(), borrowed.as_ptr());
        assert_eq!(names.ids.len(), 1025);
    }

    #[test]
    fn repeated_paths_share_one_read_but_retain_all_occurrences() {
        let paths: Vec<_> = ["a.lib", "b.obj", "a.lib", "b.obj", "a.lib"]
            .into_iter()
            .map(std::path::PathBuf::from)
            .collect();
        let calls = [AtomicUsize::new(0), AtomicUsize::new(0)];
        let loaded = load_unique_inputs(&paths, |path| {
            let index = usize::from(path == std::path::Path::new("b.obj"));
            assert_eq!(calls[index].fetch_add(1, Ordering::Relaxed), 0);
            Ok(if index == 0 { b"archive" } else { b"object" })
        })
        .unwrap();
        assert_eq!(
            loaded,
            [
                b"archive".as_slice(),
                b"object",
                b"archive",
                b"object",
                b"archive"
            ]
        );
        assert!(calls.iter().all(|calls| calls.load(Ordering::Relaxed) == 1));
        assert!(load_unique_inputs(&paths, |_| anyhow::bail!("read failed")).is_err());
    }
}

pub fn pe_library_key(path: &std::path::Path) -> String {
    std::fs::canonicalize(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .to_ascii_lowercase()
}

// Input paths and search directories are fixed for a link. Cache filesystem
// identity across extraction restarts, while evaluating directive order afresh.
#[derive(Default)]
pub struct DefaultLibraryCache {
    pub loaded: rustc_hash::FxHashSet<String>,
    pub loaded_names: rustc_hash::FxHashSet<Vec<u8>>,
    pub resolved: rustc_hash::FxHashMap<Vec<u8>, (std::path::PathBuf, String)>,
}
impl DefaultLibraryCache {
    pub fn mark_loaded(&mut self, path: &std::path::Path) {
        self.loaded.insert(pe_library_key(path));
        if let Some(name) = path.file_name().and_then(|name| name.to_str()) {
            self.loaded_names
                .insert(name.to_ascii_lowercase().into_bytes());
        }
    }
    pub fn resolve(
        &mut self,
        name: &[u8],
        dirs: &[std::path::PathBuf],
        recorder: bald_input_cache_state::CacheRecorder<'_>,
    ) -> Result<&(std::path::PathBuf, String)> {
        if !self.resolved.contains_key(name) {
            let path = find_pe_default_library(name, dirs, recorder)?;
            let key = pe_library_key(&path);
            self.resolved.insert(name.to_vec(), (path, key));
        }
        Ok(&self.resolved[name])
    }
}

/// Return the next new default library requested by the live objects. This is
/// deliberately a stream evaluation rather than a set reduction: LLD/link.exe
/// load `foo` for `/DEFAULTLIB:foo /NODEFAULTLIB:foo`, but suppress it when the
/// two directives appear in the opposite order.
pub fn next_pe_default_library(
    objects: &[ParsedCoff<'_>],
    cache: &mut DefaultLibraryCache,
    dirs: &[std::path::PathBuf],
    suppress_all: bool,
    recorder: bald_input_cache_state::CacheRecorder<'_>,
) -> Result<Option<(std::path::PathBuf, String)>> {
    let mut visited_names: rustc_hash::FxHashSet<Vec<u8>> = Default::default();
    let mut suppressed: rustc_hash::FxHashSet<String> = Default::default();
    for object in objects {
        for (option, value) in object.directives() {
            if option.eq_ignore_ascii_case(b"nodefaultlib")
                || option.eq_ignore_ascii_case(b"disallowlib")
            {
                let Some(name) = value.filter(|name| !name.is_empty()) else {
                    anyhow::bail!(
                        "{}: /NODEFAULTLIB is not allowed without a library name in .drectve",
                        object.name
                    );
                };
                suppressed.insert(cache.resolve(name, dirs, recorder)?.1.clone());
                continue;
            }
            if !option.eq_ignore_ascii_case(b"defaultlib") {
                continue;
            }
            let Some(name) = value.filter(|name| !name.is_empty()) else {
                anyhow::bail!("{}: /DEFAULTLIB has an empty library name", object.name);
            };
            let folded = name.iter().map(u8::to_ascii_lowercase).collect::<Vec<_>>();
            if suppress_all || !visited_names.insert(folded) {
                continue;
            }
            // A bare /DEFAULTLIB names an already supplied archive by its
            // filename, even when that archive lives outside every /LIBPATH.
            // Keep explicit path requests distinct.
            if !name.contains(&b'/') && !name.contains(&b'\\') {
                let mut filename = name.to_ascii_lowercase();
                if !filename.contains(&b'.') {
                    filename.extend_from_slice(b".lib");
                }
                if cache.loaded_names.contains(&filename) {
                    continue;
                }
            }
            let (path, key) = cache.resolve(name, dirs, recorder)?.clone();
            if suppressed.contains(&key) || cache.loaded.contains(&key) {
                continue;
            }
            if !path.exists() {
                anyhow::bail!(
                    "{}: cannot find default library `{}`",
                    object.name,
                    String::from_utf8_lossy(name)
                );
            }
            return Ok(Some((path, object.name.clone())));
        }
    }
    Ok(None)
}
