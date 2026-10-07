//! `-l` library search over `-L` directories.
//!
//! Large links name hundreds of libraries and hundreds of search directories;
//! probing every `lib<name>.so`/`lib<name>.a` candidate with `stat` made the
//! search a serial quadratic prefix of the link. A directory probed often
//! enough is listed once instead. A name absent from a listing cannot be
//! opened there, so only listed candidates are confirmed with the original
//! probe. Listing a large system directory costs about a millisecond, so
//! the few libraries of an ordinary link keep probing directly.

use anyhow::{Result, bail};
use bald_input_cache_state as cache;
use bald_input_load::InputContext;
use rustc_hash::FxHashSet;
use std::ffi::{OsStr, OsString};
use std::path::PathBuf;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Direct probes a directory answers before it is listed instead.
const LIST_AFTER_PROBES: usize = 64;

/// Confirm `path` exists, recording a miss for `--verbose` and the relink cache.
pub fn probe(input_context: &InputContext<'_>, path: PathBuf) -> Result<PathBuf, PathBuf> {
    // The found path stays logical; `--chroot` rebases only the lookup.
    if input_context.resolve(&path).exists() {
        Ok(path)
    } else {
        miss(input_context, path)
    }
}

fn miss(input_context: &InputContext<'_>, path: PathBuf) -> Result<PathBuf, PathBuf> {
    // --verbose: the misses are the interesting half — this is the trace
    // someone reads to find out why a -l did not resolve to the library
    // they meant.
    if input_context.verbose() {
        eprintln!("bald: attempt to open {} failed", path.display());
    }
    cache::note_miss(input_context.cache_recorder(), &path);
    Err(path)
}

/// The `-L` directories of one link, each listed lazily and at most once.
pub struct LibrarySearch<'a> {
    dirs: &'a [PathBuf],
    listings: Vec<OnceLock<Option<FxHashSet<OsString>>>>,
    probes: Vec<AtomicUsize>,
}

impl<'a> LibrarySearch<'a> {
    pub fn new(dirs: &'a [PathBuf]) -> Self {
        Self {
            dirs,
            listings: dirs.iter().map(|_| OnceLock::new()).collect(),
            probes: dirs.iter().map(|_| AtomicUsize::new(0)).collect(),
        }
    }

    pub fn dirs(&self) -> &'a [PathBuf] {
        self.dirs
    }

    /// Probe `dirs[index]/file`, skipping the stat when the directory listing
    /// proves the name absent. Unlistable directories are probed directly.
    fn candidate(
        &self,
        input_context: &InputContext<'_>,
        index: usize,
        file: &str,
    ) -> Result<PathBuf, PathBuf> {
        let dir = &self.dirs[index];
        let path = dir.join(file);
        let listed = self.listings[index].get().is_some()
            || self.probes[index].fetch_add(1, Ordering::Relaxed) >= LIST_AFTER_PROBES;
        if listed && !file.contains('/') {
            let listing = self.listings[index].get_or_init(|| {
                std::fs::read_dir(input_context.resolve(dir))
                    .ok()
                    .map(|entries| {
                        entries
                            .filter_map(|entry| entry.ok().map(|entry| entry.file_name()))
                            .collect()
                    })
            });
            if listing
                .as_ref()
                .is_some_and(|names| !names.contains(OsStr::new(file)))
            {
                return miss(input_context, path);
            }
        }
        probe(input_context, path)
    }

    /// Resolve `-l<name>` in GNU order: per directory, `lib<name>.so` then
    /// `lib<name>.a` (only the archive under `-static`); `-l:file` searches
    /// for the literal file name.
    pub fn find(
        &self,
        input_context: &InputContext<'_>,
        name: &str,
        static_mode: bool,
    ) -> Result<PathBuf> {
        if let Some(exact) = name.strip_prefix(':') {
            for index in 0..self.dirs.len() {
                if let Ok(path) = self.candidate(input_context, index, exact) {
                    return Ok(path);
                }
            }
            bail!("cannot find -l{name}");
        }
        let (shared, archive) = (format!("lib{name}.so"), format!("lib{name}.a"));
        for index in 0..self.dirs.len() {
            if !static_mode && let Ok(so) = self.candidate(input_context, index, &shared) {
                return Ok(so);
            }
            if let Ok(a) = self.candidate(input_context, index, &archive) {
                return Ok(a);
            }
        }
        bail!(
            "cannot find -l{name} (searched {} director{})",
            self.dirs.len(),
            if self.dirs.len() == 1 { "y" } else { "ies" }
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The original search: stat every candidate in order.
    fn probed(dirs: &[PathBuf], name: &str, static_mode: bool) -> Option<PathBuf> {
        if let Some(exact) = name.strip_prefix(':') {
            return dirs.iter().map(|dir| dir.join(exact)).find(|p| p.exists());
        }
        dirs.iter().find_map(|dir| {
            let so = dir.join(format!("lib{name}.so"));
            let a = dir.join(format!("lib{name}.a"));
            (!static_mode && so.exists())
                .then_some(so)
                .or_else(|| a.exists().then_some(a))
        })
    }

    #[test]
    fn listings_match_stat_probing() {
        let root = tempfile::tempdir().unwrap();
        let mut dirs = Vec::new();
        for d in 0..4 {
            let dir = root.path().join(format!("d{d}"));
            std::fs::create_dir(&dir).unwrap();
            dirs.push(dir);
        }
        dirs.push(root.path().join("missing"));
        std::fs::write(dirs[1].join("liba.a"), b"").unwrap();
        std::fs::write(dirs[2].join("liba.so"), b"").unwrap();
        std::fs::write(dirs[0].join("libb.so"), b"").unwrap();
        std::fs::create_dir(dirs[3].join("sub")).unwrap();
        std::fs::write(dirs[3].join("sub/libc.a"), b"").unwrap();
        std::fs::write(dirs[3].join("exact.o"), b"").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(root.path().join("nowhere"), dirs[0].join("libd.so")).unwrap();
        std::fs::write(dirs[2].join("libd.so"), b"").unwrap();
        let storage = bald_input_storage::LinkStorage::new();
        let context = InputContext::new(&storage, Default::default(), false, false, None);
        let search = LibrarySearch::new(&dirs);
        // Repeat past the threshold so both probing and listings answer.
        for _ in 0..=LIST_AFTER_PROBES {
            for name in [
                "a",
                "b",
                "c",
                ":sub/libc.a",
                ":exact.o",
                "d",
                "missing",
                ":nope",
            ] {
                for static_mode in [false, true] {
                    assert_eq!(
                        search.find(&context, name, static_mode).ok(),
                        probed(&dirs, name, static_mode),
                        "-l{name} static={static_mode}"
                    );
                }
            }
        }
        assert!(
            search
                .listings
                .iter()
                .any(|listing| listing.get().is_some())
        );
    }
}
