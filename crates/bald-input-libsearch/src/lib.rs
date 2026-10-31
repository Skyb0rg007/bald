//! `-l` library search over `-L` directories.
//!
//! Large links name hundreds of libraries and hundreds of search directories;
//! probing every `lib<name>.so`/`lib<name>.a` candidate with `stat` made the
//! search a serial quadratic prefix of the link. A directory probed often
//! enough is listed once instead. A name absent from a listing cannot be
//! opened there, so only listed candidates are confirmed with the original
//! probe. Listing a large system directory costs about a millisecond, so
//! the few libraries of an ordinary link keep probing directly.
//!
//! As in GNU ld, a found library built for another target is skipped and
//! the search goes on. Only its ELF header (an archive's first object's)
//! is read.

use anyhow::{Result, bail};
use bald_args_common::{Input, InputKind};
use bald_input_cache_state as cache;
use bald_input_load::InputContext;
use bald_input_storage::LinkStorage;
use rustc_hash::FxHashSet;
use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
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

/// The ELF class, byte order and machine an output is built for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Target([u8; 4]);

impl Target {
    /// The target an ELF object or shared object header names.
    pub fn of(header: &[u8]) -> Option<Self> {
        let e_type = header.get(16..18)?;
        let elf = header.starts_with(b"\x7fELF") && matches!(e_type, [1 | 3, 0] | [0, 1 | 3]);
        elf.then(|| Self([header[4], header[5], header[18], header[19]]))
    }

    /// Reuse the probed ELF identity without reopening an input.
    pub fn arch(self) -> Option<bald_elf_types::Arch> {
        let [class, endian, lo, hi] = self.0;
        let machine = match endian {
            1 => u16::from_le_bytes([lo, hi]),
            2 => u16::from_be_bytes([lo, hi]),
            _ => return None,
        };
        bald_elf_types::Arch::from_ident(machine, class == 1, endian == 2)
    }

    /// The target of the file at `path`: an object's, or an archive's
    /// first object member's. `None` for anything else (a linker script,
    /// bitcode, a thin archive) or an unreadable file.
    fn of_file(path: &Path) -> Option<Self> {
        let mut file = std::fs::File::open(path).ok()?;
        let mut head = [0u8; 20];
        file.read_exact(&mut head).ok()?;
        if !head.starts_with(bald_ar::ARCHIVE_MAGIC) {
            return Self::of(&head);
        }
        // Past the symbol and long-name tables, a few members at most.
        let mut offset = 8u64;
        for _ in 0..4 {
            let mut header = [0u8; 60];
            file.seek(SeekFrom::Start(offset)).ok()?;
            file.read_exact(&mut header).ok()?;
            let member = bald_ar::Header::at(&header, 0).ok()?;
            let size = bald_ar::decimal_field(member.size_field())? as u64;
            let mut name = member.name_field().to_vec();
            // A BSD long name precedes the member's bytes.
            if let Some(len) = name.strip_prefix(b"#1/") {
                let len = bald_ar::decimal_field(len).filter(|&len| len <= 4096)?;
                let mut long = vec![0u8; len];
                file.read_exact(&mut long).ok()?;
                name = long;
            }
            let special = name.starts_with(b"/ ")
                || name.starts_with(b"// ")
                || name.starts_with(b"/SYM64/")
                || name.starts_with(b"__.SYMDEF");
            if !special {
                file.read_exact(&mut head).ok()?;
                return Self::of(&head);
            }
            offset = bald_ar::next_member(offset as usize + 60, size as usize)? as u64;
        }
        None
    }
}

/// The `-L` directories of one link, each listed lazily and at most once.
pub struct LibrarySearch<'a> {
    dirs: Cow<'a, [PathBuf]>,
    defaults: OnceLock<Option<Box<LibrarySearch<'static>>>>,
    target: Option<Target>,
    listings: Vec<OnceLock<Option<FxHashSet<OsString>>>>,
    probes: Vec<AtomicUsize>,
}

impl<'a> LibrarySearch<'a> {
    pub fn new(dirs: &'a [PathBuf]) -> Self {
        Self::from_dirs(Cow::Borrowed(dirs))
    }
    fn from_dirs(dirs: Cow<'a, [PathBuf]>) -> Self {
        Self {
            listings: dirs.iter().map(|_| OnceLock::new()).collect(),
            probes: dirs.iter().map(|_| AtomicUsize::new(0)).collect(),
            dirs,
            target: None,
            defaults: OnceLock::new(),
        }
    }
    fn defaults(&self, context: &InputContext<'_>) -> Option<&LibrarySearch<'static>> {
        self.defaults
            .get_or_init(|| {
                let dirs = context.default_library_dirs(self.target.and_then(Target::arch));
                (!dirs.is_empty()).then(|| {
                    Box::new(LibrarySearch::from_dirs(Cow::Owned(dirs)).with_target(self.target))
                })
            })
            .as_deref()
    }
    /// Explicit paths precede lazy GNU defaults, including for script INPUTs.
    pub fn all_dirs(&self, context: &InputContext<'_>) -> impl Iterator<Item = &PathBuf> {
        self.dirs.iter().chain(
            std::iter::once_with(move || self.defaults(context))
                .flatten()
                .flat_map(|search| search.dirs.iter()),
        )
    }

    /// Skip libraries built for anything but `target`.
    pub fn with_target(mut self, target: Option<Target>) -> Self {
        self.target = target;
        self
    }

    pub fn target(&self) -> Option<Target> {
        self.target
    }

    pub fn dirs(&self) -> &[PathBuf] {
        &self.dirs
    }

    /// Whether a library found for `-l<name>` suits the output; GNU ld
    /// says so when it does not, and searches on.
    fn compatible(&self, input_context: &InputContext<'_>, path: &Path, name: &str) -> bool {
        if input_context.lld() {
            return true;
        }
        let Some(target) = self.target else {
            return true;
        };
        let found = Target::of_file(&input_context.resolve(path));
        if found.is_none_or(|found| found == target) {
            return true;
        }
        eprintln!(
            "bald: skipping incompatible {} when searching for -l{name}",
            path.display()
        );
        // Replacing it may make it compatible: it is a dependency.
        let _ = bald_input_probe::record_file_probe(input_context, path);
        false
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
        // BFD ignores an empty -L argument; LLD treats it as the current
        // directory. Check before joining, which would erase the distinction.
        if dir.as_os_str().is_empty() && !input_context.lld() {
            return Err(dir.clone());
        }
        // A literal -l: name is appended even when it begins with '/'.
        // Keep the ordinary relative-name join on its allocation-efficient path.
        let path = if file.starts_with('/') {
            let mut path = dir.as_os_str().to_os_string();
            path.push("/");
            path.push(file);
            PathBuf::from(path)
        } else {
            dir.join(file)
        };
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
        self.find_here(input_context, name, static_mode)
            .or_else(|error| {
                self.defaults(input_context).map_or_else(
                    || Err(error),
                    |search| search.find_here(input_context, name, static_mode),
                )
            })
    }
    pub fn find_native(
        &self,
        context: &InputContext<'_>,
        name: &OsStr,
        static_mode: bool,
    ) -> Result<PathBuf> {
        if let Some(name) = name.to_str() {
            return self.find(context, name, static_mode);
        }
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        let bytes = name.as_bytes();
        for dir in self.dirs.iter() {
            let candidates = if let Some(exact) = bytes.strip_prefix(b":") {
                vec![std::ffi::OsString::from_vec(exact.to_vec())]
            } else {
                [b".so".as_slice(), b".a".as_slice()]
                    .into_iter()
                    .skip(usize::from(static_mode))
                    .map(|suffix| {
                        std::ffi::OsString::from_vec([b"lib".as_slice(), bytes, suffix].concat())
                    })
                    .collect()
            };
            for file in candidates {
                if let Ok(path) = probe(context, dir.join(file)) {
                    if self.compatible(context, &path, &name.to_string_lossy()) {
                        return Ok(path);
                    }
                }
            }
        }
        if let Some(defaults) = self.defaults(context) {
            return defaults.find_native(context, name, static_mode);
        }
        bail!("cannot find -l{}", name.to_string_lossy())
    }
    fn find_here(
        &self,
        input_context: &InputContext<'_>,
        name: &str,
        static_mode: bool,
    ) -> Result<PathBuf> {
        if let Some(exact) = name.strip_prefix(':') {
            for index in 0..self.dirs.len() {
                if let Ok(path) = self.candidate(input_context, index, exact)
                    && self.compatible(input_context, &path, name)
                {
                    return Ok(path);
                }
            }
            bail!("cannot find -l{name}");
        }
        let (shared, archive) = (format!("lib{name}.so"), format!("lib{name}.a"));
        for index in 0..self.dirs.len() {
            if !static_mode
                && let Ok(so) = self.candidate(input_context, index, &shared)
                && self.compatible(input_context, &so, name)
            {
                return Ok(so);
            }
            if let Ok(a) = self.candidate(input_context, index, &archive)
                && self.compatible(input_context, &a, name)
            {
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

/// The target `-l` libraries must suit: the first directly named ELF
/// file's (including archive members), unless GNU names an explicit target.
pub fn library_target(input_context: &InputContext<'_>, inputs: &[Input<'_>]) -> Option<Target> {
    if !inputs
        .iter()
        .any(|input| matches!(input.kind, InputKind::Lib(_)))
    {
        return None;
    }
    if !input_context.lld()
        && let Some(arch) = input_context.library_emulation().or_else(|| {
            input_context
                .script_format
                .get()
                .0
                .and_then(bald_script_targets::format_arch)
        })
    {
        let machine = if arch.big_endian() {
            arch.e_machine().to_be_bytes()
        } else {
            arch.e_machine().to_le_bytes()
        };
        return Some(Target([
            if arch.is_32bit() { 1 } else { 2 },
            if arch.big_endian() { 2 } else { 1 },
            machine[0],
            machine[1],
        ]));
    }
    inputs.iter().enumerate().find_map(|(position, input)| {
        let path = match &input.kind {
            InputKind::File(path) => Path::new(&**path),
            InputKind::NativeFile(path) => path,
            InputKind::ScriptFile(file) if !file.producer => file.path.as_path(),
            InputKind::ScriptFile(_) | InputKind::Lib(_) | InputKind::Framework(_) => return None,
        };
        let mapped = input_context.remap_path_at(path, position);
        Target::of_file(&input_context.resolve(&mapped))
    })
}

/// A searched GNU input script must name the current target in every format
/// declaration. Top-level positional files retain their separate no-op policy.
pub fn check_input_format(
    script: &bald_script_types::Script,
    context: &bald_input_load::InputContext<'_>,
    inputs: &[bald_args_common::Input<'_>],
    inferred: &std::sync::OnceLock<String>,
) -> Result<()> {
    if context.lld() || script.output_formats.is_empty() {
        return Ok(());
    }
    let (explicit, big) = context.script_format.get();
    let target = explicit.unwrap_or_else(|| inferred.get_or_init(|| infer_format(context, inputs)));
    for event in &script.output_formats {
        let name = event
            .format
            .selected_text(big)
            .map_err(|error| error.into_anyhow())?;
        anyhow::ensure!(
            bald_script_targets::input_formats_equivalent(name, target),
            "OUTPUT_FORMAT {name:?} is incompatible with input target {target:?}"
        );
    }
    Ok(())
}

#[cold]
fn infer_format(
    context: &bald_input_load::InputContext<'_>,
    inputs: &[bald_args_common::Input<'_>],
) -> String {
    use bald_args_common::InputKind;
    use std::io::Read;
    let arch = inputs
        .iter()
        .find_map(|input| {
            let path = match &input.kind {
                InputKind::File(path) => std::path::Path::new(&**path),
                InputKind::NativeFile(path) => path,
                InputKind::ScriptFile(_) | InputKind::Lib(_) | InputKind::Framework(_) => {
                    return None;
                }
            };
            let mut head = [0u8; 20];
            std::fs::File::open(context.resolve(path))
                .ok()?
                .read_exact(&mut head)
                .ok()?;
            if !head.starts_with(b"\x7fELF") {
                return None;
            }
            let big = head[5] == 2;
            let machine = if big {
                u16::from_be_bytes([head[18], head[19]])
            } else {
                u16::from_le_bytes([head[18], head[19]])
            };
            bald_elf_types::Arch::from_ident(machine, head[4] == 1, big)
        })
        .unwrap_or(bald_elf_types::Arch::X86_64);
    bald_script_targets::canonical_format(arch).to_owned()
}

#[derive(Clone, Copy)]
pub enum FilePath<'a> {
    Text(&'a str),
    Native(&'a Path),
}
impl<'a> FilePath<'a> {
    #[inline]
    pub fn as_path(self) -> &'a Path {
        match self {
            Self::Text(path) => Path::new(path),
            Self::Native(path) => path,
        }
    }
    #[inline]
    pub fn name(self, storage: &'a LinkStorage) -> &'a str {
        match self {
            Self::Text(path) => path,
            Self::Native(path) => retain_string(
                storage,
                bald_input_file_name::encode(path.as_os_str().as_encoded_bytes()).into_owned(),
            ),
        }
    }
    #[inline]
    pub fn native(self) -> bool {
        matches!(self, Self::Native(_))
    }
}
#[inline]
pub fn retain_file_path(storage: &LinkStorage, path: PathBuf) -> FilePath<'_> {
    match path.into_os_string().into_string() {
        Ok(path) => FilePath::Text(retain_string(storage, path)),
        Err(path) => FilePath::Native(storage.retain(PathBuf::from(path)).as_path()),
    }
}

#[inline]
pub fn retain_string(storage: &LinkStorage, value: String) -> &str {
    storage.retain(value).as_str()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configured_defaults_stay_lazy_until_explicit_paths_are_exhausted() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join("liblocal.a"), b"!<arch>\n").unwrap();
        let storage = LinkStorage::new();
        let context = InputContext::new(
            &storage,
            cache::CacheRecorder::disabled(),
            false,
            false,
            None,
        )
        .with_default_library_dirs(true, Some(bald_elf_types::Arch::X86_64));
        let dirs = [directory.path().to_path_buf()];
        let search = LibrarySearch::new(&dirs);
        assert!(search.find(&context, "local", true).is_ok());
        assert!(search.defaults.get().is_none());
        assert_eq!(search.all_dirs(&context).next(), Some(&dirs[0]));
        assert!(search.defaults.get().is_none());
        assert!(search.all_dirs(&context).count() > 1);
        assert!(search.defaults.get().is_some());
    }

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
