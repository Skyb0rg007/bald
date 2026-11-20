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
//! the search goes on. Object probes read only ELF headers; library scripts
//! are scanned for target directives.

use anyhow::Result;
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
    if input_context.resolve(&path).metadata().is_ok_and(|metadata| input_context.lld() || !metadata.is_dir()) {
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

// Probe text without allocating or rereading ordinary INPUT/GROUP scripts.
// Retain a keyword's suffix so a directive can straddle any read boundary.
fn may_name_target(file: &mut std::fs::File, head: &[u8; 20]) -> Option<bool> {
    const KEYWORD: &[u8] = b"OUTPUT_FORMAT";
    let mut bytes = [0u8; 512];
    bytes[..head.len()].copy_from_slice(head);
    let mut size = head.len();
    loop {
        let text = &bytes[..size];
        if memchr::memchr2_iter(b'O', b'\\', text).any(|at| text[at] == b'\\' || text[at..].starts_with(KEYWORD)) {
            return Some(true);
        }
        let keep = size.min(KEYWORD.len() - 1);
        bytes.copy_within(size - keep..size, 0);
        let read = loop {
            match file.read(&mut bytes[keep..]) {
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                result => break result.ok()?,
            }
        };
        if read == 0 {
            return Some(false);
        }
        size = keep + read;
    }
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
    /// first object member's (including thin archives), or a script's
    /// OUTPUT_FORMAT. Unknown formats and unreadable files have no identity.
    fn of_file(path: &Path) -> Option<Self> {
        Self::of_file_depth(path, 0, None, None, &mut Vec::new())
    }

    fn of_file_depth(
        path: &Path,
        depth: usize,
        big: Option<bool>,
        context: Option<&InputContext<'_>>,
        dependencies: &mut Vec<PathBuf>,
    ) -> Option<Self> {
        if depth > 8 {
            return None;
        }
        let physical = context.map_or(Cow::Borrowed(path), |context| context.resolve(path));
        let file = std::fs::File::open(physical).ok()?;
        Self::of_open_file(path, file, depth, big, context, dependencies, None)
    }

    fn of_open_file(
        path: &Path,
        mut file: std::fs::File,
        depth: usize,
        big: Option<bool>,
        context: Option<&InputContext<'_>>,
        dependencies: &mut Vec<PathBuf>,
        head: Option<[u8; 20]>,
    ) -> Option<Self> {
        let mut head = match head {
            Some(head) => head,
            None => {
                let mut head = [0u8; 20];
                file.read_exact(&mut head).ok()?;
                head
            }
        };
        let thin = head.starts_with(bald_ar::THIN_MAGIC);
        if !thin && !head.starts_with(bald_ar::ARCHIVE_MAGIC) {
            if let Some(target) = Self::of(&head) {
                return Some(target);
            }
            // Only text inputs can carry OUTPUT_FORMAT. Binary and ordinary
            // object probes retain their bounded header read.
            if head.contains(&0) {
                return None;
            }
            if !may_name_target(&mut file, &head)? {
                return None;
            }
            file.seek(SeekFrom::Start(0)).ok()?;
            let mut text = String::new();
            file.read_to_string(&mut text).ok()?;
            let script = bald_script_parse::parse(&text).ok()?;
            let arch =
                bald_script_targets::format_arch(script.output_formats.first()?.format.selected_text(big).ok()?)?;
            let machine =
                if arch.big_endian() { arch.e_machine().to_be_bytes() } else { arch.e_machine().to_le_bytes() };
            return Some(Self([
                if arch.is_32bit() { 1 } else { 2 },
                if arch.big_endian() { 2 } else { 1 },
                machine[0],
                machine[1],
            ]));
        }
        // Past the symbol and long-name tables, a few members at most.
        let mut offset = 8u64;
        let mut long_names = Vec::new();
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
            if thin && name.starts_with(b"// ") {
                if size > file.metadata().ok()?.len().saturating_sub(offset + 60) {
                    return None;
                }
                long_names.resize(usize::try_from(size).ok()?, 0);
                file.read_exact(&mut long_names).ok()?;
            }
            if !special && thin {
                let name = bald_ar::gnu_member_name(member.name_field(), &long_names)?;
                #[cfg(unix)]
                let name = <OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(name);
                #[cfg(not(unix))]
                let name = std::str::from_utf8(name).ok()?;
                let member = path.parent()?.join(name);
                dependencies.push(member.clone());
                return Self::of_file_depth(&member, depth + 1, big, context, dependencies);
            }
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
    pub fn owned(dirs: Vec<PathBuf>) -> LibrarySearch<'static> {
        LibrarySearch::from_dirs(Cow::Owned(dirs))
    }
    /// Append a parser-discovered directory without invalidating earlier caches.
    pub fn push_dir(&mut self, dir: PathBuf) {
        self.dirs.to_mut().push(dir);
        self.listings.push(OnceLock::new());
        self.probes.push(AtomicUsize::new(0));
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
                (!dirs.is_empty())
                    .then(|| Box::new(LibrarySearch::from_dirs(Cow::Owned(dirs)).with_target(self.target)))
            })
            .as_deref()
    }
    /// Explicit paths precede lazy GNU defaults, including for script INPUTs.
    pub fn all_dirs(&self, context: &InputContext<'_>) -> impl Iterator<Item = &PathBuf> {
        self.dirs
            .iter()
            .chain(std::iter::once_with(move || self.defaults(context)).flatten().flat_map(|search| search.dirs.iter()))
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
    fn compatible(
        &self,
        input_context: &InputContext<'_>,
        path: &Path,
        name: &str,
        file: Option<(std::fs::File, [u8; 20])>,
    ) -> bool {
        if input_context.lld() {
            return true;
        }
        let Some(target) = self.target else {
            return true;
        };
        let mut dependencies = Vec::new();
        let big = Some(target.0[1] == 2);
        let found = match file {
            Some((file, head)) => {
                Target::of_open_file(path, file, 0, big, Some(input_context), &mut dependencies, Some(head))
            }
            None => Target::of_file_depth(path, 0, big, Some(input_context), &mut dependencies),
        };
        if found.is_none_or(|found| found == target) {
            return true;
        }
        eprintln!("bald: skipping incompatible {} when searching for -l{name}", path.display());
        // Replacing the archive or any external thin member can change its
        // target. Record only rejected probes; accepted inputs are loaded by
        // the ordinary path and keep their incremental fast path intact.
        if input_context.cache_recorder().captures_inputs() {
            cache::mark_cache_stale(input_context.cache_recorder());
            for dependency in std::iter::once(path).chain(dependencies.iter().map(PathBuf::as_path)) {
                if bald_input_load::mmap_input(input_context, dependency).is_err() {
                    cache::note_miss(input_context.cache_recorder(), dependency);
                }
            }
        }
        false
    }

    fn probe_compatible(&self, context: &InputContext<'_>, path: PathBuf, name: &str) -> Result<PathBuf, PathBuf> {
        if context.lld() || self.target.is_none() {
            return probe(context, path);
        }
        // GNU compatibility already needs an open file. A successful open
        // also proves existence, avoiding a separate stat for every library.
        let file = match std::fs::File::open(context.resolve(&path)) {
            Ok(mut file) => {
                let mut head = [0; 20];
                match file.read_exact(&mut head) {
                    Ok(()) => Some((file, head)),
                    Err(error) if error.kind() == std::io::ErrorKind::IsADirectory => return miss(context, path),
                    Err(_) => return Ok(path),
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return miss(context, path),
            Err(_) => {
                // Preserve the old existence/error policy for unreadable paths.
                probe(context, path.clone())?;
                None
            }
        };
        if self.compatible(context, &path, name, file) { Ok(path) } else { Err(path) }
    }

    /// Probe `dirs[index]/file`, skipping the stat when the directory listing
    /// proves the name absent. Unlistable directories are probed directly.
    fn candidate(
        &self,
        input_context: &InputContext<'_>,
        index: usize,
        file: &str,
        name: &str,
        absent: &mut Vec<PathBuf>,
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
                    .map(|entries| entries.filter_map(|entry| entry.ok().map(|entry| entry.file_name())).collect())
            });
            if listing.as_ref().is_some_and(|names| !names.contains(OsStr::new(file))) {
                if input_context.verbose() {
                    eprintln!("bald: attempt to open {} failed", path.display());
                }
                absent.push(path.clone());
                return Err(path);
            }
        }
        self.probe_compatible(input_context, path, name)
    }

    /// Resolve `-l<name>` in GNU order: per directory, `lib<name>.so` then
    /// `lib<name>.a` (only the archive under `-static`); `-l:file` searches
    /// for the literal file name.
    pub fn find(&self, input_context: &InputContext<'_>, name: &str, static_mode: bool) -> Result<PathBuf> {
        self.find_here(input_context, name, static_mode).or_else(|error| {
            self.defaults(input_context)
                .map_or_else(|| Err(error), |search| search.find_here(input_context, name, static_mode))
        })
    }
    pub fn find_native(&self, context: &InputContext<'_>, name: &OsStr, static_mode: bool) -> Result<PathBuf> {
        if let Some(name) = name.to_str() {
            return self.find(context, name, static_mode);
        }
        let display_name = name.to_string_lossy();
        // (A name that is not Unicode is told from its bytes only on Unix.)
        #[cfg(unix)]
        let exact = std::os::unix::ffi::OsStrExt::as_bytes(name).strip_prefix(b":");
        #[cfg(unix)]
        let exact: Option<std::ffi::OsString> =
            exact.map(|exact| std::os::unix::ffi::OsStringExt::from_vec(exact.to_vec()));
        #[cfg(not(unix))]
        let exact: Option<std::ffi::OsString> = None;
        for dir in self.dirs.iter() {
            let candidates = if let Some(exact) = &exact {
                vec![exact.clone()]
            } else {
                let named = |suffix| std::ffi::OsString::from_iter([OsStr::new("lib"), name, OsStr::new(suffix)]);
                [".so", ".a"].into_iter().skip(usize::from(static_mode)).map(named).collect()
            };
            for file in candidates {
                if let Ok(path) = self.probe_compatible(context, dir.join(file), &display_name) {
                    return Ok(path);
                }
            }
        }
        if let Some(defaults) = self.defaults(context) {
            return defaults.find_native(context, name, static_mode);
        }
        Err(missing_library(context, &display_name))
    }
    fn find_here(&self, input_context: &InputContext<'_>, name: &str, static_mode: bool) -> Result<PathBuf> {
        // Names a directory's listing proves absent are noted together
        // once the search ends.
        let mut absent = Vec::new();
        let found = self.search(input_context, name, static_mode, &mut absent);
        cache::note_misses(input_context.cache_recorder(), &absent);
        found
    }

    fn search(
        &self,
        input_context: &InputContext<'_>,
        name: &str,
        static_mode: bool,
        absent: &mut Vec<PathBuf>,
    ) -> Result<PathBuf> {
        if let Some(exact) = name.strip_prefix(':') {
            for index in 0..self.dirs.len() {
                if let Ok(path) = self.candidate(input_context, index, exact, name, absent) {
                    return Ok(path);
                }
            }
            return Err(missing_library(input_context, name));
        }
        let (shared, archive) = (format!("lib{name}.so"), format!("lib{name}.a"));
        for index in 0..self.dirs.len() {
            if !static_mode && let Ok(so) = self.candidate(input_context, index, &shared, name, absent) {
                return Ok(so);
            }
            if let Ok(a) = self.candidate(input_context, index, &archive, name, absent) {
                return Ok(a);
            }
        }
        Err(missing_library(input_context, name))
    }
}

/// An absent `-l` library, in each reference's words: a missing file, not
/// a malformed input.
fn missing_library(input_context: &InputContext<'_>, name: &str) -> anyhow::Error {
    let text = if input_context.lld() {
        format!("unable to find library -l{name}")
    } else {
        format!("cannot find -l{name}: No such file or directory")
    };
    bald_error::message(bald_error::ErrorKind::Environment, text).into()
}

/// The target `-l` libraries must suit: the first directly named ELF
/// file's (including archive members), unless GNU names an explicit target.
pub fn library_target(input_context: &InputContext<'_>, inputs: &[Input<'_>]) -> Option<Target> {
    if !inputs.iter().any(|input| matches!(input.kind, InputKind::Lib(_))) {
        return None;
    }
    if !input_context.lld()
        && let Some(arch) = input_context
            .library_emulation()
            .or_else(|| input_context.script_format.get().0.and_then(bald_script_targets::format_arch))
    {
        let machine = if arch.big_endian() { arch.e_machine().to_be_bytes() } else { arch.e_machine().to_le_bytes() };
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
        let name = event.format.selected_text(big).map_err(|error| error.into_anyhow())?;
        anyhow::ensure!(
            bald_script_targets::input_formats_equivalent(name, target),
            "OUTPUT_FORMAT {name:?} is incompatible with input target {target:?}"
        );
    }
    Ok(())
}

#[cold]
fn infer_format(context: &bald_input_load::InputContext<'_>, inputs: &[bald_args_common::Input<'_>]) -> String {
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
            std::fs::File::open(context.resolve(path)).ok()?.read_exact(&mut head).ok()?;
            if !head.starts_with(b"\x7fELF") {
                return None;
            }
            let big = head[5] == 2;
            let machine =
                if big { u16::from_be_bytes([head[18], head[19]]) } else { u16::from_le_bytes([head[18], head[19]]) };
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
            Self::Native(path) => {
                retain_string(storage, bald_input_file_name::encode(path.as_os_str().as_encoded_bytes()).into_owned())
            }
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
        let context = InputContext::new(&storage, cache::CacheRecorder::disabled(), false, false, None)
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

    #[test]
    fn searched_script_and_thin_member_have_target_identity() {
        let root = tempfile::tempdir().unwrap();
        let mut object = [0u8; 20];
        object[..6].copy_from_slice(b"\x7fELF\x01\x01");
        object[16] = 1;
        object[18] = 3;
        let expected = Target::of(&object).unwrap();
        std::fs::write(root.path().join("member.o"), object).unwrap();
        std::fs::write(root.path().join("script.so"), b"OUTPUT_FORMAT(elf32-i386)\nGROUP(member.o)").unwrap();
        assert_eq!(Target::of_file(&root.path().join("script.so")), Some(expected));
        let mut thin = b"!<thin>\n".to_vec();
        thin.extend_from_slice(
            format!("{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n", "member.o/", 0, 0, 0, 644, 20).as_bytes(),
        );
        std::fs::write(root.path().join("thin.a"), thin).unwrap();
        assert_eq!(Target::of_file(&root.path().join("thin.a")), Some(expected));
        let mut malformed = b"!<thin>\n".to_vec();
        malformed.extend_from_slice(
            format!("{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n", "//", 0, 0, 0, 644, 9_999_999_999u64).as_bytes(),
        );
        std::fs::write(root.path().join("broken.a"), malformed).unwrap();
        assert_eq!(Target::of_file(&root.path().join("broken.a")), None);
    }

    #[test]
    fn script_targets_after_large_preambles_are_not_skipped() {
        let root = tempfile::tempdir().unwrap();
        let script = root.path().join("script.so");
        for padding in [0, 17, 491, 507, 4091, 8193] {
            let text = format!("/*{}*/ OUTPUT_FORMAT(elf32-i386)\nGROUP(member.o)", " ".repeat(padding));
            std::fs::write(&script, text).unwrap();
            assert_eq!(Target::of_file(&script).unwrap().arch(), Some(bald_elf_types::Arch::X86));
        }
        std::fs::write(&script, format!("/*{}*/ INPUT(member.o)", " ".repeat(8193))).unwrap();
        assert_eq!(Target::of_file(&script), None);
    }

    /// The original search: stat every candidate in order.
    fn probed(dirs: &[PathBuf], name: &str, static_mode: bool) -> Option<PathBuf> {
        if let Some(exact) = name.strip_prefix(':') {
            return dirs.iter().map(|dir| dir.join(exact)).find(|p| p.exists());
        }
        dirs.iter().find_map(|dir| {
            let so = dir.join(format!("lib{name}.so"));
            let a = dir.join(format!("lib{name}.a"));
            (!static_mode && so.exists()).then_some(so).or_else(|| a.exists().then_some(a))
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
        for target in [None, Some(Target([2, 1, 62, 0]))] {
            let search = LibrarySearch::new(&dirs).with_target(target);
            // Repeat past the threshold so both probing and listings answer.
            for _ in 0..=LIST_AFTER_PROBES {
                for name in ["a", "b", "c", ":sub/libc.a", ":exact.o", "d", "missing", ":nope"] {
                    for static_mode in [false, true] {
                        assert_eq!(
                            search.find(&context, name, static_mode).ok(),
                            probed(&dirs, name, static_mode),
                            "-l{name} static={static_mode} target={target:?}"
                        );
                    }
                }
            }
            assert!(search.listings.iter().any(|listing| listing.get().is_some()));
        }
    }
}
