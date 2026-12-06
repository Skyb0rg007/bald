pub mod paths;
use anyhow::Result;
use bald_args_elf::LinkArgs;
use bald_dynamic::SharedObject;
use bald_elf_types::Arch;
use bald_input_load::{InputContext, mmap_input};
use bald_layout_dyn_common::needed::{Found, NeededLibraries};
use rustc_hash::FxHashMap;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
#[derive(Clone, Copy)]
enum By {
    Line(usize),
    Loaded(usize),
}
enum Probe<'link> {
    Unusable,
    /// Usable, but passed over in the first pass (see `compatible`).
    Deferred(Box<SharedObject<'link>>),
    /// Loaded as `libraries[index]`; `compatible` says whether the first
    /// pass takes it.
    Loaded(usize, bool),
}
/// A library the search found: a new one, or one loaded already, which
/// GNU ld recognizes as the same file and does not load again.
enum Hit<'link> {
    New(Box<SharedObject<'link>>, bool, PathBuf),
    Loaded(usize),
}
struct Search<'s, 'link> {
    input_context: &'s InputContext<'link>,
    line: &'s [&'s SharedObject<'link>],
    target: (u16, bool, bool),
    lib: &'static str,
    sysroot: String,
    rpath_link: Vec<PathBuf>,
    rpath: Vec<PathBuf>,
    environment: Vec<PathBuf>,
    /// The scripts' `SEARCH_DIR`s in the order GNU ld adds them: the `-T`
    /// scripts', the default script's unless one replaced it, then those
    /// of the scripts read as inputs. `-L` directories are not searched.
    search_dirs: Vec<PathBuf>,
    ld_so_conf: Option<Vec<PathBuf>>,
    probes: FxHashMap<PathBuf, Probe<'link>>,
    /// Whether each directory a failed probe was in exists: a missing
    /// one is not probed again.
    dirs: FxHashMap<PathBuf, bool>,
    /// The (device, inode) of each library on the line, read on first use.
    #[cfg(unix)]
    line_files: Option<Vec<Option<(u64, u64)>>>,
}
/// Load what the shared libraries `dsos` need, transitively, when GNU ld
/// would: a final link run as GNU ld (not ld.lld) that checks shared
/// libraries' undefined references. `--allow-shlib-undefined` (a shared
/// library's default) has GNU ld skip them.
pub fn load<'link>(
    input_context: &InputContext<'link>,
    args: &LinkArgs<'_, '_>,
    dsos: &[&SharedObject<'link>],
) -> Result<NeededLibraries<'link>> {
    let check = args.elf.checks_shlib_undefined();
    if args.elf.linking.ld_lld || !check && !dsos.iter().any(|dso| dso.copy_needed) {
        return Ok(NeededLibraries::default());
    }
    search(input_context, args, dsos, |dso| check || dso.copy_needed, |dso| !dso.as_needed)
}
/// `--copy-dt-needed-entries`: what the shared libraries read under it
/// need, transitively, found as GNU ld finds them for [`load`]. They join
/// the link after its inputs, `--as-needed`, binding its references and
/// needed only if they do (GNU ld's DT_NEEDED class of library).
pub fn copied<'link>(
    input_context: &InputContext<'link>,
    args: &LinkArgs<'_, '_>,
    dsos: &[&SharedObject<'link>],
    kept: &[bool],
) -> Result<Vec<SharedObject<'link>>> {
    let retained = |dso: &SharedObject<'link>| {
        dsos.iter().position(|other| std::ptr::eq(*other, dso)).is_some_and(|index| kept[index])
    };
    let found = search(input_context, args, dsos, |dso| dso.copy_needed && retained(dso), retained)?;
    let mut libraries = found.libraries;
    for library in &mut libraries {
        library.as_needed = true;
        library.copied_dependency = true;
    }
    Ok(libraries)
}
/// Look for the DT_NEEDED entries of the libraries `seed` picks, and of
/// what they load.
fn search<'link>(
    input_context: &InputContext<'link>,
    args: &LinkArgs<'_, '_>,
    dsos: &[&SharedObject<'link>],
    seed: impl Fn(&SharedObject<'link>) -> bool,
    retained: impl Fn(&SharedObject<'link>) -> bool,
) -> Result<NeededLibraries<'link>> {
    let Some(first) = dsos.first() else {
        return Ok(NeededLibraries::default());
    };
    let target = (first.e_machine, first.elf32, first.big_endian);
    let Some(arch) = Arch::from_ident(target.0, target.1, target.2) else {
        return Ok(NeededLibraries::default());
    };
    let sysroot = (args.elf.linking.sysroot.as_deref())
        .map(|root| root.to_string_lossy().trim_end_matches('/').to_string())
        .unwrap_or_default();
    let rpath_link = paths::host_option_lists(&args.elf.dynamic.rpath_link)?;
    let rpath = paths::option_lists(&args.common.rpath, &sysroot)?;
    let mut environment = Vec::new();
    if paths::native(arch) {
        let mut variables = vec![bald_env::Var::LdLibraryPath];
        if rpath_link.is_empty() && rpath.is_empty() {
            variables.insert(0, bald_env::Var::LdRunPath);
        }
        for variable in variables {
            if let Some(value) = bald_env::get(variable)
                && !value.is_empty()
            {
                environment.extend(bald_input_file_name::split_paths(&value, paths::HOST_LIST_SEPARATOR));
            }
        }
    }
    let default_dirs =
        if args.elf.script.replaces_default_script { Vec::new() } else { paths::default_dirs(arch, &sysroot) };
    let mut search = Search {
        input_context,
        line: dsos,
        target,
        lib: if target.1 { "lib" } else { "lib64" },
        rpath_link,
        rpath,
        environment,
        search_dirs: (args.elf.script.search_dirs.iter())
            .cloned()
            .chain(default_dirs.into_iter().map(PathBuf::from))
            .chain(input_context.search_dirs())
            .collect(),
        sysroot,
        ld_so_conf: None,
        probes: FxHashMap::default(),
        dirs: FxHashMap::default(),
        #[cfg(unix)]
        line_files: None,
    };
    // Look up each needed entry once per directory affecting the search
    // (including $ORIGIN and DT_RUNPATH), since --as-needed selection is known
    // only later; `closure` then walks only what GNU ld does.
    let speculative = dsos.iter().any(|dso| dso.as_needed);
    let mut out = NeededLibraries { speculative, ..NeededLibraries::default() };
    let mut line_found: Vec<Vec<Found>> = dsos.iter().map(|dso| Vec::with_capacity(dso.needed.len())).collect();
    let mut queue: VecDeque<(&'link [u8], By)> = (dsos.iter().enumerate())
        .filter(|(_, dso)| seed(dso))
        .flat_map(|(index, dso)| dso.needed.iter().map(move |&name| (name, By::Line(index))))
        .collect();
    let mut loaded_paths: Vec<PathBuf> = Vec::new();
    let mut seen = FxHashMap::default();
    while let Some((name, by)) = queue.pop_front() {
        let parent = match by {
            By::Line(index) => dsos[index],
            By::Loaded(index) => &out.libraries[index],
        };
        let native_parent = input_context.native_sources().get(parent.source_identity(), &parent.name);
        let parent_path = match by {
            By::Line(_) => native_parent.as_deref().unwrap_or(Path::new(&parent.name)),
            By::Loaded(index) => &loaded_paths[index],
        };
        let runpath = parent.runpath.join(&b':');
        let place = speculative.then(|| (parent_path.parent().unwrap_or(Path::new("")).to_path_buf(), runpath.clone()));
        let found = match seen.get(&(name, place.clone())) {
            Some(&found) => found,
            // One a library on the line answers to (by soname, or by the
            // name it was given) is not looked for.
            None if (dsos.iter())
                .any(|dso| retained(dso) && (dso.soname.as_slice() == name || dso.name.as_bytes() == name)) =>
            {
                Found::Line
            }
            None => {
                let text = String::from_utf8_lossy(name).into_owned();
                if input_context.verbose() {
                    eprintln!("bald: {text} needed by {}", parent.name);
                }
                // Search for the entry's bytes: a lossy spelling opens a decoy.
                let native = bald_input_file_name::encode(name);
                let file = bald_input_file_name::path(&native);
                // GNU ld first tries the file of a line library that answers
                // to the entry but was set aside (`--as-needed`): loaded again
                // as a dependency, it binds weak references with no DT_NEEDED.
                let set_aside =
                    (dsos.iter()).find(|dso| dso.soname.as_slice() == name || dso.name.as_bytes() == name).map(|dso| {
                        let native = input_context.native_sources().get(dso.source_identity(), &dso.name);
                        native.as_deref().map_or_else(|| PathBuf::from(&dso.name), Path::to_path_buf)
                    });
                let hit = match set_aside {
                    Some(path) => search.try_in(Path::new(""), &path, true)?,
                    None => None,
                };
                let hit = match hit {
                    Some(hit) => Some(hit),
                    None => search.find(&file, parent_path, &runpath)?,
                };
                match hit {
                    Some(Hit::Loaded(index)) => Found::Loaded(index),
                    Some(Hit::New(library, compatible, path)) => {
                        if input_context.verbose() {
                            eprintln!("bald: found {text} at {}", library.name);
                        }
                        let index = out.libraries.len();
                        (search.probes).insert(path.clone(), Probe::Loaded(index, compatible));
                        queue.extend(library.needed.iter().map(|&next| (next, By::Loaded(index))));
                        out.loaded.push(Vec::with_capacity(library.needed.len()));
                        out.libraries.push(*library);
                        loaded_paths.push(path);
                        Found::Loaded(index)
                    }
                    None => Found::Missing,
                }
            }
        };
        seen.insert((name, place), found);
        match by {
            By::Line(index) => line_found[index].push(found),
            By::Loaded(index) => out.loaded[index].push(found),
        }
    }
    for (dso, found) in dsos.iter().zip(line_found) {
        out.line.insert(dso.name.clone(), found);
    }
    Ok(out)
}
impl<'link> Search<'_, 'link> {
    /// GNU ld's search for one entry: twice, the first time passing over a
    /// library that looks built against other versions of the libraries on
    /// the line.
    fn find(&mut self, name: &Path, by: &Path, runpath: &[u8]) -> Result<Option<Hit<'link>>> {
        for force in [false, true] {
            let mut lists = vec![self.rpath_link.clone(), self.rpath.clone()];
            lists.push(self.environment.clone());
            lists.push(paths::native_list(runpath, &self.sysroot)?);
            for list in &lists {
                if let Some(found) = self.search_list(list, name, by, force)? {
                    return Ok(Some(found));
                }
            }
            if self.ld_so_conf.is_none() {
                self.ld_so_conf = Some(paths::ld_so_conf(self.input_context, &self.sysroot)?);
            }
            // Borrowed search lists cannot survive the mutable probe update.
            for dir in self.ld_so_conf.clone().unwrap_or_default() {
                if let Some(found) = self.search_dir(&dir, name, by, force)? {
                    return Ok(Some(found));
                }
            }
            for dir in self.search_dirs.clone() {
                if let Some(found) = self.search_dir(&dir, name, by, force)? {
                    return Ok(Some(found));
                }
            }
        }
        Ok(None)
    }
    /// `ldelf_search_needed`: each directory of a colon-separated list, an
    /// empty one meaning the name as it is; an absolute name is tried as it
    /// is whatever the list.
    fn search_list(&mut self, list: &[PathBuf], name: &Path, by: &Path, force: bool) -> Result<Option<Hit<'link>>> {
        if name.as_os_str().as_encoded_bytes().first() == Some(&b'/') {
            return self.try_in(Path::new(""), name, force);
        }
        if list.is_empty() {
            return Ok(None);
        }
        for dir in list {
            if let Some(found) = self.search_dir(dir, name, by, force)? {
                return Ok(Some(found));
            }
        }
        Ok(None)
    }
    fn search_dir(&mut self, dir: &Path, name: &Path, by: &Path, force: bool) -> Result<Option<Hit<'link>>> {
        let file = paths::expand_native(
            dir.join(name),
            || {
                let path =
                    if by.is_absolute() { by.to_owned() } else { std::env::current_dir().unwrap_or_default().join(by) };
                path.parent().unwrap_or(Path::new("")).to_owned()
            },
            self.lib,
        )?;
        self.try_in(file.parent().unwrap_or(Path::new("")), &file, force)
    }
    /// `ldelf_try_needed`: a shared library for the output's target, which
    /// the first pass takes only if `compatible`.
    fn try_in(&mut self, dir: &Path, file: &Path, force: bool) -> Result<Option<Hit<'link>>> {
        match self.probes.remove(file) {
            Some(Probe::Unusable) => {
                self.probes.insert(file.to_owned(), Probe::Unusable);
                return Ok(None);
            }
            Some(Probe::Loaded(index, compatible)) => {
                self.probes.insert(file.to_owned(), Probe::Loaded(index, compatible));
                return Ok((force || compatible).then_some(Hit::Loaded(index)));
            }
            Some(Probe::Deferred(library)) if force => {
                return Ok(Some(Hit::New(self.accept(library, file), false, file.to_owned())));
            }
            Some(deferred) => {
                self.probes.insert(file.to_owned(), deferred);
                return Ok(None);
            }
            None => {}
        }
        if self.dirs.get(dir) == Some(&false) {
            return Ok(None);
        }
        let context = self.input_context;
        paths::note_native(context, file);
        let Ok(data) = mmap_input(context, file) else {
            // A library that appears here later changes what the link reads.
            bald_input_cache_state::note_miss(context.cache_recorder(), file);
            if !dir.as_os_str().is_empty() && !self.dirs.contains_key(dir) {
                let exists = context.resolve(dir).is_dir();
                if !exists {
                    bald_input_cache_state::note_miss(context.cache_recorder(), dir);
                }
                self.dirs.insert(dir.to_owned(), exists);
            }
            self.probes.insert(file.to_owned(), Probe::Unusable);
            return Ok(None);
        };
        // Another target's library is unusable whether or not it parses;
        // its header says so without transcoding or reading its tables.
        if let [0x7f, b'E', b'L', b'F', class, order, ..] = *data
            && let Some(&machine) = data.get(18..20).and_then(|bytes| <&[u8; 2]>::try_from(bytes).ok())
        {
            let big_endian = order == bald_elf_types::ELFDATA2MSB;
            let machine = if big_endian { u16::from_be_bytes(machine) } else { u16::from_le_bytes(machine) };
            if (machine, class == bald_elf_types::ELFCLASS32, big_endian) != self.target {
                return Ok(self.unusable(file));
            }
        }
        let data = if bald_input_elf32::needs_transcoding(data) {
            match bald_input_elf32::transcode(context.storage(), &file.to_string_lossy(), data) {
                Ok(data) => data,
                Err(_) => return Ok(self.unusable(file)),
            }
        } else {
            data
        };
        let label = file.to_string_lossy();
        let basename = file.file_name().unwrap_or_default().to_string_lossy();
        let (parsed, fresh) = match self.line_copy(file) {
            Some(library) => (Ok(library), false),
            None => (SharedObject::parse(context.storage(), label.into_owned(), &basename, data, false), true),
        };
        let Ok(mut library) = parsed else {
            return Ok(self.unusable(file));
        };
        if fresh && context.wraps_shared_references() {
            for reference in &mut library.refs {
                if !reference.versioned {
                    reference.name = context.shared_reference(reference.name);
                }
            }
            for (name, version) in &mut library.strong_undefs {
                if version.is_none() {
                    *name = context.shared_reference(name);
                }
            }
        }
        if (library.e_machine, library.elf32, library.big_endian) != self.target {
            return Ok(self.unusable(file));
        }
        if file.to_str().is_none() {
            context.native_sources().note(library.source_identity(), &library.name, file);
        }
        let compatible = self.compatible(&library);
        if !force && !compatible {
            self.probes.insert(file.to_owned(), Probe::Deferred(Box::new(library)));
            return Ok(None);
        }
        Ok(Some(Hit::New(self.accept(Box::new(library), file), compatible, file.to_owned())))
    }
    /// A library on the line found again through DT_NEEDED parses to the
    /// same tables: reuse them, with the fields its line position set reset
    /// to what a fresh read of the file gives. Its references are already
    /// wrapped.
    #[cfg(unix)]
    fn line_copy(&mut self, file: &Path) -> Option<SharedObject<'link>> {
        use std::os::unix::fs::MetadataExt;
        let context = self.input_context;
        if context.lld() {
            return None;
        }
        let identity = |path: &Path| std::fs::metadata(context.resolve(path)).ok().map(|m| (m.dev(), m.ino()));
        let target = identity(file)?;
        let line = self.line;
        let files = self.line_files.get_or_insert_with(|| {
            (line.iter())
                .map(|dso| {
                    let native = context.native_sources().get(dso.source_identity(), &dso.name);
                    identity(native.as_deref().unwrap_or(Path::new(&dso.name)))
                })
                .collect()
        });
        let index = files.iter().position(|&known| known == Some(target))?;
        let mut library = line[index].clone();
        library.name = file.to_string_lossy().into_owned();
        library.as_needed = false;
        library.copy_needed = false;
        library.copied_dependency = false;
        library.indirect = false;
        library.archive_mode = None;
        (library.rank, library.grouped) = (0, false);
        library.extraction_resolved = Default::default();
        Some(library)
    }
    #[cfg(not(unix))]
    fn line_copy(&mut self, _file: &Path) -> Option<SharedObject<'link>> {
        None
    }
    fn unusable(&mut self, file: &Path) -> Option<Hit<'link>> {
        self.probes.insert(file.to_owned(), Probe::Unusable);
        None
    }
    /// GNU ld names a library it loads for DT_NEEDED by the file it found.
    fn accept(&self, mut library: Box<SharedObject<'link>>, file: &Path) -> Box<SharedObject<'link>> {
        library.soname = file.file_name().unwrap_or_default().as_encoded_bytes().to_vec();
        library
    }
    /// `ldelf_vercheck` and its Linux rule: a library that needs
    /// `libfoo.so.N` while the line has another `libfoo.so.M`, or one that
    /// needs libraries but no libc, waits for the second pass.
    fn compatible(&self, library: &SharedObject<'_>) -> bool {
        if library.needed.is_empty() {
            return true;
        }
        if !library.needed.iter().any(|name| name.starts_with(b"libc.so")) {
            return false;
        }
        !library.needed.iter().any(|&name| {
            let Some(at) = (name.windows(4)).position(|window| window == b".so.") else {
                return false;
            };
            let prefix = &name[..at + 4];
            !name.contains(&b'/')
                && self.line.iter().any(|dso| {
                    let soname = dso.soname.as_slice();
                    let soname = soname.rsplit(|&byte| byte == b'/').next().unwrap_or(soname);
                    soname != name && soname.starts_with(prefix)
                })
        })
    }
}
/// Add weak-only indirect providers without producing direct dependencies.
pub fn bind_weak<'link>(
    files: &[bald_input_types::FileRef<'link>],
    libraries: &[SharedObject<'link>],
    dsos: &mut Vec<SharedObject<'link>>,
    indices: &mut Vec<usize>,
) {
    if libraries.is_empty() && !dsos.iter().any(|library| library.copied_dependency) {
        return;
    }
    // Tiny provider tables can reject most names before hashing them.
    let libraries: Vec<_> = libraries
        .iter()
        .chain(dsos.iter().filter(|library| library.copied_dependency))
        .map(|library| {
            let bounds = if library.defs.len() <= 16 {
                library
                    .defs
                    .keys()
                    .map(|name| name.len())
                    .fold((usize::MAX, 0), |(min, max), len| (min.min(len), max.max(len)))
            } else {
                (0, usize::MAX)
            };
            (library, bounds)
        })
        .collect();
    use rayon::iter::{IntoParallelRefIterator, ParallelIterator};
    // Membership only: the set's order never reaches the output.
    let mut weak: rustc_hash::FxHashSet<&[u8]> = files
        .par_iter()
        .flat_map_iter(|file| {
            let libraries = &libraries;
            file.symbols[file.first_global..].iter().enumerate().filter_map(move |(index, symbol)| {
                if !symbol.is_undef() || symbol.binding() != bald_elf_types::STB_WEAK {
                    return None;
                }
                let name = file
                    .gsym_meta
                    .get(index)
                    .and_then(|meta| file.strtab.get(symbol.st_name as usize..)?.get(..meta.len as usize))
                    .unwrap_or_else(|| file.sym_name(symbol));
                libraries
                    .iter()
                    .any(|&(library, (min, max))| (min..=max).contains(&name.len()) && library.defs.contains_key(name))
                    .then_some(name)
            })
        })
        .collect::<Vec<_>>()
        .into_iter()
        .collect();
    if weak.is_empty() {
        return;
    }
    // Few names are weak: their lengths reject most strong references
    // before their names are measured or hashed.
    let longest = weak.iter().map(|name| name.len()).max().unwrap_or(0);
    let mut lengths = vec![false; longest + 1];
    for name in &weak {
        lengths[name.len()] = true;
    }
    let strong: Vec<&[u8]> = files
        .par_iter()
        .flat_map_iter(|file| {
            let (weak, lengths) = (&weak, &lengths);
            let metadata = (file.gsym_meta.len() == file.symbols.len() - file.first_global).then_some(file.gsym_meta);
            (file.symbols[file.first_global..].iter().enumerate())
                .filter(|(_, symbol)| symbol.is_undef() && symbol.binding() != bald_elf_types::STB_WEAK)
                .filter(move |&(index, _)| {
                    metadata.is_none_or(|meta| lengths.get(meta[index].len as usize).copied().unwrap_or(false))
                })
                .map(|(_, symbol)| file.sym_name(symbol))
                .filter(move |name| weak.contains(name))
        })
        .collect();
    for name in strong {
        weak.remove(name);
    }
    if weak.is_empty() {
        return;
    }
    let providers: Vec<_> = libraries
        .into_iter()
        .map(|(library, _)| {
            let defs =
                library.defs.iter().filter(|(name, _)| weak.contains(*name)).map(|(&name, &symbol)| (name, symbol));
            let mut provider = library.with_defs(defs.collect());
            provider.indirect = true;
            provider.as_needed = true;
            provider.copied_dependency = false;
            provider
        })
        .collect();
    for provider in providers {
        indices.push(indices.iter().copied().max().unwrap_or(0).saturating_add(1));
        dsos.push(provider);
    }
}
