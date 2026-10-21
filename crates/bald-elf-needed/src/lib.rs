//! The libraries GNU ld loads for the DT_NEEDED entries of the shared
//! libraries on the line (ldelf.c's `ldelf_handle_dt_needed`).
//!
//! A shared library's own references are bound at load time, so GNU ld
//! finds what it needs the way the loader will and reads their symbols: an
//! executable then exports a definition such a library references, and
//! `--no-allow-shlib-undefined` and `--exclude-libs` see their references
//! and definitions. These libraries never bind the link's own references,
//! extract no archive member and add no DT_NEEDED entry: GNU ld loads them
//! after the command line's inputs, and only for this. ld.lld loads none.

mod paths;

use anyhow::Result;
use bald_args_elf::LinkArgs;
use bald_dynamic::SharedObject;
use bald_elf_types::Arch;
use bald_input_load::{InputContext, mmap_input};
use bald_layout_dyn_common::needed::{Found, NeededLibraries};
use rustc_hash::FxHashMap;
use std::collections::VecDeque;
use std::path::Path;

/// Where a DT_NEEDED entry came from: a library on the line or one loaded.
#[derive(Clone, Copy)]
enum By {
    Line(usize),
    Loaded(usize),
}

/// What opening a candidate path showed, kept so that a path is opened
/// once however many entries and passes try it.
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
    New(Box<SharedObject<'link>>, bool),
    Loaded(usize),
}

struct Search<'s, 'link> {
    input_context: &'s InputContext<'link>,
    line: &'s [&'s SharedObject<'link>],
    target: (u16, bool, bool),
    lib: &'static str,
    sysroot: String,
    rpath_link: String,
    rpath: String,
    environment: Vec<String>,
    /// The scripts' `SEARCH_DIR`s in the order GNU ld adds them: the `-T`
    /// scripts', the default script's unless one replaced it, then those
    /// of the scripts read as inputs. `-L` directories are not searched.
    search_dirs: Vec<String>,
    ld_so_conf: Option<Option<String>>,
    probes: FxHashMap<String, Probe<'link>>,
    /// Whether each directory a failed probe was in exists: a missing
    /// one is not probed again.
    dirs: FxHashMap<String, bool>,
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
    if args.elf.linking.ld_lld || !args.elf.checks_shlib_undefined() {
        return Ok(NeededLibraries::default());
    }
    search(input_context, args, dsos, |_| true)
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
    let found = search(input_context, args, dsos, |dso| {
        dso.copy_needed
            && dsos
                .iter()
                .position(|other| std::ptr::eq(*other, dso))
                .is_some_and(|index| kept[index])
    })?;
    let mut libraries = found.libraries;
    for library in &mut libraries {
        library.as_needed = true;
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
    let rpath_link = args.elf.dynamic.rpath_link.join(":");
    let rpath = paths::add_sysroot(&args.common.rpath.join(":"), &sysroot);
    let mut environment = Vec::new();
    if paths::native(arch) {
        let mut variables = vec!["LD_LIBRARY_PATH"];
        if rpath_link.is_empty() && rpath.is_empty() {
            variables.insert(0, "LD_RUN_PATH");
        }
        environment.extend(variables.into_iter().filter_map(|name| {
            std::env::var_os(name).map(|value| value.to_string_lossy().into_owned())
        }));
    }
    let default_dirs = if args.elf.script.replaces_default_script {
        Vec::new()
    } else {
        paths::default_dirs(arch, &sysroot)
    };
    let mut search = Search {
        input_context,
        line: dsos,
        target,
        lib: if target.1 { "lib" } else { "lib64" },
        rpath_link,
        rpath,
        environment,
        search_dirs: (args.elf.script.search_dirs.iter())
            .map(|dir| dir.to_string_lossy().into_owned())
            .chain(default_dirs)
            .chain(input_context.search_dirs())
            .collect(),
        sysroot,
        ld_so_conf: None,
        probes: FxHashMap::default(),
        dirs: FxHashMap::default(),
    };
    // GNU ld looks for an entry once, for the first library it keeps that
    // needs it. Which --as-needed library it keeps is known only later, so
    // with one on the line each library needing an entry has it looked
    // for, once per place the search depends on: the library's directory
    // ($ORIGIN) and DT_RUNPATH. `closure` then walks only what GNU ld does.
    let speculative = dsos.iter().any(|dso| dso.as_needed);
    let mut out = NeededLibraries {
        speculative,
        ..NeededLibraries::default()
    };
    let mut line_found: Vec<Vec<Found>> = dsos
        .iter()
        .map(|dso| Vec::with_capacity(dso.needed.len()))
        .collect();
    let mut queue: VecDeque<(&'link [u8], By)> = (dsos.iter().enumerate())
        .filter(|(_, dso)| seed(dso))
        .flat_map(|(index, dso)| dso.needed.iter().map(move |&name| (name, By::Line(index))))
        .collect();
    let mut seen: FxHashMap<(&[u8], String), Found> = FxHashMap::default();
    while let Some((name, by)) = queue.pop_front() {
        let parent = match by {
            By::Line(index) => dsos[index],
            By::Loaded(index) => &out.libraries[index],
        };
        let runpath: Vec<String> = (parent.runpath.iter())
            .map(|entry| String::from_utf8_lossy(entry).into_owned())
            .collect();
        let runpath = runpath.join(":");
        let place = if speculative {
            let dir = parent.name.rsplit_once('/').map_or("", |(dir, _)| dir);
            format!("{dir}\0{runpath}")
        } else {
            String::new()
        };
        let found = match seen.get(&(name, place.clone())) {
            Some(&found) => found,
            // One a library on the line answers to (by soname, or by the
            // name it was given) is not looked for.
            None if (dsos.iter())
                .any(|dso| dso.soname.as_slice() == name || dso.name.as_bytes() == name) =>
            {
                Found::Line
            }
            None => {
                let text = String::from_utf8_lossy(name).into_owned();
                if input_context.verbose() {
                    eprintln!("bald: {text} needed by {}", parent.name);
                }
                match search.find(&text, &parent.name, &runpath)? {
                    Some(Hit::Loaded(index)) => Found::Loaded(index),
                    Some(Hit::New(library, compatible)) => {
                        if input_context.verbose() {
                            eprintln!("bald: found {text} at {}", library.name);
                        }
                        let index = out.libraries.len();
                        (search.probes)
                            .insert(library.name.clone(), Probe::Loaded(index, compatible));
                        queue.extend(library.needed.iter().map(|&next| (next, By::Loaded(index))));
                        out.loaded.push(Vec::with_capacity(library.needed.len()));
                        out.libraries.push(*library);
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
    fn find(&mut self, name: &str, by: &str, runpath: &str) -> Result<Option<Hit<'link>>> {
        for force in [false, true] {
            let mut lists = vec![self.rpath_link.clone(), self.rpath.clone()];
            lists.extend(self.environment.iter().cloned());
            lists.push(paths::add_sysroot(runpath, &self.sysroot));
            for list in &lists {
                if let Some(found) = self.search_list(list, name, by, force)? {
                    return Ok(Some(found));
                }
            }
            if self.ld_so_conf.is_none() {
                self.ld_so_conf = Some(paths::ld_so_conf(self.input_context, &self.sysroot));
            }
            if let Some(Some(conf)) = self.ld_so_conf.clone()
                && let Some(found) = self.search_list(&conf, name, by, force)?
            {
                return Ok(Some(found));
            }
            for dir in self.search_dirs.clone() {
                if let Some(found) = self.try_in(&dir, &format!("{dir}/{name}"), force)? {
                    return Ok(Some(found));
                }
            }
        }
        Ok(None)
    }

    /// `ldelf_search_needed`: each directory of a colon-separated list, an
    /// empty one meaning the name as it is; an absolute name is tried as it
    /// is whatever the list.
    fn search_list(
        &mut self,
        list: &str,
        name: &str,
        by: &str,
        force: bool,
    ) -> Result<Option<Hit<'link>>> {
        if name.starts_with('/') {
            return self.try_in("", name, force);
        }
        if list.is_empty() {
            return Ok(None);
        }
        let origin = || {
            let path = if by.starts_with('/') {
                by.to_string()
            } else {
                let cwd = std::env::current_dir().unwrap_or_default();
                format!("{}/{by}", cwd.display())
            };
            path.rsplit_once('/')
                .map_or(path.clone(), |(dir, _)| dir.to_string())
        };
        for dir in list.split(':') {
            let file = if dir.is_empty() {
                name.to_string()
            } else {
                format!("{dir}/{name}")
            };
            let file = paths::expand_tokens(&file, &origin, self.lib);
            let dir = file.rsplit_once('/').map_or("", |(dir, _)| dir).to_string();
            if let Some(found) = self.try_in(&dir, &file, force)? {
                return Ok(Some(found));
            }
        }
        Ok(None)
    }

    /// `ldelf_try_needed`: a shared library for the output's target, which
    /// the first pass takes only if `compatible`.
    fn try_in(&mut self, dir: &str, file: &str, force: bool) -> Result<Option<Hit<'link>>> {
        match self.probes.remove(file) {
            Some(Probe::Unusable) => {
                self.probes.insert(file.to_string(), Probe::Unusable);
                return Ok(None);
            }
            Some(Probe::Loaded(index, compatible)) => {
                self.probes
                    .insert(file.to_string(), Probe::Loaded(index, compatible));
                return Ok((force || compatible).then_some(Hit::Loaded(index)));
            }
            Some(Probe::Deferred(library)) if force => {
                return Ok(Some(Hit::New(self.accept(library, file), false)));
            }
            Some(deferred) => {
                self.probes.insert(file.to_string(), deferred);
                return Ok(None);
            }
            None => {}
        }
        if self.dirs.get(dir) == Some(&false) {
            return Ok(None);
        }
        let context = self.input_context;
        let Ok(data) = mmap_input(context, Path::new(file)) else {
            // A library that appears here later changes what the link reads.
            bald_input_cache_state::note_miss(context.cache_recorder(), Path::new(file));
            if !dir.is_empty() && !self.dirs.contains_key(dir) {
                let exists = context.resolve(Path::new(dir)).is_dir();
                if !exists {
                    bald_input_cache_state::note_miss(context.cache_recorder(), Path::new(dir));
                }
                self.dirs.insert(dir.to_string(), exists);
            }
            self.probes.insert(file.to_string(), Probe::Unusable);
            return Ok(None);
        };
        let data = if bald_input_elf32::needs_transcoding(data) {
            match bald_input_elf32::transcode(context.storage(), file, data) {
                Ok(data) => data,
                Err(_) => return Ok(self.unusable(file)),
            }
        } else {
            data
        };
        let basename = file.rsplit('/').next().unwrap_or(file);
        let parsed =
            SharedObject::parse(context.storage(), file.to_string(), basename, data, false);
        let Ok(library) = parsed else {
            return Ok(self.unusable(file));
        };
        if (library.e_machine, library.elf32, library.big_endian) != self.target {
            return Ok(self.unusable(file));
        }
        let compatible = self.compatible(&library);
        if !force && !compatible {
            self.probes
                .insert(file.to_string(), Probe::Deferred(Box::new(library)));
            return Ok(None);
        }
        Ok(Some(Hit::New(
            self.accept(Box::new(library), file),
            compatible,
        )))
    }

    fn unusable(&mut self, file: &str) -> Option<Hit<'link>> {
        self.probes.insert(file.to_string(), Probe::Unusable);
        None
    }

    /// GNU ld names a library it loads for DT_NEEDED by the file it found.
    fn accept(
        &self,
        mut library: Box<SharedObject<'link>>,
        file: &str,
    ) -> Box<SharedObject<'link>> {
        library.soname = file.rsplit('/').next().unwrap_or(file).as_bytes().to_vec();
        library
    }

    /// `ldelf_vercheck` and its Linux rule: a library that needs
    /// `libfoo.so.N` while the line has another `libfoo.so.M`, or one that
    /// needs libraries but no libc, waits for the second pass.
    fn compatible(&self, library: &SharedObject<'_>) -> bool {
        if library.needed.is_empty() {
            return true;
        }
        if !library
            .needed
            .iter()
            .any(|name| name.starts_with(b"libc.so"))
        {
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
