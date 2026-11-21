//! Mach-O dynamic-library parsing and re-export discovery.

use anyhow::{Context, Result, bail};
use bald_input_load::{InputContext, mmap_input_opened};
use bald_input_storage::par_collect_ok;
use bald_macho_core::Arch;
use bald_macho_dylib::MachoDylib;
use bald_macho_input::MachoObject;
use bald_macho_load_types::DylibKind;
use bald_symbol_pattern::bytes::BytePattern;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

mod cache;
use bald_macho_dylib_search::{find_reexport_fallback, find_reexport_search, is_public_location, tbd_for_install_name};
mod cache_source;
use bald_macho_dylib_directives as directives;

/// Origin bytes, whether the dependency is required, and inherited hidden names.
type ReexportSource<'a> = (PathBuf, &'a [u8], bool, FxHashSet<Vec<u8>>);

pub struct DylibRequest<'a, 'link> {
    pub input_context: &'a InputContext<'link>,
    pub record_paths: bool,
    pub missing: Option<&'a std::sync::Mutex<Vec<PathBuf>>>,
    pub overrides: &'a [(String, PathBuf)],
    pub inputs: &'a [(PathBuf, DylibKind, bool, &'link [u8])],
    pub objects: &'a [MachoObject<'link>],
    pub target_cputype: i32,
    pub target_subtype: Option<i32>,
    pub platform: u32,
    /// The minimum OS version, packed: what `$ld$` directives match.
    pub min_os: u32,
    pub export_patterns: &'a [BytePattern],
    pub library_paths: &'a [PathBuf],
    pub framework_paths: &'a [PathBuf],
    pub no_default_search: bool,
    pub syslibroot: &'a [PathBuf],
    /// The output, when it is an executable: what `@executable_path` in a
    /// re-exported library's install name names.
    pub executable: Option<&'a Path>,
    pub runtime_paths: &'a [String],
    pub flat_namespace: bool,
    /// Re-exported stubs already located and parsed in this link.
    pub reexports: &'a bald_macho_reexport_memo::Memo,
    /// Diagnose every loaded unsafe library, including folded re-exports.
    pub app_extension_safe: bool,
    /// Link the public libraries a dylib re-exports directly, as ld64 does
    /// unless `-no_implicit_dylibs`; see `is_public_location`.
    pub implicit_dylibs: bool,
    /// Names to keep from the stubs as though an object imported them:
    /// `-u` and the export lists' plain names.
    pub roots: &'a [&'a [u8]],
}

pub struct ParsedDylibs {
    /// The inputs' dylibs, then the public libraries they re-export, by
    /// install name.
    pub dylibs: Vec<MachoDylib>,
    pub dependency_paths: Vec<PathBuf>,
    /// For each re-exported public library after the inputs, the input
    /// that re-exports it.
    pub implicit_parents: Vec<usize>,
    /// Earlier re-export owners of explicit inputs, for symbol precedence.
    pub early_reexports: Option<Box<FxHashMap<usize, usize>>>,
    /// Synthetic providers whose references fulfil an explicit library input.
    pub previous_dylibs: Vec<bald_macho_types::PreviousDylib>,
}

pub fn parse(request: DylibRequest<'_, '_>) -> Result<ParsedDylibs> {
    cache::parse(request)
}

fn parse_uncached(request: DylibRequest<'_, '_>, closed: &AtomicBool) -> Result<ParsedDylibs> {
    parse_inner::<false>(request, closed)
}

/// Resolve library ownership for lazy archive definitions before extraction.
/// No final import scan is needed; retain just the borrowed candidate names.
pub fn parse_exports<'a>(
    request: DylibRequest<'_, '_>,
    needed: impl Iterator<Item = &'a [u8]> + Clone,
) -> Result<ParsedDylibs> {
    let mut parsed = parse_inner::<true>(request, &AtomicBool::new(false))?;
    retain_candidates(&mut parsed.dylibs, needed);
    Ok(parsed)
}

/// Bound the temporary index by the smaller side of the intersection.
fn retain_candidates<'a>(dylibs: &mut [MachoDylib], needed: impl Iterator<Item = &'a [u8]> + Clone) {
    let offered = dylibs.iter().map(|dylib| dylib.exports.len()).sum::<usize>();
    if offered <= 4 && retain_small_candidates(dylibs, needed.clone(), offered) {
        return;
    }
    let requested = needed.clone().count();
    let mut keep = FxHashSet::with_capacity_and_hasher(offered.min(requested), Default::default());
    if requested <= offered {
        keep.extend(needed);
    } else {
        let mut exports = FxHashSet::with_capacity_and_hasher(offered, Default::default());
        exports.extend(dylibs.iter().flat_map(|dylib| dylib.exports.iter().map(Vec::as_slice)));
        keep.extend(needed.filter(|name| exports.contains(*name)));
    }
    for dylib in dylibs {
        let own = dylib.own_exports;
        dylib.own_exports = dylib.exports.iter().take(own).filter(|name| keep.contains(name.as_slice())).count();
        dylib.exports.retain(|name| keep.contains(name.as_slice()));
        dylib.weak_exports.retain(|name| keep.contains(name.as_slice()));
    }
}

/// The common tiny-library probe needs no temporary hash tables.
fn retain_small_candidates<'a>(
    dylibs: &mut [MachoDylib],
    needed: impl Iterator<Item = &'a [u8]>,
    offered: usize,
) -> bool {
    let mut keep = [None; 4];
    let mut kept = 0;
    {
        let mut names = [&[][..]; 4];
        for (slot, name) in names.iter_mut().zip(dylibs.iter().flat_map(|d| &d.exports)) {
            *slot = name.as_slice();
        }
        // The normal parser keeps weak names among exports. Preserve the
        // general intersection's behavior even for a row that does not.
        if offered != 0
            && dylibs.iter().flat_map(|d| &d.weak_exports).any(|name| !names[..offered].contains(&name.as_slice()))
        {
            return false;
        }
        if offered != 0 {
            // Ignore the usual leading mangling punctuation. This is only
            // a rejection filter; collisions still compare complete names.
            let bit = |name: &[u8]| 1u64 << u32::from(name.get(1).copied().unwrap_or(0) & 63);
            let mask = names[..offered].iter().fold(0, |mask, name| mask | bit(name));
            needed.for_each(|name| {
                if mask & bit(name) != 0 && names[..offered].contains(&name) && !keep[..kept].contains(&Some(name)) {
                    keep[kept] = Some(name);
                    kept += 1;
                }
            });
        }
    }
    for dylib in dylibs {
        let wanted = |name: &Vec<u8>| keep[..kept].contains(&Some(name.as_slice()));
        dylib.own_exports = dylib.exports.iter().take(dylib.own_exports).filter(|name| wanted(name)).count();
        dylib.exports.retain(wanted);
        dylib.weak_exports.retain(wanted);
    }
    true
}

fn parse_inner<const EARLY: bool>(request: DylibRequest<'_, '_>, closed: &AtomicBool) -> Result<ParsedDylibs> {
    let DylibRequest {
        input_context,
        record_paths,
        missing,
        overrides,
        inputs,
        objects,
        target_cputype,
        target_subtype,
        platform,
        min_os,
        export_patterns,
        syslibroot,
        library_paths,
        framework_paths,
        no_default_search,
        executable,
        runtime_paths,
        flat_namespace,
        reexports,
        app_extension_safe,
        implicit_dylibs,
        roots,
    } = request;
    let public = |name: &str| implicit_dylibs && is_public_location(name);
    let arch = if EARLY {
        Arch::from_cputype(target_cputype)
    } else {
        objects.first().and_then(|object| Arch::from_cputype(object.cputype))
    };
    let arch_name = arch.map(|arch| match arch {
        Arch::Arm64 => "arm64",
        Arch::X86_64 => "x86_64",
    });

    let target = arch_name.map(|arch| format!("{arch}-{}", bald_macho_tbd_syntax::platform_name(platform)));
    let arch_name = target.as_deref();
    // For large stubs, subtract object definitions from their undefined names
    // so the parser sees only imports a dylib could actually satisfy.
    let stub_bytes = inputs
        .iter()
        .filter(|(_, kind, _, _)| matches!(kind, DylibKind::Tbd))
        .map(|(_, _, _, data)| data.len())
        .sum::<usize>();
    let resolve_stub_imports = bald_performance_policy::macho::PRODUCTION.filter_stub_definitions(stub_bytes);
    let mut alias_roots = Vec::new();
    for object in objects.iter().filter(|object| object.has_indirect_symbols) {
        alias_roots.extend(
            object
                .symbols
                .iter()
                .filter(|s| !s.is_stab() && s.is_ext() && s.n_type_field() == bald_macho_types::N_INDR)
                .map(|s| object.indirect_target(s)),
        );
    }
    let roots = if alias_roots.is_empty() {
        roots
    } else {
        alias_roots.extend_from_slice(roots);
        &alias_roots
    };
    // Without any import, only a stub's metadata matters.
    let metadata_only = !EARLY
        && export_patterns.is_empty()
        && roots.is_empty()
        && !objects.par_iter().any(|object| {
            (object.symbols.iter())
                .any(|symbol| !symbol.is_stab() && symbol.is_ext() && symbol.is_undef() && !symbol.is_common())
        });

    let memo_context = bald_macho_reexport_memo::Context {
        syslibroot: syslibroot.to_vec(),
        library_paths: library_paths.to_vec(),
        framework_paths: framework_paths.to_vec(),
        no_default_search,
        arch: arch_name.map(str::to_owned),
        metadata_only,
    };
    let replay = |misses: &[PathBuf]| bald_macho_reexport_memo::replay(input_context.cache_recorder(), missing, misses);
    let search = bald_macho_driver_paths::Search {
        missing,
        syslibroot,
        dylibs_first: true,
        no_defaults: no_default_search,
        print: false,
    };
    // Whether a library a stub inlines is found outside it, by `-L`/`-F` or the SDK.
    let outside = |name: &str, exists: &dyn Fn(&Path) -> bool| {
        find_reexport_search(name, library_paths, framework_paths, &search, exists).is_some()
            || tbd_for_install_name(syslibroot, name, exists).is_some()
    };
    let external_search = |name: &str| {
        let (found, misses) = bald_macho_reexport_memo::noting(|exists| outside(name, exists));
        bald_macho_reexport_memo::External { misses, found }
    };
    // Parsing is parallel, but collection stays ordered because the position
    // is the dylib ordinal used by every bind.
    let pending = inputs.par_iter().map(|(path, kind, _, data)| -> anyhow::Result<_> {
        let parse_bytes = |path: &Path, data: &[u8], implicit: bool| -> anyhow::Result<_> {
            if bald_macho_dylib::is_tbd(data) {
                if implicit {
                    return bald_macho_dylib::parse_tbd_implicit(path, data, arch_name, metadata_only)
                        .map_err(bald_error::Error::into_anyhow);
                }
                return bald_macho_tbd_cache::parse(input_context, path, data, arch_name, metadata_only)
                    .map_err(bald_error::Error::into_anyhow);
            }
            let name = path.display().to_string();
            let (dependencies, minimum) = bald_macho_dylib_search::binary_dependencies_with_minimum(
                data,
                &name,
                target_cputype,
                target_subtype,
                platform,
                flat_namespace,
            )?;
            let mut dylib = bald_macho_dylib::parse_dylib_bytes(&name, data, target_cputype, target_subtype)
                .map_err(bald_error::Error::into_anyhow)?;
            dylib.reexported.extend(dependencies);
            if minimum > min_os {
                let version = |v: u32| format!("{}.{}.{}", v >> 16, v >> 8 & 255, v & 255);
                dylib.warnings.push(format!(
                    "{name} has version {}, which is newer than target minimum of {}",
                    version(minimum),
                    version(min_os),
                ));
            }
            Ok(dylib)
        };
        let mut dylib = parse_bytes(path, data, false)?;
        let directive_target = directives::Target { platform, min_os };
        let external_inline = |name: &str| {
            // Inline resolution now observes live search paths; such a row
            // cannot use the self-contained-stub resolved cache.
            closed.store(false, Ordering::Relaxed);
            if overrides.iter().any(|(install, path)| install == name && path.is_file()) {
                return true;
            }
            if name.starts_with('@') {
                let external = external_search(name);
                replay(&external.misses);
                return external.found;
            }
            let external = reexports.external(&memo_context, name, || external_search(name));
            replay(&external.misses);
            external.found
        };
        // Search for every library the stub inlines at once; the walk
        // through them below replays each answer in order.
        (dylib.inlined.par_iter())
            .filter(|inlined| inlined.reexported && !inlined.install_name.starts_with('@'))
            .for_each(|inlined| {
                reexports.external(&memo_context, &inlined.install_name, || external_search(&inlined.install_name));
            });
        let (libraries, hidden, redirected) = prepare_stub(&mut dylib, directive_target, &public, &external_inline);
        // A re-export's search after `-dylib_file`: `-L`/`-F`, the SDK, then relative to its source.
        let locate = |install_name: &str, (from, from_data): (&Path, &[u8]), exists: &dyn Fn(&Path) -> bool| {
            find_reexport_search(install_name, library_paths, framework_paths, &search, exists)
                .or_else(|| tbd_for_install_name(syslibroot, install_name, exists))
                .or_else(|| {
                    let from = (from, from_data, target_cputype, target_subtype);
                    find_reexport_fallback(syslibroot, install_name, from, executable, runtime_paths, arch_name, exists)
                })
        };
        // Locate, canonicalize and parse the direct re-exports in parallel,
        // once per link. The walk below still maps each in order, replays
        // its missed probes, and takes the parse only for the same bytes.
        // Each is opened here too, since opens dominate the walk.
        let mut prefetched: FxHashMap<_, _> = (dylib.reexported.par_iter())
            .filter(|name| !name.starts_with('@') && !overrides.iter().any(|(install, _)| install == *name))
            .filter_map(|name| {
                let located = reexports.located(&memo_context, name, || {
                    let (stub, misses) = bald_macho_reexport_memo::noting(|exists| locate(name, (path, data), exists));
                    let stub = stub?;
                    let identity = std::fs::canonicalize(&stub).unwrap_or_else(|_| stub.clone());
                    let parsed = (std::fs::read(&stub).ok().filter(|bytes| bald_macho_dylib::is_tbd(bytes)))
                        .and_then(|bytes| Some((parse_bytes(&stub, &bytes, true).ok()?, bytes)));
                    Some(bald_macho_reexport_memo::Located { misses, stub, identity, parsed })
                })?;
                let file = bald_input_load::open_input_early(input_context, &located.stub);
                Some((name.clone(), (located, file)))
            })
            .collect();
        let mut dependency_paths = Vec::new();
        let mut implicit: Vec<(MachoDylib, bool)> = libraries.into_iter().map(|library| (library, true)).collect();
        // Each re-exported install name, the index in `implicit` of
        // the library re-exporting it (None: the input itself), and the
        // index in `froms` of the file re-exporting it.
        let mut queue: Vec<(String, Option<usize>, usize)> =
            (dylib.reexported.drain(..)).map(|name| (name, None, 0)).collect();
        // The loader classifies DylibKind from bytes, not file extensions.
        // Text-stub promises stay required through binary intermediates.
        let mut froms: Vec<ReexportSource<'_>> = Vec::new();
        if !queue.is_empty() {
            froms.push((path.clone(), data, matches!(kind, DylibKind::Tbd), hidden));
        }
        if !queue.is_empty() {
            closed.store(false, Ordering::Relaxed);
        }
        let mut seen: FxHashSet<(PathBuf, Option<usize>)> = Default::default();
        while let Some((install_name, owner, from)) = queue.pop() {
            let replacement =
                overrides.iter().rev().find(|(name, _)| name == &install_name).map(|(_, path)| path.clone());
            let exists = |path: &Path| {
                let found = bald_input_probe::exists(input_context.cache_recorder(), path);
                if !found && let Some(missing) = missing {
                    missing.lock().unwrap().push(path.to_owned());
                }
                found
            };
            let replacement = replacement.filter(|path| {
                if path.is_file() && std::fs::File::open(path).is_ok() {
                    return true;
                }
                eprintln!(
                    "bald: warning: ignoring -dylib_file option {install_name}:{}: cannot open replacement",
                    path.display()
                );
                false
            });
            let explicit = replacement.is_some();
            let (direct, early) = match (from == 0 && !explicit).then(|| prefetched.get_mut(&install_name)).flatten() {
                Some((direct, file)) => (Some(Arc::clone(direct)), file.take()),
                None => (None, None),
            };
            let direct = direct.as_deref();
            if let Some(direct) = direct {
                replay(&direct.misses);
            }
            let Some(stub) = replacement.or_else(|| direct.map(|direct| direct.stub.clone())).or_else(|| {
                let (from_path, from_data, _, _) = &froms[from];
                locate(&install_name, (from_path.as_path(), *from_data), &exists)
            }) else {
                if !froms[from].2 && !flat_namespace {
                    continue;
                }
                bail!("{}: unable to locate re-export with install name {install_name}", froms[from].0.display());
            };
            let identity = match direct {
                Some(direct) => direct.identity.clone(),
                None => std::fs::canonicalize(&stub).unwrap_or_else(|_| stub.clone()),
            };
            if !seen.insert((identity, owner)) {
                continue;
            }
            let nested = mmap_input_opened(input_context, &stub, early).and_then(|data| {
                let parsed = match direct.and_then(|direct| direct.parsed.as_ref()) {
                    Some((parsed, bytes)) if bytes == data => parsed.clone(),
                    _ => parse_bytes(&stub, data, true)?,
                };
                Ok((parsed, bald_macho_dylib::is_tbd(data), data))
            });
            let (mut nested, is_tbd, nested_data) = match nested {
                Ok(nested) => nested,
                Err(error) if explicit => {
                    return Err(error).with_context(|| format!("-dylib_file {install_name}:{}", stub.display()));
                }
                Err(error) if froms[from].2 || flat_namespace => {
                    return Err(error)
                        .with_context(|| format!("{}: loading re-export {install_name}", froms[from].0.display()));
                }
                Err(_) => continue,
            };
            let is_public = public(&nested.install_name);
            let (libraries, mut hidden, _) = prepare_stub(&mut nested, directive_target, &public, &external_inline);
            implicit.extend(libraries.into_iter().map(|library| (library, true)));
            if !is_public {
                let inherited = &froms[from].3;
                nested.own_exports =
                    nested.exports.iter().take(nested.own_exports).filter(|n| !inherited.contains(*n)).count();
                nested.exports.retain(|name| !inherited.contains(name));
                nested.weak_exports.retain(|name| !inherited.contains(name));
                hidden.extend(inherited.iter().cloned());
            }
            let reexported = std::mem::take(&mut nested.reexported);
            if !reexported.is_empty() {
                let required = froms[from].2 || is_tbd;
                froms.push((stub.clone(), nested_data, required, hidden));
            }
            let nested_from = froms.len().saturating_sub(1);
            if record_paths {
                dependency_paths.push(stub);
            }
            let owner = if is_public && nested.allowable_clients.is_empty() {
                nested.own_exports = nested.exports.len();
                if let Some(index) = implicit.iter().position(|(lib, _)| lib.install_name == nested.install_name) {
                    bald_macho_dylib_merge::merge(&mut implicit[index].0, nested);
                    Some(index)
                } else {
                    implicit.push((nested, is_tbd));
                    Some(implicit.len() - 1)
                }
            } else {
                let into = match owner {
                    Some(index) => &mut implicit[index].0,
                    None => &mut dylib,
                };
                if app_extension_safe && nested.app_extension_unsafe {
                    into.warnings
                        .push(format!("using '-application_extension' with unsafe dylib: {}", nested.install_name));
                }
                into.warnings.append(&mut nested.warnings);
                let strong = strong_own_exports(into, &nested.weak_exports);
                nested.weak_exports.retain(|name| !strong.contains(name.as_slice()));
                let strong = strong_own_exports(into, &nested.thread_local_exports);
                nested.thread_local_exports.retain(|name| !strong.contains(name));
                into.thread_local_exports.append(&mut nested.thread_local_exports);
                into.exports.append(&mut nested.exports);
                into.weak_exports.append(&mut nested.weak_exports);
                owner
            };
            queue.extend(reexported.into_iter().map(|name| (name, owner, nested_from)));
        }
        Ok((dylib, implicit, dependency_paths, redirected))
    });
    let mut result = ParsedDylibs {
        dylibs: Vec::with_capacity(inputs.len()),
        dependency_paths: Vec::new(),
        implicit_parents: Vec::new(),
        early_reexports: None,
        previous_dylibs: Vec::new(),
    };
    let mut implicit = Vec::new();
    for (parent, (dylib, libraries, paths, redirected)) in par_collect_ok(pending)?.into_iter().enumerate() {
        result.dylibs.push(dylib);
        result.dependency_paths.extend(paths);
        implicit
            .extend(libraries.into_iter().enumerate().map(|(index, library)| (library, parent, index < redirected)));
    }
    // As ld64 orders them: after the inputs, by install name, each once.
    implicit.sort_by(|((left, _), _, _), ((right, _), _, _)| left.install_name.cmp(&right.install_name));
    let mut is_stub: Vec<bool> = if EARLY {
        Vec::new()
    } else {
        (inputs.iter()).map(|(_, kind, _, _)| matches!(kind, DylibKind::Tbd)).collect()
    };
    for ((library, tbd), parent, previous) in implicit {
        let symbols = previous.then(|| library.exports.clone());
        let found = (!previous)
            .then(|| result.dylibs.iter().position(|dylib| dylib.install_name == library.install_name))
            .flatten();
        let provider = if let Some(index) = found {
            if index < inputs.len() && parent < index {
                closed.store(false, Ordering::Relaxed);
                result
                    .early_reexports
                    .get_or_insert_with(Default::default)
                    .entry(index)
                    .and_modify(|old| *old = (*old).min(parent))
                    .or_insert(parent);
            }
            bald_macho_dylib_merge::merge(&mut result.dylibs[index], library);
            index
        } else {
            result.dylibs.push(library);
            result.implicit_parents.push(parent);
            if !EARLY {
                is_stub.push(tbd);
            }
            result.dylibs.len() - 1
        };
        if let Some(symbols) = symbols {
            result.previous_dylibs.push(bald_macho_types::PreviousDylib { provider, parent, symbols });
        }
    }
    if !EARLY && !metadata_only {
        keep_imported_exports(&mut result.dylibs, &is_stub, (objects, roots), resolve_stub_imports, export_patterns);
    }
    Ok(result)
}

/// Apply directives after recording public locations, and process every stub's
/// inline documents with the same external-search precedence.
fn prepare_stub(
    dylib: &mut MachoDylib,
    target: directives::Target,
    public: &impl Fn(&str) -> bool,
    external: &impl Fn(&str) -> bool,
) -> (Vec<MachoDylib>, FxHashSet<Vec<u8>>, usize) {
    let locations: Vec<_> =
        dylib.inlined.iter().map(|lib| (lib.install_name.clone(), public(&lib.install_name))).collect();
    let (mut implicit, hidden) = directives::apply_with_hidden(dylib, target);
    let redirected = implicit.len();
    if let Some(first) = dylib.inlined.first() {
        dylib.own_exports = first.exports.start;
    }
    let strong =
        if dylib.inlined.is_empty() { FxHashSet::default() } else { strong_own_exports(dylib, &dylib.weak_exports) };
    for (inlined, (original, public)) in std::mem::take(&mut dylib.inlined).into_iter().zip(locations).rev() {
        let external = inlined.reexported && external(&original);
        if !inlined.reexported || external {
            dylib.exports.drain(inlined.exports);
            dylib.weak_exports.drain(inlined.weak_exports);
            if external {
                dylib.reexported.push(original);
            }
        } else if !inlined.allowable_clients && public {
            implicit.push(split_inlined(dylib, inlined));
        }
    }
    if !strong.is_empty() {
        dylib.weak_exports.retain(|name| !strong.contains(name.as_slice()));
    }
    (implicit, hidden, redirected)
}

/// Move a library a stub inlines out of the stub, into a dylib of its own.
fn split_inlined(stub: &mut MachoDylib, inlined: bald_macho_dylib::Inlined) -> MachoDylib {
    let exports: Vec<Vec<u8>> = stub.exports.drain(inlined.exports).collect();
    MachoDylib {
        app_extension_unsafe: stub.app_extension_unsafe,
        warnings: Vec::new(),
        dead_strippable: false,
        thread_local_exports: stub.thread_local_exports.iter().filter(|name| exports.contains(name)).cloned().collect(),
        install_name: inlined.install_name,
        own_exports: exports.len(),
        exports,
        weak_exports: stub.weak_exports.drain(inlined.weak_exports).collect(),
        reexported: Vec::new(),
        compatibility_version: inlined.compatibility_version,
        current_version: inlined.current_version,
        inlined: Vec::new(),
        allowable_clients: Vec::new(),
    }
}

/// Trim each stub's exports to the names some object imports, less, for
/// large stubs, the ones some object defines. Stubs export a few thousand
/// names and a debug Rust link imports millions, so the stubs' names are
/// the table and each object's references probe it, with the hashes
/// computed when the objects were parsed. Building a set of the imports
/// instead took 25 ms of a 320 ms link.
fn keep_imported_exports(
    dylibs: &mut [MachoDylib],
    is_stub: &[bool],
    (objects, roots): (&[MachoObject], &[&[u8]]),
    subtract_definitions: bool,
    patterns: &[BytePattern],
) {
    const IMPORTED: u8 = 1;
    const DEFINED: u8 = 2;
    // Each distinct stub export, and each stub export's distinct id.
    let mut table: hashbrown::HashTable<(u64, usize, usize)> = hashbrown::HashTable::new();
    let mut ids: Vec<Vec<u32>> = Vec::with_capacity(dylibs.len());
    let mut distinct = 0u32;
    for (index, dylib) in dylibs.iter().enumerate() {
        if !is_stub.get(index).copied().unwrap_or(false) {
            ids.push(Vec::new());
            continue;
        }
        let mut row = Vec::with_capacity(dylib.exports.len());
        for (export, name) in dylib.exports.iter().enumerate() {
            let hash = bald_name_table::hash_bytes(name);
            let found = table.find(hash, |&(_, d, e)| dylibs[d].exports[e] == *name);
            let id = match found {
                // A stub may list a name twice; its row is still being built.
                Some(&(_, d, e)) if d == index => row[e],
                Some(&(_, d, e)) => ids[d][e],
                None => {
                    table.insert_unique(hash, (hash, index, export), |&(hash, _, _)| hash);
                    distinct += 1;
                    distinct - 1
                }
            };
            row.push(id);
        }
        ids.push(row);
    }
    let marks: Vec<AtomicU8> = (0..distinct).map(|_| AtomicU8::new(0)).collect();
    let find = |name: &[u8], hash: u64| {
        table.find(hash, |&(_, d, e)| dylibs[d].exports[e] == name).map(|&(_, d, e)| ids[d][e] as usize)
    };
    let objc_stubs = AtomicBool::new(false);
    objects.par_iter().for_each(|object| {
        for symbol in &object.symbols {
            if symbol.is_stab() || !symbol.is_ext() {
                continue;
            }
            let undefined = symbol.is_undef() && !symbol.is_common();
            let defined = subtract_definitions && symbol.is_defined_sect();
            if !undefined && !defined {
                continue;
            }
            let (name, hash) = object.sym_name_hashed(symbol);
            if undefined && name.starts_with(b"_objc_msgSend$") {
                objc_stubs.store(true, Ordering::Relaxed);
            }
            if let Some(id) = find(name, hash) {
                let mark = if undefined { IMPORTED } else { DEFINED };
                marks[id].fetch_or(mark, Ordering::Relaxed);
            }
        }
    });
    for root in roots {
        if let Some(id) = find(root, bald_name_table::hash_bytes(root)) {
            marks[id].fetch_or(IMPORTED, Ordering::Relaxed);
        }
    }
    if !patterns.is_empty() {
        let patterns = bald_symbol_pattern::bytes::PatternSet::new(patterns);
        for &(hash, d, e) in &table {
            let name = &dylibs[d].exports[e];
            if patterns.matches(name)
                && let Some(id) = find(name, hash)
            {
                marks[id].fetch_or(IMPORTED, Ordering::Relaxed);
            }
        }
    }
    // Selector stubs call the dispatcher itself, which no object names.
    let dispatcher = (objc_stubs.load(Ordering::Relaxed))
        .then(|| find(b"_objc_msgSend", bald_name_table::hash_bytes(b"_objc_msgSend")))
        .flatten();
    let keep: Vec<bool> = (marks.iter().enumerate())
        .map(|(id, mark)| Some(id) == dispatcher || mark.load(Ordering::Relaxed) == IMPORTED)
        .collect();
    for (dylib, row) in dylibs.iter_mut().zip(&ids) {
        if row.is_empty() {
            continue;
        }
        let own = dylib.own_exports;
        dylib.own_exports = (row[..own.min(row.len())].iter()).filter(|&&id| keep[id as usize]).count();
        let mut position = 0;
        dylib.exports.retain(|_| {
            position += 1;
            keep[row[position - 1] as usize]
        });
    }
}

/// Own strong exports outrank weak copies reexported by this library.
pub fn strong_own_exports(dylib: &MachoDylib, candidates: &[Vec<u8>]) -> FxHashSet<Vec<u8>> {
    if candidates.is_empty() {
        return FxHashSet::default();
    }
    let own = dylib.inlined.first().map_or(dylib.own_exports, |lib| lib.exports.start).min(dylib.exports.len());
    let weak_end = dylib.inlined.first().map_or(dylib.weak_exports.len(), |lib| lib.weak_exports.start);
    let weak: FxHashSet<&[u8]> = dylib.weak_exports[..weak_end].iter().map(Vec::as_slice).collect();
    let candidates: FxHashSet<&[u8]> = candidates.iter().map(Vec::as_slice).collect();
    dylib.exports[..own]
        .iter()
        .filter(|name| candidates.contains(name.as_slice()) && !weak.contains(name.as_slice()))
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stub(exports: &[&[u8]]) -> MachoDylib {
        MachoDylib {
            app_extension_unsafe: false,
            warnings: Vec::new(),
            dead_strippable: false,
            thread_local_exports: Vec::new(),
            install_name: "/usr/lib/libstub.dylib".into(),
            exports: exports.iter().map(|name| name.to_vec()).collect(),
            weak_exports: Vec::new(),
            reexported: Vec::new(),
            compatibility_version: 0x1_0000,
            current_version: 0x1_0000,
            own_exports: exports.len(),
            inlined: Vec::new(),
            allowable_clients: Vec::new(),
        }
    }

    /// ld64's public locations: `/usr/lib` itself, and a framework's own
    /// binary at the top of `/System/Library/Frameworks`.
    #[test]
    fn public_locations_follow_ld64() {
        for path in [
            "/usr/lib/libobjc.A.dylib",
            "/System/Library/Frameworks/Foo.framework/Versions/A/Foo",
            "/System/Library/Frameworks/Foo.framework/Foo",
        ] {
            assert!(is_public_location(path), "{path}");
        }
        for path in [
            "/usr/lib/system/libsystem_c.dylib",
            "/usr/local/lib/libx.dylib",
            "/System/Library/Frameworks/Foo.framework/Resources/libBar.dylib",
            "/System/Library/Frameworks/Foo.framework/Frameworks/Bar.framework/Bar",
            "/System/Library/Frameworks/Foo.framework/Frameworks/Xfoo.framework/XFoo",
            "/System/Library/PrivateFrameworks/P.framework/P",
        ] {
            assert!(!is_public_location(path), "{path}");
        }
    }

    /// A stub may list a name twice, and two stubs may share one; with no
    /// object importing anything, every stub export is dropped, while a
    /// binary dylib's are left alone.
    #[test]
    fn repeated_names_and_binary_dylibs() {
        let mut dylibs = vec![stub(&[b"_a", b"_b", b"_a"]), stub(&[b"_b", b"_c"]), stub(&[b"_d"])];
        keep_imported_exports(&mut dylibs, &[true, true, false], (&[], &[]), false, &[]);
        assert!(dylibs[0].exports.is_empty());
        assert!(dylibs[1].exports.is_empty());
        assert_eq!(dylibs[2].exports, [b"_d".to_vec()]);
    }

    #[test]
    fn candidate_intersection_preserves_weak_and_reexport_ownership_on_both_index_routes() {
        for padding in [false, true] {
            let mut library = stub(&[b"_own", b"_weak", b"_reexport", b"_own"]);
            library.own_exports = 2;
            library.weak_exports = vec![b"_weak".to_vec(), b"_unused_weak".to_vec()];
            let mut needed = vec![b"_weak".as_slice(), b"_reexport"];
            if padding {
                needed.extend([b"_missing1".as_slice(), b"_missing2", b"_missing3", b"_weak"]);
            }
            retain_candidates(std::slice::from_mut(&mut library), needed.iter().copied());
            assert_eq!(library.exports, [b"_weak".to_vec(), b"_reexport".to_vec()]);
            assert_eq!(library.weak_exports, [b"_weak".to_vec()]);
            assert_eq!(library.own_exports, 1);
        }
    }

    #[test]
    fn tiny_candidates_preserve_duplicates_weak_names_and_byte_collisions() {
        let exports: &[&[u8]] = &[b"", b"_a", b"_a", b"\xff\0"];
        for (needed, expected, own, weak) in [
            (vec![], vec![], 0, vec![]),
            (vec![b"_a".as_slice(), b"_a", b"_missing"], vec![b"_a".as_slice(), b"_a"], 1, vec![b"_a".as_slice()]),
            (vec![b"".as_slice(), b"\xff\0"], vec![b"".as_slice(), b"\xff\0"], 1, vec![b"\xff\0".as_slice()]),
            (vec![b"\x80\0".as_slice()], vec![], 0, vec![]),
        ] {
            let mut library = stub(exports);
            library.own_exports = 2;
            library.weak_exports = vec![b"_a".to_vec(), b"\xff\0".to_vec()];
            assert!(retain_small_candidates(std::slice::from_mut(&mut library), needed.into_iter(), 4));
            assert_eq!(library.exports.iter().map(Vec::as_slice).collect::<Vec<_>>(), expected);
            assert_eq!(library.own_exports, own);
            assert_eq!(library.weak_exports.iter().map(Vec::as_slice).collect::<Vec<_>>(), weak);
        }
    }

    #[test]
    fn tiny_candidates_decline_orphan_weak_rows_and_skip_empty_demand_scans() {
        for needed in [vec![b"_orphan".as_slice()], vec![b"_orphan".as_slice(), b"_missing1", b"_missing2"]] {
            let mut library = stub(&[b"_a", b"_b"]);
            library.weak_exports = vec![b"_orphan".to_vec()];
            assert!(!retain_small_candidates(std::slice::from_mut(&mut library), needed.iter().copied(), 2));
            assert_eq!(library.exports.len(), 2);
            retain_candidates(std::slice::from_mut(&mut library), needed.iter().copied());
            assert!(library.exports.is_empty());
            assert_eq!(library.weak_exports, if needed.len() <= 2 { vec![b"_orphan".to_vec()] } else { vec![] });
        }
        let mut library = stub(&[]);
        library.weak_exports = vec![b"_orphan".to_vec()];
        let unvisited = std::iter::from_fn(|| -> Option<&[u8]> { panic!("empty exporters must not scan demand") });
        assert!(retain_small_candidates(std::slice::from_mut(&mut library), unvisited, 0));
        assert!(library.weak_exports.is_empty());
        assert_eq!(library.own_exports, 0);
    }
}
