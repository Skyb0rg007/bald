//! Mach-O dynamic-library parsing and re-export discovery.

use anyhow::{Context, Result};
use bald_input_load::{InputContext, mmap_input};
use bald_input_storage::par_collect_ok;
use bald_macho_core::Arch;
use bald_macho_driver_load::DylibKind;
use bald_macho_dylib::MachoDylib;
use bald_macho_input::MachoObject;

pub struct DylibRequest<'a, 'link> {
    pub input_context: &'a InputContext<'link>,
    pub record_paths: bool,
    pub overrides: &'a [(String, std::path::PathBuf)],
    pub inputs: &'a [(std::path::PathBuf, DylibKind, bool, &'link [u8])],
    pub objects: &'a [MachoObject<'link>],
    pub target_cputype: i32,
    pub syslibroot: &'a Option<std::path::PathBuf>,
}

/// The stub file for a library's install name, under the SDK.
///
/// An SDK ships `.tbd` stubs, not the binaries — the real library is in the
/// dyld shared cache — and the stub sits at the framework's top level rather
/// than under `Versions/A`, so the install name needs rewriting rather than
/// just rooting.
fn tbd_for_install_name(
    syslibroot: &Option<std::path::PathBuf>,
    install: &str,
) -> Option<std::path::PathBuf> {
    let root = syslibroot
        .clone()
        .unwrap_or_else(|| std::path::PathBuf::from("/"));
    let rel = install.trim_start_matches('/');
    let joined = root.join(rel);
    let mut candidates = vec![joined.with_extension("tbd"), joined];
    // .../Foo.framework/Versions/A/Foo -> .../Foo.framework/Foo.tbd
    if let Some(name) = std::path::Path::new(rel).file_name() {
        let mut path = std::path::PathBuf::from(rel);
        path.pop(); // Foo
        if path
            .file_name()
            .is_some_and(|version| version != "Versions")
        {
            path.pop(); // A
        }
        if path
            .file_name()
            .is_some_and(|version| version == "Versions")
        {
            path.pop();
            let base = root.join(&path).join(name);
            candidates.push(base.with_extension("tbd"));
            candidates.push(base);
        }
    }
    candidates.into_iter().find(|candidate| candidate.exists())
}

pub struct ParsedDylibs {
    pub dylibs: Vec<MachoDylib>,
    pub dependency_paths: Vec<std::path::PathBuf>,
}

pub fn parse(request: DylibRequest<'_, '_>) -> Result<ParsedDylibs> {
    let DylibRequest {
        input_context,
        record_paths,
        overrides,
        inputs,
        objects,
        target_cputype,
        syslibroot,
    } = request;
    let arch_name = objects.first().and_then(|object| {
        Arch::from_cputype(object.cputype).map(|arch| match arch {
            Arch::Arm64 => "arm64",
            Arch::X86_64 => "x86_64",
        })
    });

    // For large stubs, subtract object definitions from their undefined names
    // so the parser sees only imports a dylib could actually satisfy.
    let stub_bytes = inputs
        .iter()
        .filter(|(_, kind, _, _)| matches!(kind, DylibKind::Tbd))
        .map(|(_, _, _, data)| data.len())
        .sum::<usize>();
    let resolve_stub_imports =
        bald_performance_policy::macho::PRODUCTION.filter_stub_definitions(stub_bytes);
    let mut wanted: rustc_hash::FxHashSet<&[u8]> = {
        use rayon::prelude::*;
        let mut undefined = objects
            .par_iter()
            .map(|object| {
                object
                    .symbols
                    .iter()
                    .filter(|symbol| {
                        !symbol.is_stab()
                            && symbol.is_ext()
                            && symbol.is_undef()
                            && !symbol.is_common()
                    })
                    .map(|symbol| object.sym_name(symbol))
                    .collect::<rustc_hash::FxHashSet<&[u8]>>()
            })
            .reduce(rustc_hash::FxHashSet::default, |mut left, mut right| {
                if left.len() < right.len() {
                    std::mem::swap(&mut left, &mut right);
                }
                left.extend(right);
                left
            });
        if resolve_stub_imports {
            for object in objects {
                for symbol in &object.symbols {
                    if !symbol.is_stab() && symbol.is_ext() && symbol.is_defined_sect() {
                        undefined.remove(object.sym_name(symbol));
                    }
                }
            }
        }
        undefined
    };
    if wanted
        .iter()
        .any(|name| name.starts_with(b"_objc_msgSend$"))
    {
        wanted.insert(b"_objc_msgSend");
    }
    let metadata_only = wanted.is_empty();

    // Parsing is parallel, but collection stays ordered because the position
    // is the dylib ordinal used by every bind.
    use rayon::prelude::*;
    let pending = inputs
        .par_iter()
        .map(|(path, _, _, data)| -> anyhow::Result<_> {
            let parse_bytes = |path: &std::path::Path, data: &[u8]| {
                if bald_macho_dylib::is_tbd(data) {
                    if metadata_only {
                        bald_macho_dylib::parse_tbd_metadata_bytes(path, data, arch_name)
                    } else {
                        bald_macho_dylib::parse_tbd_bytes(path, data, arch_name, &|name| {
                            wanted.contains(name)
                        })
                    }
                } else {
                    bald_macho_dylib::parse_dylib_bytes(
                        &path.display().to_string(),
                        data,
                        target_cputype,
                    )
                }
                .map_err(bald_error::Error::into_anyhow)
            };
            let mut dylib = parse_bytes(path, data)?;
            let mut dependency_paths = Vec::new();
            // Re-exports use the umbrella's ordinal, regardless of where the
            // nested library was found. An override changes its source only.
            let mut queue = std::mem::take(&mut dylib.reexported);
            let mut seen: rustc_hash::FxHashSet<String> = Default::default();
            let mut budget = 64usize;
            while let Some(install_name) = queue.pop() {
                if budget == 0 || !seen.insert(install_name.clone()) {
                    continue;
                }
                budget -= 1;
                let replacement = overrides
                    .iter()
                    .rev()
                    .find(|(name, _)| name == &install_name)
                    .map(|(_, path)| path.clone());
                let explicit = replacement.is_some();
                let Some(stub) =
                    replacement.or_else(|| tbd_for_install_name(syslibroot, &install_name))
                else {
                    continue;
                };
                let nested =
                    mmap_input(input_context, &stub).and_then(|data| parse_bytes(&stub, data));
                let mut nested = match nested {
                    Ok(nested) => nested,
                    Err(error) if explicit => {
                        return Err(error).with_context(|| {
                            format!("-dylib_file {install_name}:{}", stub.display())
                        });
                    }
                    Err(_) => continue,
                };
                if record_paths {
                    dependency_paths.push(stub);
                }
                dylib.exports.append(&mut nested.exports);
                queue.append(&mut nested.reexported);
            }
            Ok((dylib, dependency_paths))
        });
    let mut result = ParsedDylibs {
        dylibs: Vec::with_capacity(inputs.len()),
        dependency_paths: Vec::new(),
    };
    for (dylib, paths) in par_collect_ok(pending)? {
        result.dylibs.push(dylib);
        result.dependency_paths.extend(paths);
    }
    Ok(result)
}
