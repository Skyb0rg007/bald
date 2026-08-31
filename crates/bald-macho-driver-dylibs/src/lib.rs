//! Mach-O dynamic-library parsing and re-export discovery.

use anyhow::Result;
use bald_input_storage::par_collect_ok;
use bald_macho_core::Arch;
use bald_macho_driver_load::DylibKind;
use bald_macho_input::{self as macho_input, MachoDylib, MachoObject};

pub struct DylibRequest<'a> {
    pub inputs: &'a [(std::path::PathBuf, DylibKind, bool, &'a [u8])],
    pub objects: &'a [MachoObject<'a>],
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

pub fn parse(request: DylibRequest<'_>) -> Result<Vec<MachoDylib>> {
    let DylibRequest {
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
        .map(|(path, kind, _, data)| -> anyhow::Result<_> {
            match kind {
                DylibKind::Binary => Ok(macho_input::parse_dylib_bytes(
                    &path.display().to_string(),
                    data,
                    target_cputype,
                )
                .map_err(bald_error::Error::into_anyhow)?),
                DylibKind::Tbd => {
                    let mut dylib = if metadata_only {
                        macho_input::parse_tbd_metadata_bytes(path, data, arch_name)
                            .map_err(bald_error::Error::into_anyhow)?
                    } else {
                        macho_input::parse_tbd_bytes(path, data, arch_name, &|name| {
                            wanted.contains(name)
                        })
                        .map_err(bald_error::Error::into_anyhow)?
                    };

                    // A re-exporting library publishes the nested library's
                    // exports under its own ordinal. Follow that graph with cycle
                    // detection and a breadth cap for malformed SDKs.
                    let mut queue: Vec<String> = std::mem::take(&mut dylib.reexported);
                    let mut seen: rustc_hash::FxHashSet<String> = Default::default();
                    let mut budget = 64usize;
                    while let Some(install_name) = queue.pop() {
                        if budget == 0 || !seen.insert(install_name.clone()) {
                            continue;
                        }
                        budget -= 1;
                        let Some(stub) = tbd_for_install_name(syslibroot, &install_name) else {
                            continue;
                        };
                        let parsed = if metadata_only {
                            macho_input::parse_tbd_metadata(&stub, arch_name)
                        } else {
                            macho_input::parse_tbd(&stub, arch_name, &|name| wanted.contains(name))
                        };
                        let Ok(mut nested) = parsed else {
                            continue;
                        };
                        dylib.exports.append(&mut nested.exports);
                        queue.append(&mut nested.reexported);
                    }
                    Ok(dylib)
                }
            }
        });
    par_collect_ok(pending)
}
