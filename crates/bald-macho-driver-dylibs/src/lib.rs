//! Mach-O dynamic-library parsing and re-export discovery.

use anyhow::{Context, Result};
use bald_input_load::{InputContext, mmap_input};
use bald_input_storage::par_collect_ok;
use bald_macho_core::Arch;
use bald_macho_dylib::MachoDylib;
use bald_macho_input::MachoObject;
use bald_macho_load_types::DylibKind;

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
    // Without any import, only a stub's metadata matters.
    use rayon::prelude::*;
    let metadata_only = !objects.par_iter().any(|object| {
        (object.symbols.iter()).any(|symbol| {
            !symbol.is_stab() && symbol.is_ext() && symbol.is_undef() && !symbol.is_common()
        })
    });

    // Parsing is parallel, but collection stays ordered because the position
    // is the dylib ordinal used by every bind.
    let pending = inputs
        .par_iter()
        .map(|(path, _, _, data)| -> anyhow::Result<_> {
            let parse_bytes = |path: &std::path::Path, data: &[u8]| {
                if bald_macho_dylib::is_tbd(data) {
                    if metadata_only {
                        bald_macho_dylib::parse_tbd_metadata_bytes(path, data, arch_name)
                    } else {
                        bald_macho_dylib::parse_tbd_bytes(path, data, arch_name, &|_| true)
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
                dylib.weak_exports.append(&mut nested.weak_exports);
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
    if !metadata_only {
        let is_stub: Vec<bool> = (inputs.iter())
            .map(|(_, kind, _, _)| matches!(kind, DylibKind::Tbd))
            .collect();
        keep_imported_exports(&mut result.dylibs, &is_stub, objects, resolve_stub_imports);
    }
    Ok(result)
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
    objects: &[MachoObject],
    subtract_definitions: bool,
) {
    use rayon::prelude::*;
    use std::sync::atomic::{AtomicU8, Ordering};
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
        table
            .find(hash, |&(_, d, e)| dylibs[d].exports[e] == name)
            .map(|&(_, d, e)| ids[d][e] as usize)
    };
    let objc_stubs = std::sync::atomic::AtomicBool::new(false);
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
    // Selector stubs call the dispatcher itself, which no object names.
    let dispatcher = (objc_stubs.load(Ordering::Relaxed))
        .then(|| {
            find(
                b"_objc_msgSend",
                bald_name_table::hash_bytes(b"_objc_msgSend"),
            )
        })
        .flatten();
    let keep: Vec<bool> = (marks.iter().enumerate())
        .map(|(id, mark)| Some(id) == dispatcher || mark.load(Ordering::Relaxed) == IMPORTED)
        .collect();
    for (dylib, row) in dylibs.iter_mut().zip(&ids) {
        if row.is_empty() {
            continue;
        }
        let own = dylib.own_exports;
        dylib.own_exports = (row[..own.min(row.len())].iter())
            .filter(|&&id| keep[id as usize])
            .count();
        let mut position = 0;
        dylib.exports.retain(|_| {
            position += 1;
            keep[row[position - 1] as usize]
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stub(exports: &[&[u8]]) -> MachoDylib {
        MachoDylib {
            install_name: "/usr/lib/libstub.dylib".into(),
            exports: exports.iter().map(|name| name.to_vec()).collect(),
            weak_exports: Vec::new(),
            reexported: Vec::new(),
            compatibility_version: 0x1_0000,
            current_version: 0x1_0000,
            own_exports: exports.len(),
        }
    }

    /// A stub may list a name twice, and two stubs may share one; with no
    /// object importing anything, every stub export is dropped, while a
    /// binary dylib's are left alone.
    #[test]
    fn repeated_names_and_binary_dylibs() {
        let mut dylibs = vec![
            stub(&[b"_a", b"_b", b"_a"]),
            stub(&[b"_b", b"_c"]),
            stub(&[b"_d"]),
        ];
        keep_imported_exports(&mut dylibs, &[true, true, false], &[], false);
        assert!(dylibs[0].exports.is_empty());
        assert!(dylibs[1].exports.is_empty());
        assert_eq!(dylibs[2].exports, [b"_d".to_vec()]);
    }
}
