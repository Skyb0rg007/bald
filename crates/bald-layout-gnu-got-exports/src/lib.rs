//! Export scans, including GNU backend exports found in live GOT demands.
pub mod objects;
pub mod waived;
use bald_input_origin::archive_member_is_excluded;
use bald_input_types::{DsoId, FileRef, GlobalId};
use bald_layout_dyn_common::export_versions::exported_spelling;
use bald_layout_dyn_common::split_symver;
use bald_layout_types::GlobalSet;
use bald_reloc_scan::ScanResult;
use bald_resolve_types::{Definition, Global, Resolution};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

type Tables<'a> = (
    &'a mut Vec<GlobalId>,
    &'a mut usize,
    &'a mut bald_version_script::ExportNodes,
    &'a mut FxHashMap<GlobalId, (Vec<u8>, bool)>,
);

pub fn append(
    (arch, files): (bald_elf_types::Arch, &[FileRef]),
    resolution: &Resolution<'_>,
    per_file_got: &[ScanResult],
    version_script: Option<&bald_version_script::VersionScript>,
    exclude_libs: &[String],
    excluded_lto_symbols: &FxHashSet<Vec<u8>>,
    (exports, library_exports, export_node, explicit_ver): Tables<'_>,
) {
    let mut seen: FxHashSet<_> = exports[..*library_exports].iter().copied().collect();
    let mut added = Vec::new();
    for entry in per_file_got.iter().flat_map(|scan| &scan.got) {
        // The s390 backend settles executable-owned IE TLS slots without
        // publishing their definitions, including common and script symbols.
        if arch == bald_elf_types::Arch::S390x && matches!(entry, bald_got_types::GotEntry::TpOff(_)) {
            continue;
        }
        let (bald_got_types::GotEntry::Addr(bald_got_types::GotTarget::Global(id))
        | bald_got_types::GotEntry::TpOff(bald_got_types::GotTarget::Global(id))
        | bald_got_types::GotEntry::TlsIndex(bald_got_types::GotTarget::Global(id))) = *entry
        else {
            continue;
        };
        let g = &resolution.globals[id.index()];
        if matches!(g.visibility(), 1 | 2)
            || !matches!(
                g.def,
                Definition::Section(_)
                    | Definition::Common { .. }
                    | Definition::LinkerDefined
                    | Definition::Absolute { .. }
            )
            || seen.contains(&id)
        {
            continue;
        }
        if matches!(g.def, Definition::Absolute { sym_type: bald_elf_types::STT_GNU_IFUNC, .. })
            || matches!(g.def, Definition::LinkerDefined)
                && resolution.script_symbol(id).is_some_and(|sym| sym.sym_type == bald_elf_types::STT_GNU_IFUNC)
        {
            continue;
        }
        if let Definition::Section(r) = g.def {
            let obj = files[r.file.index()];
            if obj.symbols[r.sym.index()].sym_type() == bald_elf_types::STT_GNU_IFUNC {
                continue;
            }
            if archive_member_is_excluded(obj.name, obj.origin.archive_name_len(), exclude_libs, false)
                || excluded_lto_symbols.contains(g.name())
            {
                continue;
            }
        }
        if let Some(script) = version_script {
            let Some(version) = script.classify_global(&resolution.globals, id.index(), g.name(), false) else {
                continue;
            };
            if let bald_version_script::ExportVersion::Node(node) = version {
                export_node.insert(resolution.globals.len(), id.index(), node);
            }
        }
        if let Some((version, default)) = split_symver(g.name()).1 {
            explicit_ver.insert(id, (version.to_vec(), default));
        }
        seen.insert(id);
        added.push(id);
    }
    let count = added.len();
    // Promote DSO nominations into the unconditional prefix without duplicates.
    if count != 0 && *library_exports < exports.len() {
        let mut index = 0;
        exports.retain(|id| {
            let keep = index < *library_exports || !seen.contains(id);
            index += 1;
            keep
        });
    }
    exports.splice(*library_exports..*library_exports, added);
    *library_exports += count;
}

/// Classify in index order, parallel only above the measured threshold.
#[inline]
pub(crate) fn scan_globals<'g, T: Send>(
    globals: &'g [bald_resolve_types::Global],
    classify: impl Fn((usize, &'g bald_resolve_types::Global)) -> Option<T> + Sync + Send,
) -> Vec<T> {
    if bald_performance_policy::symbols::PRODUCTION.parallel_export_scan(globals.len()) {
        globals.par_iter().enumerate().filter_map(classify).collect()
    } else {
        globals.iter().enumerate().filter_map(classify).collect()
    }
}

/// Only these GNU backends export definitions for ordinary GOT references.
pub fn enabled(arch: bald_elf_types::Arch, blocked: bool, loader: bool) -> bool {
    use bald_elf_types::Arch;
    !blocked
        && loader
        && matches!(arch, Arch::Riscv64 | Arch::Riscv32 | Arch::Riscv64Be | Arch::Riscv32Be | Arch::S390x)
}

pub fn drop_unneeded_exports(
    (files, dsos): (&[FileRef], &[bald_dynamic::SharedObject]),
    resolution: &Resolution,
    (lld_exports, shared, needed, script, dynamic_weak): (
        bool,
        bool,
        &bald_layout_dyn_common::needed::NeededLibraries<'_>,
        Option<&bald_script_sections::Sections>,
        bool,
    ),
    used_dsos: &FxHashSet<DsoId>,
    (exports, library_exports): (&mut Vec<GlobalId>, usize),
    explicit_ver: &mut FxHashMap<GlobalId, (Vec<u8>, bool)>,
    bindings: (&mut GlobalSet, &mut [u8], &mut Vec<GlobalId>),
) {
    if lld_exports || shared || library_exports == exports.len() && resolution.start_stop_defined.is_empty() {
        return;
    }
    let export_count = exports.len();
    let kept = bald_layout_dyn_common::needed::kept_by_selection(dsos, used_dsos, needed);
    if let Some(kept) = &kept {
        let wanted: FxHashSet<GlobalId> = if rayon::current_num_threads() == 1 {
            // A single worker can collect directly without staging both vectors.
            (kept.libraries(dsos, needed).into_iter())
                .flat_map(|dso| bald_dynamic::export_candidate_names(std::slice::from_ref(dso), &[]))
                .filter_map(|name| resolution.lookup_idx(name))
                .map(|gidx| exported_spelling(files, resolution, gidx))
                .collect()
        } else {
            // Thousands of library names: hash and look them up in parallel.
            use rayon::prelude::*;
            let names: Vec<&[u8]> = (kept.libraries(dsos, needed).into_iter())
                .flat_map(|dso| bald_dynamic::export_candidate_names(std::slice::from_ref(dso), &[]))
                .collect();
            let found: Vec<GlobalId> = (names.par_iter())
                .filter_map(|name| resolution.lookup_idx(name))
                .map(|gidx| exported_spelling(files, resolution, gidx))
                .collect();
            found.into_iter().collect()
        };
        let mut index = 0;
        exports.retain(|gidx| {
            index += 1;
            let keep = index <= library_exports || wanted.contains(gidx);
            if !keep {
                explicit_ver.remove(gidx);
            }
            keep
        });
    }
    if script.is_some() || !resolution.start_stop_defined.is_empty() || !resolution.original_script_defs.is_empty() {
        let libraries =
            kept.map_or_else(|| dsos.iter().chain(&needed.libraries).collect(), |kept| kept.libraries(dsos, needed));
        bald_layout_dyn_common::export_versions::finish(
            &libraries,
            resolution,
            script,
            (exports, library_exports),
            explicit_ver,
        );
    }
    if exports.len() != export_count && files.iter().any(|file| executable_tls_backend(file.e_machine, false).is_some())
    {
        localize_dropped_tls(exports, resolution.globals.len(), dynamic_weak, bindings);
    }
}

/// DSO selection can remove an executable TLS export's only nominator.
fn localize_dropped_tls(
    exports: &[GlobalId],
    globals: usize,
    dynamic_weak: bool,
    (preemptible, flags, imports): (&mut GlobalSet, &mut [u8], &mut Vec<GlobalId>),
) {
    let exported = GlobalSet::from_slice(exports, globals);
    let mut localized = FxHashSet::default();
    let retained = preemptible
        .iter()
        .filter(|id| {
            if exported.contains(id) || dynamic_weak && flags[id.index()] & bald_reloc_scan::GF_UNDEFINED_WEAK != 0 {
                return true;
            }
            localized.insert(*id);
            flags[id.index()] = (flags[id.index()] & !bald_reloc_scan::GF_INTERPOSABLE) | bald_reloc_scan::GF_RELAXABLE;
            false
        })
        .collect();
    *preemptible = GlobalSet::from_indices(retained, globals);
    imports.retain(|id| !localized.contains(id));
}

/// Which executable TLS definitions need symbolic slots: exported definitions,
/// and separately undefined weak references. ARM applies this definition rule
/// only to fixed executables; its undefined weak policy remains independent.
pub fn tls_binding(files: &[bald_input_types::FileRef], executable: bool, loader: bool, pie: bool) -> (bool, bool) {
    if !executable || !loader {
        return (false, false);
    }
    files
        .iter()
        .find_map(|file| executable_tls_backend(file.e_machine, pie))
        .map_or((false, false), |undefined_weak| (true, undefined_weak))
}

fn executable_tls_backend(machine: u16, pie: bool) -> Option<bool> {
    match machine {
        bald_elf_types::EM_X86_64 | bald_elf_types::EM_386 => Some(true),
        bald_elf_types::EM_S390 => Some(false),
        bald_elf_types::EM_ARM if !pie => Some(false),
        _ => None,
    }
}

/// Scan for exports; with `record`, also pass each exported global to it.
/// Each choice keeps its own loop rather than testing `record` per global.
#[inline]
pub fn scan_exports<'g, T: Send>(
    globals: &'g [Global],
    classify: impl Fn((usize, &'g Global)) -> Option<T> + Sync + Send,
    record: Option<&(impl Fn(&Global) + Sync)>,
) -> Vec<T> {
    let Some(record) = record else {
        return scan_globals(globals, classify);
    };
    scan_globals(globals, |entry: (usize, &'g Global)| {
        let result = classify(entry);
        if result.is_some() {
            record(entry.1);
        }
        result
    })
}

#[cfg(test)]
mod tests {
    use super::{executable_tls_backend, localize_dropped_tls};
    use bald_elf_types::{EM_386, EM_AARCH64, EM_ARM, EM_PPC64, EM_S390, EM_X86_64};
    use bald_input_types::GlobalId;
    use bald_layout_types::GlobalSet;
    use bald_reloc_scan::{GF_INTERPOSABLE, GF_RELAXABLE, GF_UNDEFINED_WEAK};

    #[test]
    fn exported_executable_tls_requires_the_backends_symbolic_got_binding() {
        for machine in [EM_386, EM_X86_64] {
            assert_eq!(executable_tls_backend(machine, false), Some(true));
            assert_eq!(executable_tls_backend(machine, true), Some(true));
        }
        assert_eq!(executable_tls_backend(EM_S390, false), Some(false));
        assert_eq!(executable_tls_backend(EM_S390, true), Some(false));
        assert_eq!(executable_tls_backend(EM_ARM, false), Some(false));
        assert_eq!(executable_tls_backend(EM_ARM, true), None);
        for machine in [EM_AARCH64, EM_PPC64] {
            assert_eq!(executable_tls_backend(machine, false), None);
            assert_eq!(executable_tls_backend(machine, true), None);
        }
    }

    #[test]
    fn removed_dso_tls_nominations_localize_but_exports_and_dynamic_weak_remain() {
        let ids = [0, 1, 2].map(GlobalId::from_u32);
        for dynamic_weak in [false, true] {
            let mut preemptible = GlobalSet::from_indices(ids.to_vec(), 3);
            let mut flags = [GF_INTERPOSABLE, GF_INTERPOSABLE, GF_INTERPOSABLE | GF_UNDEFINED_WEAK];
            let mut imports = ids.to_vec();
            localize_dropped_tls(&ids[..1], 3, dynamic_weak, (&mut preemptible, &mut flags, &mut imports));
            assert!(preemptible.contains(&ids[0]));
            assert!(!preemptible.contains(&ids[1]));
            assert_eq!(preemptible.contains(&ids[2]), dynamic_weak);
            assert_eq!(flags[0], GF_INTERPOSABLE);
            assert_eq!(flags[1], GF_RELAXABLE);
            assert_eq!(imports, if dynamic_weak { vec![ids[0], ids[2]] } else { vec![ids[0]] });
        }
    }
}
