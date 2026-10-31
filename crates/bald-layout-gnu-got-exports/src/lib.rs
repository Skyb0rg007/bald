//! Export scans, including GNU backend exports found in live GOT demands.
pub mod waived;
use bald_input_origin::archive_member_is_excluded;
use bald_input_types::{DsoId, FileRef, GlobalId};
use bald_layout_dyn_common::export_versions::exported_spelling;
use bald_layout_dyn_common::split_symver;
use bald_layout_types::GlobalSet;
use bald_reloc_scan::ScanResult;
use bald_resolve_types::{Definition, Resolution};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

type Tables<'a> = (
    &'a mut Vec<GlobalId>,
    &'a mut usize,
    &'a mut bald_version_script::ExportNodes,
    &'a mut FxHashMap<GlobalId, (Vec<u8>, bool)>,
);

pub fn append(
    files: &[FileRef],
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
        if matches!(
            g.def,
            Definition::Absolute {
                sym_type: bald_elf_types::STT_GNU_IFUNC,
                ..
            }
        ) || matches!(g.def, Definition::LinkerDefined)
            && resolution
                .script_symbol(id)
                .is_some_and(|sym| sym.sym_type == bald_elf_types::STT_GNU_IFUNC)
        {
            continue;
        }
        if let Definition::Section(r) = g.def {
            let obj = files[r.file.index()];
            if obj.symbols[r.sym.index()].sym_type() == bald_elf_types::STT_GNU_IFUNC {
                continue;
            }
            if archive_member_is_excluded(
                obj.name,
                obj.origin.archive_name_len(),
                exclude_libs,
                false,
            ) || excluded_lto_symbols.contains(g.name)
            {
                continue;
            }
        }
        if let Some(script) = version_script {
            let Some(version) =
                script.classify_global(&resolution.globals, id.index(), g.name, false)
            else {
                continue;
            };
            if let bald_version_script::ExportVersion::Node(node) = version {
                export_node.insert(resolution.globals.len(), id.index(), node);
            }
        }
        if let Some((version, default)) = split_symver(g.name).1 {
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
pub fn scan_globals<'g, T: Send>(
    globals: &'g [bald_resolve_types::Global],
    classify: impl Fn((usize, &'g bald_resolve_types::Global)) -> Option<T> + Sync + Send,
) -> Vec<T> {
    if bald_performance_policy::symbols::PRODUCTION.parallel_export_scan(globals.len()) {
        globals
            .par_iter()
            .enumerate()
            .filter_map(classify)
            .collect()
    } else {
        globals.iter().enumerate().filter_map(classify).collect()
    }
}

/// Only these GNU backends export definitions for ordinary GOT references.
pub fn enabled(arch: bald_elf_types::Arch, blocked: bool, loader: bool) -> bool {
    use bald_elf_types::Arch;
    !blocked
        && loader
        && matches!(
            arch,
            Arch::Riscv64 | Arch::Riscv32 | Arch::Riscv64Be | Arch::Riscv32Be | Arch::S390x
        )
}

pub fn drop_unneeded_exports(
    files: &[FileRef],
    dsos: &[bald_dynamic::SharedObject],
    resolution: &Resolution,
    (lld_exports, shared, needed, script): (
        bool,
        bool,
        &bald_layout_dyn_common::needed::NeededLibraries<'_>,
        Option<&bald_script_sections::Sections>,
    ),
    used_dsos: &FxHashSet<DsoId>,
    (exports, library_exports): (&mut Vec<GlobalId>, usize),
    explicit_ver: &mut FxHashMap<GlobalId, (Vec<u8>, bool)>,
    bindings: (&mut GlobalSet, &mut [u8], &mut Vec<GlobalId>),
) {
    if lld_exports
        || shared
        || library_exports == exports.len() && resolution.start_stop_defined.is_empty()
    {
        return;
    }
    let export_count = exports.len();
    let kept = bald_layout_dyn_common::needed::kept_by_selection(dsos, used_dsos, needed);
    if let Some(kept) = &kept {
        let wanted: FxHashSet<GlobalId> = (kept.libraries(dsos, needed).into_iter())
            .flat_map(|dso| bald_dynamic::export_candidate_names(std::slice::from_ref(dso), &[]))
            .filter_map(|name| resolution.lookup_idx(name))
            .map(|gidx| exported_spelling(files, resolution, gidx))
            .collect();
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
    if script.is_some()
        || !resolution.start_stop_defined.is_empty()
        || !resolution.original_script_defs.is_empty()
    {
        let libraries = kept.map_or_else(
            || dsos.iter().chain(&needed.libraries).collect(),
            |kept| kept.libraries(dsos, needed),
        );
        bald_layout_dyn_common::export_versions::finish(
            &libraries,
            resolution,
            script,
            (exports, library_exports),
            explicit_ver,
        );
    }
    if exports.len() != export_count
        && files.iter().any(|file| {
            matches!(
                file.e_machine,
                bald_elf_types::EM_X86_64 | bald_elf_types::EM_386
            )
        })
    {
        localize_dropped_tls(exports, resolution.globals.len(), bindings);
    }
}

/// DSO selection can remove an executable TLS export's only nominator.
fn localize_dropped_tls(
    exports: &[GlobalId],
    globals: usize,
    (preemptible, flags, imports): (&mut GlobalSet, &mut [u8], &mut Vec<GlobalId>),
) {
    let exported = GlobalSet::from_slice(exports, globals);
    let mut localized = FxHashSet::default();
    let retained = preemptible
        .iter()
        .filter(|id| {
            if exported.contains(id) {
                return true;
            }
            localized.insert(*id);
            flags[id.index()] = (flags[id.index()] & !bald_reloc_scan::GF_INTERPOSABLE)
                | bald_reloc_scan::GF_RELAXABLE;
            false
        })
        .collect();
    *preemptible = GlobalSet::from_indices(retained, globals);
    imports.retain(|id| !localized.contains(id));
}

pub fn gnu_executable_tls(
    files: &[bald_input_types::FileRef],
    executable: bool,
    loader: bool,
) -> bool {
    executable
        && loader
        && files.iter().any(|file| {
            matches!(
                file.e_machine,
                bald_elf_types::EM_X86_64 | bald_elf_types::EM_386
            )
        })
}
