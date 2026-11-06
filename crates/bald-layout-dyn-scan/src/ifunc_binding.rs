use super::ScanPrepareOptions;
use bald_input_types::{FileRef, GlobalId};
use bald_layout_dyn_common::binding::BindingPolicy;
use bald_layout_types::{GlobalSet, ImportKind};
use bald_reloc_scan::ScanResult;
use bald_resolve_types::Resolution;
use rustc_hash::FxHashSet;
pub fn local_ifuncs(
    files: &[FileRef],
    resolution: &Resolution,
    opts: ScanPrepareOptions<'_>,
    preemptible: &GlobalSet,
    demands: &[ScanResult],
) -> FxHashSet<GlobalId> {
    let binding = BindingPolicy {
        shared: opts.shared,
        bsymbolic: opts.bsymbolic,
        dynamic_list: opts.dynamic_list,
        dynamic_list_symbolic: opts.dynamic_list_symbolic,
        dynamic_data: opts.dynamic_data,
        version_script: opts.version_script,
        exclude_libs: opts.exclude_libs,
        lld: opts.lld_exports,
        excluded_lto_symbols: opts.excluded_lto_symbols,
    };
    let mut local: FxHashSet<GlobalId> =
        preemptible.iter().filter(|&id| !binding.preemptible_export(files, resolution, id, false)).collect();
    for demand in demands {
        for &(id, kind) in &demand.imports {
            if matches!(kind, ImportKind::PltCall)
                && !files
                    .first()
                    .is_some_and(|file| matches!(file.e_machine, bald_elf_types::EM_ARM | bald_elf_types::EM_PPC64))
            {
                local.remove(&id);
            }
        }
    }
    local
}
/// Preserve GNU PowerPC PLT calls while rescanning local IFUNC addresses.
pub fn retain_calls(old: &[ScanResult], new: &mut [ScanResult], local: &FxHashSet<GlobalId>) {
    for (old, new) in old.iter().zip(new) {
        new.imports.extend(
            old.imports.iter().copied().filter(|(id, kind)| matches!(kind, ImportKind::PltCall) && local.contains(id)),
        );
        new.notoc_plt |= old.notoc_plt;
    }
}
