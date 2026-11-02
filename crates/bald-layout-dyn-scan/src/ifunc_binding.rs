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
    // RISC-V protected IFUNC calls and PC-relative addresses bind to the
    // module's resolver, including when the reference is in another object.
    let protected_ifunc = |id: GlobalId| {
        let global = &resolution.globals[id.index()];
        global.visibility() == 3
            && matches!(global.def, bald_resolve_types::Definition::Section(origin)
                if files[origin.file.index()].e_machine == bald_elf_types::EM_RISCV
                    && files[origin.file.index()].symbols[origin.sym.index()].sym_type() == bald_elf_types::STT_GNU_IFUNC)
    };
    let mut local: FxHashSet<GlobalId> = preemptible
        .iter()
        .filter(|&id| protected_ifunc(id) || !binding.preemptible_export(files, resolution, id, false))
        .collect();
    for demand in demands {
        for &(id, kind) in &demand.imports {
            if matches!(kind, ImportKind::PltCall) && !protected_ifunc(id) {
                local.remove(&id);
            }
        }
    }
    local
}
