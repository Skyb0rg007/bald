//! Personality-specific PLT allocation order, after relocation demand is known.
use bald_input_types::{FileRef, GlobalId};
use bald_resolve_types::{Definition, Resolution};
pub fn ranks(
    resolution: &Resolution<'_>,
    lld: bool,
    imports: usize,
    demands: &[bald_reloc_scan::ScanResult],
) -> Option<Vec<usize>> {
    (lld && (imports > 1 || demands.iter().map(|s| s.ifunc_targets.len()).sum::<usize>() > 1))
        .then(|| symbol_ranks(resolution))
}
fn symbol_ranks(resolution: &Resolution<'_>) -> Vec<usize> {
    if !resolution.lld_symbol_ranks.is_empty() {
        return resolution.lld_symbol_ranks.clone();
    }
    file_ranks(resolution)
}
/// Each global's first appearance in input order: lld's insertion order
/// without its archive and shared-library insertion points.
pub fn file_ranks(resolution: &Resolution<'_>) -> Vec<usize> {
    let mut ranks = vec![usize::MAX; resolution.globals.len()];
    let mut next = 0;
    for globals in &resolution.file_globals {
        for id in globals.iter() {
            if ranks[id.index()] == usize::MAX {
                ranks[id.index()] = next;
                next += 1;
            }
        }
    }
    ranks
}
pub fn gnu_ifuncs_last(files: &[FileRef<'_>], resolution: &Resolution<'_>, import_order: &mut [GlobalId]) {
    import_order.sort_by_key(|id| match resolution.globals[id.index()].def {
        Definition::Section(origin) => {
            files[origin.file.index()].symbols[origin.sym.index()].sym_type() == bald_elf_types::STT_GNU_IFUNC
        }
        Definition::LinkerDefined => {
            resolution.script_symbol(*id).is_some_and(|s| s.sym_type == bald_elf_types::STT_GNU_IFUNC)
        }
        Definition::Common { .. }
        | Definition::Absolute { .. }
        | Definition::WeakUndef
        | Definition::DeferredUndef
        | Definition::Dynamic { .. }
        | Definition::DiscardedCommon { .. } => false,
    });
}
pub fn iplt(iplt: &mut bald_layout_types::IpltTable, ranks: &[usize]) {
    iplt.keys.sort_by_key(|target| match target {
        bald_got_types::GotTarget::Global(id) => (0, ranks.get(id.index()).copied().unwrap_or(usize::MAX), 0),
        bald_got_types::GotTarget::Local(file, sym) => (1, file.index(), sym.index()),
    });
    for (index, target) in iplt.keys.iter().enumerate() {
        iplt.slots.insert(*target, bald_layout_types::IpltSlotId::try_from_usize(index).unwrap());
    }
}
/// Without lld's insertion ranks, bind imported IFUNCs after every other
/// import: a resolver that calls back into this output then finds it bound.
pub fn imported_ifuncs_last(
    dsos: &[bald_dynamic::SharedObject],
    resolution: &Resolution<'_>,
    import_order: &mut [GlobalId],
) {
    import_order.sort_by_key(|id| imported_ifunc(dsos, resolution, *id));
}

/// Whether global `id` binds to a shared library's IFUNC definition.
fn imported_ifunc(dsos: &[bald_dynamic::SharedObject], resolution: &Resolution<'_>, id: GlobalId) -> bool {
    let global = &resolution.globals[id.index()];
    let bald_resolve_types::Definition::Dynamic { source, .. } = global.def else {
        return false;
    };
    // Import types normalize IFUNC to FUNC; the chosen provider keeps it.
    (source.dso().and_then(|dso| dsos.get(dso.index())))
        .filter(|dso| dso.has_ifunc_definitions)
        .and_then(|dso| dso.definition(global.name))
        .is_some_and(|symbol| symbol.sym_type == bald_elf_types::STT_GNU_IFUNC)
}
