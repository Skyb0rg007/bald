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
pub fn gnu_ifuncs_last(
    files: &[FileRef<'_>],
    resolution: &Resolution<'_>,
    import_order: &mut [GlobalId],
) {
    import_order.sort_by_key(|id| match resolution.globals[id.index()].def {
        Definition::Section(origin) => {
            files[origin.file.index()].symbols[origin.sym.index()].sym_type()
                == bald_elf_types::STT_GNU_IFUNC
        }
        Definition::LinkerDefined => resolution
            .script_symbol(*id)
            .is_some_and(|s| s.sym_type == bald_elf_types::STT_GNU_IFUNC),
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
        bald_got_types::GotTarget::Global(id) => {
            (0, ranks.get(id.index()).copied().unwrap_or(usize::MAX), 0)
        }
        bald_got_types::GotTarget::Local(file, sym) => (1, file.index(), sym.index()),
    });
    for (index, target) in iplt.keys.iter().enumerate() {
        iplt.slots.insert(
            *target,
            bald_layout_types::IpltSlotId::try_from_usize(index).unwrap(),
        );
    }
}
