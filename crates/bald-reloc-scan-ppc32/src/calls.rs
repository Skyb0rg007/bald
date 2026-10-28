//! Where a ppc32 call goes. The thunk planner and the writer both ask this,
//! so a thunk is planned for exactly the destination the branch takes.

use bald_elf_abi::Rela;
use bald_elf_ppc32::{
    PLT_ENTRY_SIZE, R_PPC_LOCAL24PC, R_PPC_PLTREL24, R_PPC_REL14, R_PPC_REL14_BRNTAKEN,
    R_PPC_REL14_BRTAKEN, R_PPC_REL24,
};
use bald_input_types::{GlobalId, ObjectFile};
use bald_layout_types::{GlobalSet, Layout, PltSlotId};
use bald_resolve_types::{Definition, Resolution};
use rustc_hash::FxHashMap;

/// The addend a branch relocation adds to its callee, or `None` for a
/// relocation that is not a `bl`/`b`. PLTREL24's addend is r30's offset into
/// `.got2`, not part of the destination.
#[inline]
pub fn branch_addend(rela: &Rela) -> Option<i64> {
    match rela.rtype() {
        R_PPC_REL24 | R_PPC_LOCAL24PC | R_PPC_REL14 | R_PPC_REL14_BRTAKEN
        | R_PPC_REL14_BRNTAKEN => Some(rela.r_addend),
        R_PPC_PLTREL24 => Some(0),
        _ => None,
    }
}

#[derive(Clone, Copy)]
pub struct Calls<'a, 'link> {
    pub resolution: &'a Resolution<'link>,
    pub shared: bool,
    /// Exports the loader may interpose, which a library calls through its
    /// PLT.
    pub preemptible: Option<&'a GlobalSet>,
    /// The first PLT entry's address, and each global's entry.
    pub plt: Option<(u64, &'a FxHashMap<GlobalId, PltSlotId>)>,
}

impl<'a, 'link> Calls<'a, 'link> {
    /// A laid-out link's calls.
    pub fn of(resolution: &'a Resolution<'link>, layout: &'a Layout<'link>) -> Self {
        let dynamic = layout.dynamic.info.as_ref();
        let outsecs = &layout.sections.outsecs;
        Calls {
            resolution,
            shared: layout.dynamic.shared,
            preemptible: dynamic.map(|dynamic| &dynamic.metadata.preemptible),
            plt: dynamic.and_then(|dynamic| {
                let plt = dynamic.layout.plt.entries()?;
                let code = &outsecs[plt.code];
                Some((code.addr + plt.header_size, &dynamic.metadata.plt_map))
            }),
        }
    }

    /// Where a call to symbol `sym` (whose value is `value`) lands: the PLT
    /// entry of a symbol the loader binds, the definition otherwise; an
    /// imports route explicitly through the PLT and local IFUNCs keep their
    /// stub addresses as values. `bl x@local` (LOCAL24PC) binds locally whatever `x` is. A
    /// weak function nobody defined has no destination: the call is guarded
    /// and branches to itself.
    #[inline]
    pub fn callee(
        &self,
        file: usize,
        obj: &ObjectFile,
        rela: &Rela,
        sym: usize,
        value: u64,
    ) -> Option<u64> {
        if sym < obj.first_global || rela.rtype() == R_PPC_LOCAL24PC {
            return Some(value);
        }
        let global = self.resolution.file_globals[file][sym - obj.first_global];
        let definition = &self.resolution.globals[global.index()];
        let weak = definition.is_unbound_weak();
        // Noncanonical imports have value zero. Their call destination still
        // comes from the PLT, in executables as well as shared libraries.
        let bound = matches!(definition.def, Definition::Dynamic { .. })
            || weak
            || self.shared && self.preemptible.is_some_and(|set| set.contains(&global));
        if bound
            && let Some((base, map)) = self.plt
            && let Some(slot) = map.get(&global)
        {
            return Some(base + slot.byte_offset(PLT_ENTRY_SIZE));
        }
        (value != 0 || !weak).then_some(value)
    }
}
