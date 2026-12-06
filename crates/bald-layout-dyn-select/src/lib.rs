use bald_dso_selection_policy::order::InputOrder;
mod metadata;
pub mod selection;
use anyhow::Result;
use bald_input_types::{DsoId, FileRef, GlobalId};
use bald_resolve_types::Resolution;
use rustc_hash::{FxHashMap, FxHashSet};
#[derive(Default, Clone, Copy)]
#[repr(transparent)]
pub struct RefFlags(pub u16);
impl RefFlags {
    pub const WEAK_CODE_ZERO: u16 = 256;
    pub const PLT_ADDRESS: u16 = 512;
    pub const DIRECT: u16 = 1;
    pub const GOT: u16 = 2;
    pub const TLS: u16 = 4;
    pub const PLT_CALL: u16 = 8;
    pub const ABS_REF: u16 = 16;
    pub const SIZE: u16 = 32;
    pub const TEXT_WORD: u16 = 64;
    pub const NOTEXT_DIRECT: u16 = 128;
    pub fn set(&mut self, bit: u16) {
        self.0 |= bit;
    }
    pub fn direct(self) -> bool {
        self.0 & Self::DIRECT != 0
    }
    pub fn got(self) -> bool {
        self.0 & Self::GOT != 0
    }
    pub fn tls(self) -> bool {
        self.0 & Self::TLS != 0
    }
    pub fn plt_call(self) -> bool {
        self.0 & Self::PLT_CALL != 0
    }
    pub fn abs_ref(self) -> bool {
        self.0 & Self::ABS_REF != 0
    }
    pub fn size(self) -> bool {
        self.0 & Self::SIZE != 0
    }
    pub fn size_only(self) -> bool {
        self.0 == Self::SIZE
    }
    /// A table of flags built with atomic bit updates.
    pub fn from_atomic(flags: Vec<std::sync::atomic::AtomicU16>) -> Vec<Self> {
        let mut flags = std::mem::ManuallyDrop::new(flags);
        unsafe { Vec::from_raw_parts(flags.as_mut_ptr().cast::<Self>(), flags.len(), flags.capacity()) }
    }
}
pub enum ImportFlags {
    Sparse(FxHashMap<GlobalId, RefFlags>),
    Dense(Vec<RefFlags>),
}
impl Default for ImportFlags {
    fn default() -> Self {
        Self::Sparse(FxHashMap::default())
    }
}
impl ImportFlags {
    pub fn before_demotion(candidates: &[GlobalId], resolution: &Resolution<'_>) -> Self {
        // A forced root with no corresponding input symbol has no relocation
        // to diagnose. Preserve the real (including weak) object references.
        let mut flags: FxHashMap<_, _> = candidates
            .iter()
            .map(|&id| {
                let forced = resolution.globals[id.index()].strong_reference()
                    == Some(bald_resolve_types::StrongReference::Forced);
                (id, RefFlags(if forced { 0 } else { RefFlags::DIRECT }))
            })
            .collect();
        if flags.values().any(|flags| !flags.direct()) {
            for file in &resolution.file_globals {
                for id in file.iter() {
                    if let Some(flags) = flags.get_mut(id) {
                        flags.set(RefFlags::DIRECT);
                    }
                }
            }
        }
        Self::Sparse(flags)
    }
    pub fn contains_key(&self, global: &GlobalId) -> bool {
        match self {
            Self::Sparse(flags) => flags.contains_key(global),
            Self::Dense(flags) => flags.get(global.index()).is_some_and(|flags| flags.0 != 0),
        }
    }
}
impl std::ops::Index<&GlobalId> for ImportFlags {
    type Output = RefFlags;
    fn index(&self, global: &GlobalId) -> &RefFlags {
        match self {
            Self::Sparse(flags) => &flags[global],
            Self::Dense(flags) => {
                let flags = &flags[global.index()];
                assert!(flags.0 != 0, "global {} is not imported", global.index());
                flags
            }
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct EffectiveDynamic {
    pub source: bald_resolve_types::DynamicSource,
    pub sym_type: u8,
    pub size: u64,
}
const _: [(); 16] = [(); std::mem::size_of::<EffectiveDynamic>()];
pub struct DynamicSelection {
    pub archive_order: Option<Vec<DsoId>>,
    pub used_dsos: FxHashSet<DsoId>,
    pub dso_identities: Vec<DsoId>,
    pub retained_dsos: Vec<DsoId>,
    pub participating_naked: Vec<GlobalId>,
    pub effective_dynamic: FxHashMap<GlobalId, EffectiveDynamic>,
}
pub struct NeededSelection {
    pub used_dsos: FxHashSet<DsoId>,
    dso_identities: Vec<DsoId>,
    archive_order: Option<Vec<DsoId>>,
}
#[derive(Clone, Copy)]
pub struct UnresolvedPolicy {
    pub shared: bool,
    pub no_undefined: bool,
    pub unresolved: bald_args_elf::Unresolved,
    pub undef_action: bald_args_elf::UndefAction,
    pub allow_shlib_undefined: bool,
}
#[derive(Clone, Copy)]
pub struct SelectionOptions<'a> {
    pub script_facts: Option<&'a [bald_script_early::Defined]>,
    pub undefined_glob: &'a [String],
    pub gc_sections: bool,
    pub order: InputOrder<'a>,
    pub unresolved: UnresolvedPolicy,
    pub lld: bool,
}
pub fn select_dynamic_inputs<'link>(
    files: &[FileRef<'link>],
    dsos: &[bald_dynamic::SharedObject<'link>],
    resolution: &Resolution<'link>,
    options: SelectionOptions<'_>,
    import_flags: &ImportFlags,
    import_order: &[GlobalId],
    naked_dynamic_imports: &[GlobalId],
) -> Result<DynamicSelection> {
    let NeededSelection { used_dsos, dso_identities, archive_order } =
        selection::select_needed(files, dsos, resolution, options, import_flags, import_order, naked_dynamic_imports)?;
    let mut loader_scope = bald_layout_dyn_loader::loader_scope(
        dsos,
        resolution,
        options.unresolved.shared || options.lld,
        naked_dynamic_imports,
        &used_dsos,
        &dso_identities,
    );
    if !options.lld && options.unresolved.shared {
        bald_layout_dyn_loader::retain_referenced_roots(
            dsos,
            resolution,
            &dso_identities,
            &loader_scope.retained_dsos,
            &mut loader_scope.participating_naked,
        );
    }
    if let Some(order) = &archive_order {
        let mut ranks = vec![usize::MAX; dsos.len()];
        for (rank, id) in order.iter().enumerate() {
            ranks[id.index()] = rank;
        }
        loader_scope.retained_dsos.sort_by_key(|id| ranks[id.index()]);
    }
    let effective_dynamic = metadata::effective_dynamic(
        files,
        dsos,
        resolution,
        import_order,
        naked_dynamic_imports,
        &loader_scope.retained_dsos,
        options,
    );
    Ok(DynamicSelection {
        archive_order,
        used_dsos,
        dso_identities,
        retained_dsos: loader_scope.retained_dsos,
        participating_naked: loader_scope.participating_naked,
        effective_dynamic,
    })
}
/// Whether settling dropped --as-needed providers would leave every weak or
/// waived candidate as it is, so no selection is needed: a library linked
/// without --as-needed is never dropped, and outside LLD a shared output
/// records an unresolved import as exactly the import already there.
pub fn settled_without_selection(
    dsos: &[bald_dynamic::SharedObject<'_>],
    resolution: &Resolution<'_>,
    candidates: &[GlobalId],
    (options, dynamic_weak): (SelectionOptions<'_>, Option<bool>),
) -> bool {
    options.unresolved.undef_action == bald_args_elf::UndefAction::Fail
        && candidates.iter().all(|id| {
            let global = &resolution.globals[id.index()];
            let bald_resolve_types::Definition::Dynamic { source, sym_type, size, weak } = global.def else {
                return false;
            };
            match source.dso() {
                Some(dso) => !dsos[dso.index()].as_needed,
                None => {
                    !options.lld
                        && options.unresolved.shared
                        && !(weak && dynamic_weak == Some(false))
                        && size == 0
                        && sym_type == global.unresolved_type()
                }
            }
        })
}
