mod metadata;
mod scope;
mod selection;

use anyhow::Result;
use rustc_hash::{FxHashMap, FxHashSet};

use bald_input_types::{DsoId, FileRef, GlobalId};
use bald_resolve_types::Resolution;

#[derive(Default, Clone, Copy)]
pub struct RefFlags {
    pub direct: bool,
    pub got: bool,
    pub tls: bool,
    pub plt_call: bool,
    pub abs_ref: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct EffectiveDynamic {
    pub source: bald_resolve_types::DynamicSource,
    pub sym_type: u8,
    pub size: u64,
}

const _: [(); 16] = [(); std::mem::size_of::<EffectiveDynamic>()];

pub struct DynamicSelection {
    pub used_dsos: FxHashSet<DsoId>,
    pub dso_identities: Vec<DsoId>,
    pub participating_naked: Vec<GlobalId>,
    pub effective_dynamic: FxHashMap<GlobalId, EffectiveDynamic>,
}

#[derive(Clone, Copy)]
pub struct InputOrder<'a> {
    pub positional: bool,
    pub file_positions: &'a [usize],
    pub dso_positions: &'a [usize],
}

#[derive(Clone, Copy)]
pub struct UnresolvedPolicy {
    pub shared: bool,
    pub no_undefined: bool,
    pub unresolved: bald_args_elf::Unresolved,
    pub allow_shlib_undefined: bool,
}

#[derive(Clone, Copy)]
pub struct SelectionOptions<'a> {
    pub order: InputOrder<'a>,
    pub unresolved: UnresolvedPolicy,
}

pub fn select_dynamic_inputs<'link>(
    files: &[FileRef<'link>],
    dsos: &[bald_dynamic::SharedObject<'link>],
    resolution: &Resolution<'link>,
    options: SelectionOptions<'_>,
    import_flags: &FxHashMap<GlobalId, RefFlags>,
    import_order: &[GlobalId],
    naked_dynamic_imports: &[GlobalId],
) -> Result<DynamicSelection> {
    let (used_dsos, dso_identities) = selection::select_needed(
        files,
        dsos,
        resolution,
        options,
        import_flags,
        import_order,
        naked_dynamic_imports,
    )?;
    let loader_scope = scope::build(
        dsos,
        resolution,
        options.unresolved.shared,
        naked_dynamic_imports,
        &used_dsos,
        &dso_identities,
    );
    let effective_dynamic = metadata::effective_dynamic(
        dsos,
        resolution,
        import_order,
        naked_dynamic_imports,
        &loader_scope.retained_dsos,
    );
    Ok(DynamicSelection {
        used_dsos,
        dso_identities,
        participating_naked: loader_scope.participating_naked,
        effective_dynamic,
    })
}
