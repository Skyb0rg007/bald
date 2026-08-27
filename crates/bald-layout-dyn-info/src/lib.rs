mod aliases;
mod base;
mod copies;
mod dynsym;
mod imports;
mod strings;
mod versions;

use anyhow::Result;
use rustc_hash::FxHashMap;

use bald_input_types::FileRef;
use bald_layout_dyn_select::{DynamicSelection, RefFlags};
use bald_layout_options::Options;
use bald_layout_script_types::OutSecs;
use bald_layout_types::*;
use bald_resolve_types::Resolution;

pub struct DynInfoRequest<'a, 'opts> {
    pub files: &'a [FileRef<'a>],
    pub dsos: &'a [bald_dynamic::SharedObject<'a>],
    pub resolution: &'a Resolution<'a>,
    pub outsecs: &'a mut OutSecs,
    pub opts: &'a Options<'opts>,
    pub import_flags: &'a FxHashMap<u32, RefFlags>,
    pub import_order: &'a [u32],
    pub exports: Vec<u32>,
    pub export_node: FxHashMap<u32, usize>,
    pub explicit_ver: FxHashMap<u32, (Vec<u8>, bool)>,
    pub preemptible: &'a GlobalSet,
    pub selection: DynamicSelection,
    pub relr_provider: Option<u32>,
}

pub fn build_dyn_info(request: DynInfoRequest<'_, '_>) -> Result<DynInfo> {
    let DynInfoRequest {
        files,
        dsos,
        resolution,
        outsecs,
        opts,
        import_flags,
        import_order,
        exports,
        export_node,
        explicit_ver,
        preemptible,
        selection,
        relr_provider,
    } = request;
    let DynamicSelection {
        used_dsos,
        dso_identities,
        participating_naked,
        effective_dynamic,
    } = selection;
    let mut info = base::new_info(opts, preemptible);
    base::record_undef_overrides(&mut info, resolution, &effective_dynamic);
    imports::classify(
        &mut info,
        files,
        resolution,
        opts,
        import_flags,
        import_order,
        &effective_dynamic,
    )?;
    let export_versions =
        versions::build_definitions(&mut info, opts, exports, &export_node, &explicit_ver);
    let dynsym = dynsym::build(
        &mut info,
        resolution,
        opts,
        import_order,
        &participating_naked,
        &explicit_ver,
    );
    strings::append_loader_strings(&mut info, dsos, &used_dsos, &dso_identities, opts);
    let alias_versions = aliases::build_copy_aliases(
        &mut info,
        dsos,
        resolution,
        opts,
        &effective_dynamic,
        dynsym.cached_hashes,
    );
    versions::build_requirements(
        &mut info,
        dsos,
        resolution,
        &effective_dynamic,
        &export_versions,
        alias_versions,
        relr_provider,
    );
    copies::allocate(&mut info, dsos, resolution, outsecs, &effective_dynamic);
    let defined = (info.copies.len() + info.exports.len()) as u32 + dynsym.canonical_dynsyms;
    info.gnu_hash_nexports = defined + info.copy_aliases.len() as u32;
    info.gnu_hash_symoffset = 1 + info.dynsyms.len() as u32 - defined;
    Ok(info)
}
