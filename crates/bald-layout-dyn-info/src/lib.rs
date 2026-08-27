mod aliases;
mod base;
mod copies;
mod dynsym;
mod imports;
mod strings;
mod versions;

use anyhow::Result;
use rustc_hash::FxHashMap;

use bald_input_types::{DsoId, DynamicSymbolId, FileRef, GlobalId};
use bald_layout_dyn_select::{DynamicSelection, RefFlags};
use bald_layout_script_types::OutSecs;
use bald_layout_types::{DynInfo, GlobalSet};
use bald_resolve_types::Resolution;

/// The dynamic-symbol builder's complete option surface.
///
/// Keeping this separate from layout's much larger option set makes the
/// subsystem boundary explicit and prevents unrelated output policy from
/// becoming an implicit dependency of symbol selection.
#[derive(Clone, Copy)]
pub struct DynInfoOptions<'a> {
    pub arch: bald_elf::Arch,
    pub shared: bool,
    pub export_dynamic: bool,
    pub hash_style: bald_args_elf::HashStyle,
    pub soname: Option<&'a str>,
    pub output_basename: &'a str,
    pub rpath: Option<&'a str>,
    pub audit: Option<&'a str>,
    pub depaudit: Option<&'a str>,
    pub filter: &'a [String],
    pub auxiliary: &'a [String],
    pub version_script: Option<&'a bald_version_script::VersionScript>,
}

pub struct DynInfoRequest<'a> {
    pub files: &'a [FileRef<'a>],
    pub dsos: &'a [bald_dynamic::SharedObject<'a>],
    pub resolution: &'a Resolution<'a>,
    pub outsecs: &'a mut OutSecs,
    pub options: DynInfoOptions<'a>,
    pub import_flags: &'a FxHashMap<GlobalId, RefFlags>,
    pub import_order: &'a [GlobalId],
    pub exports: Vec<GlobalId>,
    pub export_node: FxHashMap<GlobalId, usize>,
    pub explicit_ver: FxHashMap<GlobalId, (Vec<u8>, bool)>,
    pub preemptible: &'a GlobalSet,
    pub selection: DynamicSelection,
    pub relr_provider: Option<DsoId>,
}

pub fn build_dyn_info(request: DynInfoRequest<'_>) -> Result<DynInfo> {
    let DynInfoRequest {
        files,
        dsos,
        resolution,
        outsecs,
        options,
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
    let mut info = base::new_info(options.arch, options.shared, preemptible);
    base::record_undef_overrides(&mut info, resolution, &effective_dynamic);
    imports::classify(
        &mut info,
        files,
        resolution,
        imports::ImportPolicy {
            arch: options.arch,
            shared: options.shared,
        },
        import_flags,
        import_order,
        &effective_dynamic,
    )?;
    let export_versions = versions::build_definitions(
        &mut info,
        options.version_script,
        options.soname.unwrap_or(options.output_basename),
        exports,
        &export_node,
        &explicit_ver,
    );
    let dynsym = dynsym::build(
        &mut info,
        resolution,
        dynsym::DynsymPolicy {
            shared: options.shared,
            export_dynamic: options.export_dynamic,
            hash_style: options.hash_style,
        },
        import_order,
        &participating_naked,
        &explicit_ver,
    );
    strings::append_loader_strings(
        &mut info,
        dsos,
        &used_dsos,
        &dso_identities,
        strings::LoaderStrings {
            soname: options.soname,
            rpath: options.rpath,
            audit: options.audit,
            depaudit: options.depaudit,
            filter: options.filter,
            auxiliary: options.auxiliary,
        },
    );
    let alias_versions = aliases::build_copy_aliases(
        &mut info,
        dsos,
        resolution,
        options.hash_style,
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
    info.gnu_hash_symoffset = DynamicSymbolId::from_u32(1 + info.dynsyms.len() as u32 - defined);
    Ok(info)
}
