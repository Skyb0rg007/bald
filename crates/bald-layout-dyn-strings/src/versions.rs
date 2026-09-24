use anyhow::{Context, Result};
use rustc_hash::{FxHashMap, FxHashSet};

use bald_elf::{VER_FLG_BASE, VER_NDX_GLOBAL, VER_NDX_LOCAL, VERSYM_HIDDEN};
use bald_elf_hash::elf_hash;
use bald_input_types::{DsoId, GlobalId};
use bald_layout_dyn_select::EffectiveDynamic;
use bald_layout_types::{DynStringOffset, VerDef, VerNeed, VersionRequirement};
use bald_resolve_types::Resolution;
use bald_version_script::VersionScript;

use crate::base::dynamic_metadata;

pub struct Definitions {
    pub exports: Vec<GlobalId>,
    pub records: Vec<VerDef>,
    pub by_global: FxHashMap<GlobalId, u16>,
}

pub fn build_definitions(
    dynstr: &mut Vec<u8>,
    script: Option<&VersionScript>,
    base_name: &str,
    exports: Vec<GlobalId>,
    export_node: &FxHashMap<GlobalId, usize>,
    explicit_versions: &FxHashMap<GlobalId, (Vec<u8>, bool)>,
) -> Result<Definitions> {
    let named_definition_count = script
        .into_iter()
        .flat_map(|script| &script.nodes)
        .filter(|node| node.name.is_some())
        .count();
    u16::try_from(
        named_definition_count
            .checked_add(2)
            .context("ELF version-definition count overflows usize")?,
    )
    .context("ELF version-definition count exceeds u16")?;
    let definition_names = script
        .filter(|script| script.has_named_version())
        .into_iter()
        .flat_map(|script| {
            std::iter::once(base_name.len()).chain(
                script
                    .nodes
                    .iter()
                    .filter_map(|node| node.name.as_ref().map(String::len)),
            )
        });
    crate::base::validate_dynstr_growth(dynstr.len(), definition_names, "version definition")?;
    let mut export_versions = FxHashMap::default();
    let mut records = Vec::new();
    let mut node_indices = Vec::new();
    let mut version_by_name = FxHashMap::default();
    if let Some(script) = script {
        if script.has_named_version() {
            let base_offset = append_string(dynstr, base_name.as_bytes());
            records.push(VerDef {
                ndx: VER_NDX_GLOBAL,
                flags: VER_FLG_BASE,
                name_off: base_offset,
                hash: elf_hash(base_name.as_bytes()),
                parent_name_off: None,
            });
            let mut next = 2u16;
            let mut name_offsets = FxHashMap::default();
            for node in &script.nodes {
                match &node.name {
                    Some(name) => {
                        let offset = append_string(dynstr, name.as_bytes());
                        name_offsets.insert(name.as_str(), offset);
                        version_by_name.insert(name.clone().into_bytes(), next);
                        node_indices.push(next);
                        next += 1;
                    }
                    None => node_indices.push(VER_NDX_GLOBAL),
                }
            }
            for (index, node) in script.nodes.iter().enumerate() {
                let Some(name) = node.name.as_deref() else {
                    continue;
                };
                records.push(VerDef {
                    ndx: node_indices[index],
                    flags: 0,
                    name_off: name_offsets[name],
                    hash: elf_hash(name.as_bytes()),
                    parent_name_off: node
                        .parent
                        .as_deref()
                        .and_then(|parent| name_offsets.get(parent).copied()),
                });
            }
        } else {
            node_indices = vec![VER_NDX_GLOBAL; script.nodes.len()];
        }
    }
    // Large shared links export over a million symbols; growing the map
    // one rehash at a time dominated this pass.
    export_versions.reserve(export_node.len());
    for (&global_index, &node) in export_node {
        let version = node_indices.get(node).copied().unwrap_or(VER_NDX_GLOBAL);
        if version != VER_NDX_GLOBAL {
            export_versions.insert(global_index, version);
        }
    }
    // Explicit `.symver` wins over the version-script node. A single `@`
    // marks a non-default binding hidden from unversioned lookup.
    for (&global_index, (version, default)) in explicit_versions {
        if let Some(&index) = version_by_name.get(version) {
            export_versions.insert(
                global_index,
                if *default {
                    index
                } else {
                    index | VERSYM_HIDDEN
                },
            );
        }
    }
    Ok(Definitions {
        exports,
        records,
        by_global: export_versions,
    })
}

pub struct Requirements {
    pub symbols: Vec<u16>,
    pub needed: Vec<VerNeed>,
}

pub struct RequirementInputs<'a, 'link> {
    pub dynsyms: &'a [GlobalId],
    pub verdefs: &'a [VerDef],
    pub export_versions: &'a FxHashMap<GlobalId, u16>,
    pub alias_versions: Vec<Option<(DsoId, &'link [u8])>>,
    pub relr_provider: Option<DsoId>,
}

pub fn build_requirements<'link>(
    dynstr: &mut Vec<u8>,
    dsos: &[bald_dynamic::SharedObject<'link>],
    resolution: &Resolution<'link>,
    effective: &FxHashMap<GlobalId, EffectiveDynamic>,
    inputs: RequirementInputs<'_, 'link>,
) -> Result<Requirements> {
    const RELR_VERSION: &[u8] = b"GLIBC_ABI_DT_RELR";

    let mut unique_requirements: FxHashSet<(DsoId, &'link [u8])> = FxHashSet::default();
    for &global_index in inputs.dynsyms {
        let global = &resolution.globals[global_index.index()];
        let Some((dso, version)) =
            dynamic_metadata(global_index, resolution, effective).and_then(|metadata| {
                let dso = metadata.source.dso()?;
                dsos[dso.index()]
                    .defs
                    .get(global.name)
                    .and_then(|symbol| symbol.version)
                    .map(|version| (dso, version))
            })
        else {
            continue;
        };
        unique_requirements.insert((dso, version));
    }
    unique_requirements.extend(inputs.alias_versions.iter().flatten().copied());
    if let Some(dso) = inputs.relr_provider {
        unique_requirements.insert((dso, RELR_VERSION));
    }
    let provider_dsos: FxHashSet<DsoId> = unique_requirements.iter().map(|&(dso, _)| dso).collect();
    crate::base::validate_dynstr_growth(
        dynstr.len(),
        unique_requirements
            .iter()
            .map(|(_, name)| name.len())
            .chain(
                provider_dsos
                    .iter()
                    .map(|dso| dsos[dso.index()].soname.len()),
            ),
        "version requirement",
    )?;
    let named_definition_count = inputs
        .verdefs
        .iter()
        .filter(|definition| definition.flags & VER_FLG_BASE == 0)
        .count();
    u16::try_from(
        unique_requirements
            .len()
            .checked_add(named_definition_count)
            .and_then(|count| count.checked_add(2))
            .context("ELF version index count overflows usize")?,
    )
    .context("ELF version index count exceeds u16")?;
    let mut versym = vec![VER_NDX_LOCAL];
    let mut per_dso: FxHashMap<DsoId, Vec<VersionRequirement>> = FxHashMap::default();
    let mut seen = FxHashMap::default();
    // Verdef and verneed share one index space. Named definitions occupy the
    // first indices after the base version.
    let mut next_version = 2 + inputs
        .verdefs
        .iter()
        .filter(|definition| definition.flags & VER_FLG_BASE == 0)
        .count() as u16;
    for &global_index in inputs.dynsyms {
        let global = &resolution.globals[global_index.index()];
        let provider_version =
            dynamic_metadata(global_index, resolution, effective).and_then(|metadata| {
                let dso = metadata.source.dso()?;
                dsos[dso.index()]
                    .defs
                    .get(global.name)
                    .and_then(|symbol| symbol.version)
                    .map(|version| (dso, version))
            });
        let version = provider_version.map_or_else(
            || {
                inputs
                    .export_versions
                    .get(&global_index)
                    .copied()
                    .unwrap_or(VER_NDX_GLOBAL)
            },
            |(dso, name)| {
                intern_requirement(
                    dynstr,
                    &mut per_dso,
                    &mut seen,
                    &mut next_version,
                    dso,
                    name,
                )
            },
        );
        versym.push(version);
    }
    for version in inputs.alias_versions {
        versym.push(match version {
            Some((dso, name)) => intern_requirement(
                dynstr,
                &mut per_dso,
                &mut seen,
                &mut next_version,
                dso,
                name,
            ),
            None => VER_NDX_GLOBAL,
        });
    }
    // A bare RELR dependency advertises loader support without a versym
    // entry referring to it.
    if let Some(dso) = inputs.relr_provider {
        intern_requirement(
            dynstr,
            &mut per_dso,
            &mut seen,
            &mut next_version,
            dso,
            RELR_VERSION,
        );
    }
    let mut verneeds = Vec::new();
    if next_version > 2 || !inputs.verdefs.is_empty() {
        for (dso, object) in dsos.iter().enumerate() {
            if let Some(auxes) = per_dso.remove(&DsoId::from_usize_unchecked(dso)) {
                let soname_off = append_string(dynstr, object.soname.as_bytes());
                verneeds.push(VerNeed { soname_off, auxes });
            }
        }
    } else {
        versym.clear();
    }
    Ok(Requirements {
        symbols: versym,
        needed: verneeds,
    })
}

fn intern_requirement<'link>(
    dynstr: &mut Vec<u8>,
    per_dso: &mut FxHashMap<DsoId, Vec<VersionRequirement>>,
    seen: &mut FxHashMap<(DsoId, &'link [u8]), u16>,
    next_version: &mut u16,
    dso: DsoId,
    name: &'link [u8],
) -> u16 {
    *seen.entry((dso, name)).or_insert_with(|| {
        let index = *next_version;
        *next_version += 1;
        let name_off = append_string(dynstr, name);
        per_dso.entry(dso).or_default().push(VersionRequirement {
            hash: elf_hash(name),
            index,
            name: name_off,
        });
        index
    })
}

fn append_string(table: &mut Vec<u8>, text: &[u8]) -> DynStringOffset {
    let offset = DynStringOffset::from_usize_unchecked(table.len());
    table.extend_from_slice(text);
    table.push(0);
    offset
}
