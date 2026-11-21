use anyhow::{Context, Result};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

use bald_elf_hash::elf_hash;
use bald_elf_types::{VER_FLG_BASE, VER_NDX_GLOBAL, VER_NDX_LOCAL, VERSYM_HIDDEN};
use bald_input_types::{DsoId, GlobalId};
use bald_layout_dyn_select::EffectiveDynamic;
use bald_layout_types::{DynStringOffset, VerDef, VerNeed, VersionRequirement};
use bald_resolve_types::Resolution;
use bald_version_script::{ExportNodes, VersionScript};

use crate::base::{append_string, dynamic_metadata};

const VER_FLG_WEAK: u16 = 2;

pub struct Definitions {
    pub exports: Vec<GlobalId>,
    pub records: Vec<VerDef>,
    /// Each version-script node's version index.
    pub(crate) node_versions: Vec<u16>,
    /// `.symver` bindings, which win over the script.
    pub explicit_versions: FxHashMap<GlobalId, u16>,
}

impl Definitions {
    /// The version an export is defined under, given the export-to-node map
    /// these definitions were built from. Large shared links export over a
    /// million symbols, so the versions are found here, in parallel, rather
    /// than collected into one map up front.
    pub(crate) fn version(&self, export_node: &ExportNodes, global: GlobalId) -> u16 {
        self.explicit_versions
            .get(&global)
            .copied()
            .or_else(|| {
                let node = export_node.get(global.index())?;
                self.node_versions.get(node).copied()
            })
            .unwrap_or(VER_NDX_GLOBAL)
    }
}

pub fn build_definitions(
    dynstr: &mut Vec<u8>,
    script: Option<&VersionScript>,
    base_name: &str,
    exports: Vec<GlobalId>,
    explicit_versions: &FxHashMap<GlobalId, (Vec<u8>, bool)>,
    define_undeclared: bool,
) -> Result<Definitions> {
    let named_definition_count =
        script.into_iter().flat_map(|script| &script.nodes).filter(|node| node.name.is_some()).count();
    validate_version_count(
        named_definition_count.checked_add(2).context("ELF version-definition count overflows usize")?,
    )?;
    let definition_names = script.filter(|script| script.has_named_version()).into_iter().flat_map(|script| {
        std::iter::once(base_name.len())
            .chain(script.nodes.iter().filter_map(|node| node.name.as_ref().map(|name| name.len())))
    });
    crate::base::validate_dynstr_growth(dynstr.len(), definition_names, "version definition")?;
    let mut explicit = FxHashMap::default();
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
                parent_name_offsets: Vec::new(),
            });
            let mut next = 2u16;
            let mut name_offsets = FxHashMap::default();
            for node in &script.nodes {
                match &node.name {
                    Some(name) => {
                        let offset = append_string(dynstr, name.as_slice());
                        name_offsets.insert(name.as_slice(), offset);
                        version_by_name.insert(name.as_slice().to_vec(), next);
                        node_indices.push(next);
                        next += 1;
                    }
                    // GNU ld gives an anonymous node's globals the
                    // --default-symver version (always node 0), if any.
                    None => node_indices.push(
                        script
                            .default_node()
                            .and_then(|node| node_indices.get(node).copied())
                            .unwrap_or(VER_NDX_GLOBAL),
                    ),
                }
            }
            let used_versions = std::cell::OnceCell::<FxHashSet<&[u8]>>::new();
            for (index, node) in script.nodes.iter().enumerate() {
                let Some(name) = node.name() else {
                    continue;
                };
                let unused_empty = !script.lld
                    && script.default_node() != Some(index)
                    && node.patterns(false, false).is_empty()
                    && node.patterns(false, true).is_empty()
                    && node.patterns(true, false).is_empty()
                    && node.patterns(true, true).is_empty()
                    && !used_versions
                        .get_or_init(|| explicit_versions.values().map(|(name, _)| name.as_slice()).collect())
                        .contains(name.as_ref() as &[u8]);
                records.push(VerDef {
                    ndx: node_indices[index],
                    flags: if unused_empty { VER_FLG_WEAK } else { 0 },
                    name_off: name_offsets[name.as_ref() as &[u8]],
                    hash: elf_hash(name.as_ref()),
                    parent_name_offsets: node
                        .parents
                        .iter()
                        // LLD accepts dependencies for script validation but
                        // does not serialize them into version definitions.
                        .filter(|_| !script.lld)
                        .rev()
                        .filter_map(|parent| name_offsets.get(parent.as_slice()).copied())
                        .collect(),
                });
            }
        } else {
            node_indices = vec![VER_NDX_GLOBAL; script.nodes.len()];
        }
    }
    if define_undeclared && !explicit_versions.is_empty() {
        define_undeclared_versions(dynstr, base_name, explicit_versions, &mut records, &mut version_by_name)?;
    }
    // Explicit `.symver` wins over the version-script node. A single `@`
    // marks a non-default binding hidden from unversioned lookup.
    for (&global_index, (version, default)) in explicit_versions {
        if let Some(&index) = version_by_name.get(version) {
            explicit.insert(global_index, if *default { index } else { index | VERSYM_HIDDEN });
        }
    }
    Ok(Definitions { exports, records, node_versions: node_indices, explicit_versions: explicit })
}

/// GNU marks pattern-free nodes weak until an actual definition's .symver
/// uses them. Hidden definitions count too, independently of dynamic exports.
/// Ordinary version scripts allocate no map and never traverse `names`.
pub fn mark_empty_definitions<'a>(
    definitions: &mut Definitions,
    script: &VersionScript,
    names: impl IntoIterator<Item = &'a [u8]>,
) {
    if script.lld {
        return;
    }
    let mut unused: FxHashMap<&[u8], usize> = FxHashMap::default();
    let mut record = 1;
    for (index, node) in script.nodes.iter().enumerate() {
        let Some(name) = node.name() else { continue };
        if script.default_node() != Some(index)
            && [
                node.patterns(false, false),
                node.patterns(false, true),
                node.patterns(true, false),
                node.patterns(true, true),
            ]
            .iter()
            .all(|patterns| patterns.is_empty())
        {
            definitions.records[record].flags |= 2; // VER_FLG_WEAK
            unused.insert(name.as_ref(), record);
        }
        record += 1;
    }
    if unused.is_empty() {
        return;
    }
    for name in names {
        if let Some(at) = name.iter().position(|&byte| byte == b'@') {
            let version = name[at + 1..].strip_prefix(b"@").unwrap_or(&name[at + 1..]);
            if let Some(record) = unused.remove(version) {
                definitions.records[record].flags &= !2;
                if unused.is_empty() {
                    break;
                }
            }
        }
    }
}

pub struct Requirements {
    pub symbols: Vec<u16>,
    pub needed: Vec<VerNeed>,
}

pub struct RequirementInputs<'a, 'link> {
    pub lld: bool,
    pub needed_names: &'a [DynStringOffset],
    pub dynsyms: &'a [GlobalId],
    pub verdefs: &'a [VerDef],
    pub definitions: &'a Definitions,
    pub export_node: &'a ExportNodes,
    pub alias_versions: Vec<Option<(DsoId, &'link [u8])>>,
    pub relr_provider: Option<DsoId>,
    /// `-z mark-plt`: require GLIBC_2.36 of the libc already required.
    pub mark_plt: bool,
}

pub fn build_requirements<'link>(
    dynstr: &mut Vec<u8>,
    dsos: &[bald_dynamic::SharedObject<'link>],
    resolution: &Resolution<'link>,
    effective: &FxHashMap<GlobalId, EffectiveDynamic>,
    inputs: RequirementInputs<'_, 'link>,
) -> Result<Requirements> {
    const RELR_VERSION: &[u8] = b"GLIBC_ABI_DT_RELR";

    let alias_versions: Vec<_> = inputs
        .alias_versions
        .into_iter()
        .map(|version| {
            version
                .filter(|(dso, _)| inputs.lld || !(dsos[dso.index()].indirect || dsos[dso.index()].copied_dependency))
        })
        .collect();
    // The version a dynamic symbol's providing DSO defines it under.
    let provider_version = |global_index: GlobalId, metadata: Option<EffectiveDynamic>| {
        let metadata = metadata?;
        let dso = metadata.source.dso()?;
        let provider = &dsos[dso.index()];
        if !inputs.lld && (provider.indirect || provider.copied_dependency) {
            return None;
        }
        provider
            .definition(resolution.globals[global_index.index()].name())
            .and_then(|symbol| symbol.version)
            .map(|version| (dso, version))
    };
    // Each symbol's provider (a cold DSO table probe) or export version,
    // found once and in parallel: TensorFlow exports half a million.
    let provided: Vec<Result<(DsoId, &'link [u8]), u16>> = inputs
        .dynsyms
        .par_iter()
        .map(|&global_index| {
            let metadata = dynamic_metadata(global_index, resolution, effective);
            provider_version(global_index, metadata).ok_or_else(|| {
                if inputs.lld && metadata.is_some_and(|metadata| metadata.source.dso().is_none()) {
                    VER_NDX_LOCAL
                } else {
                    inputs.definitions.version(inputs.export_node, global_index)
                }
            })
        })
        .collect();
    let mut unique_requirements: FxHashSet<(DsoId, &'link [u8])> =
        provided.iter().filter_map(|provided| provided.ok()).collect();
    unique_requirements.extend(alias_versions.iter().flatten().copied());
    // GNU ld and lld mark only a libc the output already requires a
    // GLIBC_2.* version of: one dropped by --as-needed, or needed without
    // versioned references, gets no bare requirement.
    let relr_provider = inputs.relr_provider.filter(|&provider| {
        unique_requirements.iter().any(|&(dso, version)| dso == provider && version.starts_with(b"GLIBC_2."))
    });
    if let Some(dso) = relr_provider {
        unique_requirements.insert((dso, RELR_VERSION));
    }
    // GNU ld's rule: the libc.so.* this output already needs a GLIBC_2.*
    // version of gets GLIBC_2.36 too, the first loader to read the marks.
    let mark_plt_libc = if inputs.mark_plt {
        unique_requirements
            .iter()
            .find(|&&(dso, version)| {
                dsos[dso.index()].soname.starts_with(b"libc.so.") && version.starts_with(b"GLIBC_2.")
            })
            .map(|&(dso, _)| dso)
    } else {
        None
    };
    if let Some(libc) = mark_plt_libc {
        unique_requirements.insert((libc, b"GLIBC_2.36"));
    }
    let provider_dsos: FxHashSet<DsoId> = unique_requirements.iter().map(|&(dso, _)| dso).collect();
    crate::base::validate_dynstr_growth(
        dynstr.len(),
        unique_requirements
            .iter()
            .map(|(_, name)| name.len())
            .chain(provider_dsos.iter().map(|dso| dsos[dso.index()].soname.len())),
        "version requirement",
    )?;
    let named_definition_count =
        inputs.verdefs.iter().filter(|definition| definition.flags & VER_FLG_BASE == 0).count();
    validate_version_count(
        unique_requirements
            .len()
            .checked_add(named_definition_count)
            .and_then(|count| count.checked_add(2))
            .context("ELF version index count overflows usize")?,
    )?;
    let mut versym = vec![VER_NDX_LOCAL];
    let mut per_dso: FxHashMap<DsoId, Vec<VersionRequirement>> = FxHashMap::default();
    let mut seen = FxHashMap::default();
    // Verdef and verneed share one index space. Named definitions occupy the
    // first indices after the base version.
    let mut next_version = 2 + named_definition_count as u16;
    for (&provided, &global) in provided.iter().zip(inputs.dynsyms) {
        let version = match provided {
            Ok((dso, name)) => intern_requirement(
                dynstr,
                &mut per_dso,
                &mut seen,
                &mut next_version,
                dso,
                name,
                inputs.lld && resolution.globals[global.index()].strong_ref().is_none(),
            ),
            Err(version) => version,
        };
        versym.push(version);
    }
    for version in alias_versions {
        versym.push(match version {
            Some((dso, name)) => {
                intern_requirement(dynstr, &mut per_dso, &mut seen, &mut next_version, dso, name, false)
            }
            None => VER_NDX_GLOBAL,
        });
    }
    // A bare RELR dependency advertises loader support without a versym
    // entry referring to it.
    if let Some(dso) = relr_provider {
        intern_requirement(dynstr, &mut per_dso, &mut seen, &mut next_version, dso, RELR_VERSION, false);
    }
    // Like RELR's, the mark-plt requirement has no versym entry.
    if let Some(libc) = mark_plt_libc {
        intern_requirement(dynstr, &mut per_dso, &mut seen, &mut next_version, libc, b"GLIBC_2.36", false);
    }
    let mut verneeds = Vec::new();
    if next_version > 2 || !inputs.verdefs.is_empty() {
        for (dso, object) in dsos.iter().enumerate() {
            if let Some(auxes) = per_dso.remove(&DsoId::from_usize_unchecked(dso)) {
                let name = object.soname.as_slice();
                let soname_off = inputs
                    .needed_names
                    .iter()
                    .copied()
                    .find(|offset| {
                        let tail = &dynstr[offset.get() as usize..];
                        tail.starts_with(name) && tail.get(name.len()) == Some(&0)
                    })
                    .unwrap_or_else(|| append_string(dynstr, name));
                verneeds.push(VerNeed { soname_off, auxes });
            }
        }
        // GNU ld prepends each new file and each new version to its list
        // (`_bfd_elf_link_find_version_dependencies`): the latest first.
        if !inputs.lld {
            verneeds.iter_mut().for_each(|need| need.auxes.reverse());
            verneeds.sort_by_key(|need| std::cmp::Reverse(need.auxes.last().map(|aux| aux.index)));
        }
    } else {
        versym.clear();
    }
    Ok(Requirements { symbols: versym, needed: verneeds })
}

// Bit 15 of a versym is the hidden flag, not part of the version index.
/// GNU ld defines a version an executable's `.symver` names when no script
/// node declares it, after the script's, with the base record if there is
/// none yet; first-defined global first.
#[cold]
#[inline(never)]
fn define_undeclared_versions(
    dynstr: &mut Vec<u8>,
    base_name: &str,
    explicit_versions: &FxHashMap<GlobalId, (Vec<u8>, bool)>,
    records: &mut Vec<VerDef>,
    version_by_name: &mut FxHashMap<Vec<u8>, u16>,
) -> Result<()> {
    let mut undeclared: Vec<(GlobalId, &[u8])> = explicit_versions
        .iter()
        .filter(|(_, (version, _))| !version_by_name.contains_key(version))
        .map(|(&global, (version, _))| (global, version.as_slice()))
        .collect();
    undeclared.sort_unstable();
    let mut names: Vec<&[u8]> = Vec::new();
    let mut seen = FxHashSet::default();
    for (_, version) in undeclared {
        // Keep first-global order without searching all earlier version names.
        // Adjacent repetitions (including the one-version case) need no hash.
        if names.last() != Some(&version) && seen.insert(version) {
            names.push(version);
        }
    }
    if names.is_empty() {
        return Ok(());
    }
    validate_version_count(records.len().max(1) + names.len() + 1)?;
    let base = records.is_empty().then_some(base_name.len());
    crate::base::validate_dynstr_growth(
        dynstr.len(),
        base.into_iter().chain(names.iter().map(|name| name.len())),
        "version definition",
    )?;
    if records.is_empty() {
        records.push(VerDef {
            ndx: VER_NDX_GLOBAL,
            flags: VER_FLG_BASE,
            name_off: append_string(dynstr, base_name.as_bytes()),
            hash: elf_hash(base_name.as_bytes()),
            parent_name_offsets: Vec::new(),
        });
    }
    for name in names {
        let ndx = records.len() as u16 + 1;
        records.push(VerDef {
            ndx,
            flags: 0,
            name_off: append_string(dynstr, name),
            hash: elf_hash(name),
            parent_name_offsets: Vec::new(),
        });
        version_by_name.insert(name.to_vec(), ndx);
    }
    Ok(())
}

fn validate_version_count(next_index: usize) -> Result<()> {
    anyhow::ensure!(next_index <= usize::from(VERSYM_HIDDEN), "ELF version index count exceeds the 15-bit namespace");
    Ok(())
}

fn intern_requirement<'link>(
    dynstr: &mut Vec<u8>,
    per_dso: &mut FxHashMap<DsoId, Vec<VersionRequirement>>,
    seen: &mut FxHashMap<(DsoId, &'link [u8]), (u16, usize)>,
    next_version: &mut u16,
    dso: DsoId,
    name: &'link [u8],
    weak: bool,
) -> u16 {
    if let Some(&(index, offset)) = seen.get(&(dso, name)) {
        if !weak {
            per_dso.get_mut(&dso).unwrap()[offset].flags = 0;
        }
        return index;
    }
    let index = *next_version;
    *next_version += 1;
    let name_off = append_string(dynstr, name);
    let auxes = per_dso.entry(dso).or_default();
    seen.insert((dso, name), (index, auxes.len()));
    auxes.push(VersionRequirement { hash: elf_hash(name), index, flags: if weak { 2 } else { 0 }, name: name_off });
    index
}

#[cfg(test)]
mod tests {
    use super::{GlobalId, VERSYM_HIDDEN, build_definitions};
    use rustc_hash::FxHashMap;

    #[test]
    fn only_gnu_serializes_version_dependencies() {
        for lld in [false, true] {
            let script = bald_version_script::VersionScript::parse_with("V1 {}; V2 {} V1;", lld).unwrap();
            let definitions =
                build_definitions(&mut vec![0], Some(&script), "test.so", Vec::new(), &FxHashMap::default(), false)
                    .unwrap();
            assert_eq!(definitions.records[2].parent_name_offsets.len(), usize::from(!lld));
        }
    }

    /// A GNU-mode executable's `.symver` versions become version
    /// definitions after a base record, first-defined global first.
    #[test]
    fn executable_symver_versions_are_defined_without_a_script() {
        let global = GlobalId::from_usize_unchecked;
        let mut explicit = FxHashMap::default();
        explicit.insert(global(4), (b"V1".to_vec(), false));
        explicit.insert(global(2), (b"V2".to_vec(), true));
        explicit.insert(global(3), (b"V2".to_vec(), false));
        let mut dynstr = vec![0];
        let defs = build_definitions(&mut dynstr, None, "a.out", Vec::new(), &explicit, true).unwrap();
        let names: Vec<_> = (defs.records.iter())
            .map(|r| {
                let at = r.name_off.index();
                (r.ndx, &dynstr[at..at + dynstr[at..].iter().position(|&b| b == 0).unwrap()])
            })
            .collect();
        assert_eq!(names, [(1, b"a.out".as_slice()), (2, b"V2"), (3, b"V1")]);
        assert_eq!(defs.explicit_versions[&global(2)], 2);
        assert_eq!(defs.explicit_versions[&global(3)], 2 | VERSYM_HIDDEN);
        assert_eq!(defs.explicit_versions[&global(4)], 3 | VERSYM_HIDDEN);
        let mut dynstr = vec![0];
        let defs = build_definitions(&mut dynstr, None, "a.out", Vec::new(), &explicit, false).unwrap();
        assert!(defs.records.is_empty() && defs.explicit_versions.is_empty());
    }
}
