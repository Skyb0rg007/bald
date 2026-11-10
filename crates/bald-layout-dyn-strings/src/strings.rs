use anyhow::Result;
use rustc_hash::FxHashSet;

use bald_input_types::DsoId;
use bald_layout_types::DynStringOffset;

use crate::base::append_string as append;

#[derive(Clone, Copy)]
pub struct LoaderStrings<'a> {
    pub archive_order: Option<&'a [DsoId]>,
    pub shared: bool,
    pub soname: Option<&'a str>,
    pub rpath: Option<&'a str>,
    pub audit: Option<&'a str>,
    pub depaudit: Option<&'a str>,
    pub filter: &'a [String],
    pub auxiliary: &'a [String],
}

pub struct LoaderMetadata {
    pub needed: Vec<DynStringOffset>,
    pub soname: Option<DynStringOffset>,
    pub runpath: Option<DynStringOffset>,
    pub audit: Option<DynStringOffset>,
    pub depaudit: Option<DynStringOffset>,
    pub filters: Vec<DynStringOffset>,
    pub auxiliaries: Vec<DynStringOffset>,
}

pub fn append_loader_strings(
    dynstr: &mut Vec<u8>,
    dsos: &[bald_dynamic::SharedObject],
    used_dsos: &FxHashSet<DsoId>,
    identities: &[DsoId],
    strings: LoaderStrings<'_>,
) -> Result<LoaderMetadata> {
    let mut emitted = FxHashSet::default();
    let mut needed_dsos: Vec<_> = dsos
        .iter()
        .enumerate()
        .filter(|(index, dso)| {
            !dso.indirect && (!dso.as_needed || used_dsos.contains(&DsoId::from_usize_unchecked(*index)))
        })
        .filter(|(index, _)| emitted.insert(identities[*index]))
        .map(|(_, dso)| dso)
        .collect();
    if let Some(order) = strings.archive_order {
        let mut ranks = rustc_hash::FxHashMap::default();
        for (rank, id) in order.iter().enumerate() {
            ranks.entry(dsos[id.index()].soname.as_slice()).or_insert(rank);
        }
        needed_dsos.sort_by_key(|dso| ranks.get(dso.soname.as_slice()).copied().unwrap_or(usize::MAX));
    }
    // GNU ld inherits audits from command-line DSOs, including a dropped
    // as-needed DSO, but not their dependencies. Preserve order and deduplicate.
    let inherited = dsos.iter().any(|dso| !dso.audit.is_empty() && !dso.indirect).then(|| {
        let mut seen = FxHashSet::default();
        let mut joined = Vec::new();
        let explicit = strings.depaudit.into_iter().flat_map(|text| text.as_bytes().split(|&b| b == b':'));
        let inherited = dsos
            .iter()
            .filter(|dso| !dso.indirect)
            .flat_map(|dso| &dso.audit)
            .flat_map(|text| text.split(|&b| b == b':'));
        for name in explicit.chain(inherited).filter(|name| !name.is_empty()) {
            if seen.insert(name) {
                if !joined.is_empty() {
                    joined.push(b':');
                }
                joined.extend_from_slice(name);
            }
        }
        joined
    });
    let depaudit = inherited.as_deref().or(strings.depaudit.map(str::as_bytes));
    crate::base::validate_dynstr_growth(
        dynstr.len(),
        needed_dsos
            .iter()
            .map(|dso| dso.soname.len())
            .chain(strings.soname.into_iter().map(str::len))
            .chain(strings.rpath.into_iter().map(|path| bald_input_file_name::restore(path.as_bytes()).len()))
            .chain(strings.audit.into_iter().map(str::len))
            .chain(depaudit.into_iter().map(<[u8]>::len))
            .chain(strings.filter.iter().map(String::len))
            .chain(strings.auxiliary.iter().map(String::len)),
        "dynamic loader",
    )?;
    let mut needed = Vec::new();
    for dso in needed_dsos {
        anyhow::ensure!(
            dso.archive_mode != Some(true) || strings.shared,
            "attempted static link of dynamic object `{}`",
            dso.name
        );
        needed.push(append(dynstr, dso.soname.as_slice()));
    }
    let soname = strings.soname.map(|name| append(dynstr, name.as_bytes()));
    let runpath = strings.rpath.map(|paths| append(dynstr, &bald_input_file_name::restore(paths.as_bytes())));
    let audit = strings.audit.map(|text| append(dynstr, text.as_bytes()));
    let depaudit = depaudit.map(|text| append(dynstr, text));
    let filters = strings.filter.iter().map(|text| append(dynstr, text.as_bytes())).collect();
    let auxiliaries = strings.auxiliary.iter().map(|text| append(dynstr, text.as_bytes())).collect();
    Ok(LoaderMetadata { needed, soname, runpath, audit, depaudit, filters, auxiliaries })
}
/// A hidden, named dynamic symbol supplies the load bias to relocation
/// fields that cannot use RELATIVE. Keep it after the ordinary symbols so
/// their indices and the GNU hash's export range remain unchanged.
pub fn allocate_load_bias(metadata: &mut bald_layout_types::DynamicMetadata) -> anyhow::Result<()> {
    const NAME: &[u8] = b".bald.load_bias";
    crate::base::validate_dynstr_growth(metadata.dynstr.len(), [NAME.len()], "load-bias symbol")?;
    let name = crate::base::append_string(&mut metadata.dynstr, NAME);
    let index = bald_input_types::DynamicSymbolId::from_usize_unchecked(metadata.dynsym_len());
    metadata.unaligned_base = Some((index, name));
    if !metadata.dynsym_hashes.is_empty() {
        metadata.dynsym_hashes.push((bald_elf_hash::elf_hash(NAME), bald_elf_hash::gnu_hash(NAME)).into());
    }
    if !metadata.versym.is_empty() {
        metadata.versym.resize(index.index() + 1, 1);
    }
    Ok(())
}
