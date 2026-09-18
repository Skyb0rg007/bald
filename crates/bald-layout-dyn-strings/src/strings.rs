use anyhow::Result;
use rustc_hash::FxHashSet;

use bald_input_types::DsoId;
use bald_layout_types::DynStringOffset;

#[derive(Clone, Copy)]
pub struct LoaderStrings<'a> {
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
    let needed_dsos: Vec<_> = dsos
        .iter()
        .enumerate()
        .filter(|(index, dso)| {
            !dso.as_needed || used_dsos.contains(&DsoId::from_usize_unchecked(*index))
        })
        .filter(|(index, _)| emitted.insert(identities[*index]))
        .map(|(_, dso)| dso)
        .collect();
    crate::base::validate_dynstr_growth(
        dynstr.len(),
        needed_dsos
            .iter()
            .map(|dso| dso.soname.len())
            .chain(strings.soname.into_iter().map(str::len))
            .chain(
                strings
                    .rpath
                    .filter(|paths| !paths.is_empty())
                    .into_iter()
                    .map(str::len),
            )
            .chain(strings.audit.into_iter().map(str::len))
            .chain(strings.depaudit.into_iter().map(str::len))
            .chain(strings.filter.iter().map(String::len))
            .chain(strings.auxiliary.iter().map(String::len)),
        "dynamic loader",
    )?;
    let mut needed = Vec::new();
    for dso in needed_dsos {
        needed.push(append(dynstr, dso.soname.as_bytes()));
    }
    let soname = strings.soname.map(|name| append(dynstr, name.as_bytes()));
    let runpath = strings
        .rpath
        .filter(|paths| !paths.is_empty())
        .map(|paths| append(dynstr, paths.as_bytes()));
    let audit = strings.audit.map(|text| append(dynstr, text.as_bytes()));
    let depaudit = strings.depaudit.map(|text| append(dynstr, text.as_bytes()));
    let filters = strings
        .filter
        .iter()
        .map(|text| append(dynstr, text.as_bytes()))
        .collect();
    let auxiliaries = strings
        .auxiliary
        .iter()
        .map(|text| append(dynstr, text.as_bytes()))
        .collect();
    Ok(LoaderMetadata {
        needed,
        soname,
        runpath,
        audit,
        depaudit,
        filters,
        auxiliaries,
    })
}

fn append(table: &mut Vec<u8>, text: &[u8]) -> DynStringOffset {
    let offset = DynStringOffset::from_usize_unchecked(table.len());
    table.extend_from_slice(text);
    table.push(0);
    offset
}
