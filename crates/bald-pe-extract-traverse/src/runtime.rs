//! LLD speculatively selects only lazy IR definitions of runtime libcall names.
use anyhow::Result;
use bald_coff_archive::Member;
use bald_pe_driver_lto::lto::Lto;
use bald_pe_extract_types::names::ArchiveNames;
use bald_pe_extract_types::{CachedArchive, ParsedCoff};
use rustc_hash::FxHashMap;
use std::path::PathBuf;

pub(super) fn roots(
    paths: &[PathBuf],
    archives: &FxHashMap<usize, CachedArchive<'_>>,
    names: &ArchiveNames<'_>,
    definers: &[Option<(usize, u64)>],
    lto: &mut Lto<'_, '_>,
    objects: &[ParsedCoff<'_>],
) -> Result<Option<Vec<usize>>> {
    let Some(runtime) = lto.runtime_symbols(objects)? else {
        return Ok(None);
    };
    let mut selected = Vec::new();
    let mut inspected = FxHashMap::default();
    for (id, _) in names.iter().filter(|(_, name)| runtime.contains(*name)) {
        let Some(location) = definers.get(id).copied().flatten() else {
            continue;
        };
        let bitcode = if let Some(&known) = inspected.get(&location) {
            known
        } else {
            let archive = &archives[&location.0];
            let Some(member) = archive
                .members
                .binary_search_by_key(&location.1, |(off, _)| *off)
                .ok()
                .map(|index| &archive.members[index].1)
            else {
                continue;
            };
            let bitcode = match member {
                Member::Coff(bytes) => bald_llvm_lto::is_bitcode(bytes),
                Member::Thin(path) => {
                    let path = paths[location.0]
                        .parent()
                        .unwrap_or_else(|| std::path::Path::new("."))
                        .join(path);
                    bald_llvm_lto::is_bitcode(lto.load_thin(&path)?)
                }
                Member::Import(_) | Member::Meta => false,
            };
            inspected.insert(location, bitcode);
            bitcode
        };
        if bitcode {
            selected.push(id);
        }
    }
    selected.sort_unstable();
    Ok(Some(selected))
}
