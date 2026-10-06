//! What a re-placing patch records about an input archive that holds hot
//! members: its symbol index by member, so a patch can tell index changes
//! its own changed members make from ones that could select differently.
use crate::state::name_key;

/// A member's key in a recorded index: a hash of its stable name.
pub fn member_key(name: &str) -> u64 {
    twox_hash::XxHash3_128::oneshot(name.as_bytes()) as u64
}

/// An archive's imports-and-bitcode digest and sorted symbol index.
pub type Selection = ([u8; 16], Vec<(u128, u64)>);

/// What a link reads from members it has no object for (import records
/// and bitcode), and the symbol index as (name key, member key), sorted.
/// Members sharing a name have no key and make the index unusable.
pub fn selection(data: &[u8]) -> Option<Selection> {
    let archive = bald_coff_archive::Archive::parse(data).ok()?;
    if archive.index.is_empty() {
        return None;
    }
    let mut rest = Vec::new();
    for (_, member) in &archive.members {
        let body = match member {
            bald_coff_archive::Member::Import(body) => body,
            bald_coff_archive::Member::Coff(body)
                if body.starts_with(b"BC\xC0\xDE")
                    || body.starts_with(&[0xDE, 0xC0, 0x17, 0x0B]) =>
            {
                body
            }
            bald_coff_archive::Member::Thin(_) => return None,
            _ => continue,
        };
        rest.extend_from_slice(&(body.len() as u64).to_le_bytes());
        rest.extend_from_slice(body);
    }
    let mut index = Vec::with_capacity(archive.index.len());
    for &(symbol, offset) in &archive.index {
        let at = archive
            .members
            .binary_search_by_key(&offset, |(offset, _)| *offset)
            .ok()?;
        let name = archive.names.get(at)?;
        if name.is_empty() {
            return None;
        }
        index.push((name_key(symbol), member_key(name)));
    }
    index.sort_unstable();
    Some((twox_hash::XxHash3_128::oneshot(&rest).to_le_bytes(), index))
}

fn import_at<'a>(archive: &bald_coff_archive::Archive<'a>, offset: u64) -> Option<&'a [u8]> {
    let at = archive
        .members
        .binary_search_by_key(&offset, |(offset, _)| *offset)
        .ok()?;
    match archive.members[at].1 {
        bald_coff_archive::Member::Import(body) => Some(body),
        _ => None,
    }
}

/// Every name whose first definer, searching the archives in link order,
/// is an import member: what a full link binds it to if a patch's objects
/// newly refer to it. Imports of delay-loaded DLLs and constants are left
/// out.
pub fn importable(datas: &[&[u8]], delay_load: &[String]) -> bald_pe_write_plan::Importable {
    use rayon::prelude::*;
    use rustc_hash::FxHashMap;
    let archives: Vec<bald_coff_archive::Archive<'_>> = datas
        .par_iter()
        .filter(|data| bald_coff_archive::is_archive(data))
        .filter_map(|data| bald_coff_archive::Archive::parse(data).ok())
        .collect();
    // Names import members offer, then each one's first definer.
    let mut offered: FxHashMap<&[u8], &[u8]> = FxHashMap::default();
    for archive in &archives {
        for &(name, offset) in &archive.index {
            if let Some(body) = import_at(archive, offset) {
                offered.entry(name).or_insert(body);
            }
        }
    }
    // Per archive: (name, its import member's body if it is one).
    type Definers<'a> = Vec<(&'a [u8], Option<&'a [u8]>)>;
    let candidates: Vec<Definers<'_>> = archives
        .par_iter()
        .map(|archive| {
            archive
                .index
                .iter()
                .filter(|(name, _)| offered.contains_key(name))
                .map(|&(name, offset)| (name, import_at(archive, offset)))
                .collect()
        })
        .collect();
    let mut first: FxHashMap<&[u8], Option<&[u8]>> = FxHashMap::default();
    for (name, body) in candidates.into_iter().flatten() {
        first.entry(name).or_insert(body);
    }
    let mut out = bald_pe_write_plan::Importable::default();
    let mut specs: FxHashMap<bald_pe_write_plan::ImportSpec, u32> = FxHashMap::default();
    for (name, body) in first {
        let Some(import) = body.and_then(|b| bald_coff_archive::parse_short_import(b).ok()) else {
            continue;
        };
        let delayed = delay_load
            .iter()
            .any(|dll| dll.eq_ignore_ascii_case(&import.dll));
        let slot = name.starts_with(b"__imp_");
        if delayed
            // Code (0) and data (1); a constant (2) has no slot to bind.
            || import.import_type > 1
            || (!slot && import.import_type != bald_coff_archive::IMPORT_TYPE_CODE)
        {
            continue;
        }
        let spec = bald_pe_write_plan::ImportSpec {
            dll: import.dll,
            name: (import.name_type != bald_coff_archive::IMPORT_NAME_ORDINAL)
                .then_some(import.import_name),
            hint: import.ordinal_or_hint,
        };
        let next = out.specs.len() as u32;
        let index = *specs.entry(spec.clone()).or_insert_with(|| {
            out.specs.push(spec);
            next
        });
        out.names
            .push((name_key(name), index << 1 | u32::from(!slot)));
    }
    out.names.sort_unstable();
    out
}
