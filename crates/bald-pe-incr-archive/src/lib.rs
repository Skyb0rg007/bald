//! What a re-placing PE patch records about input archives: each one's
//! symbol index by member, so a patch can tell index changes its own
//! changed members make from ones that could select differently, and the
//! names a full link would bind to imports.
use bald_pe_incr_state::state::name_key;

/// A member's key in a recorded index: a hash of its stable name.
pub fn member_key(name: &str) -> u64 {
    twox_hash::XxHash3_128::oneshot(name.as_bytes()) as u64
}

/// An archive's imports-and-bitcode digest, and its symbol index as
/// (member key, digest of the names it defines), sorted by member.
pub type Selection = ([u8; 16], Vec<(u64, u64)>);

/// What a link reads from members it has no object for (import records
/// and bitcode), and the symbol index by member: which members' symbols
/// changed is all a patch needs to know. Members sharing a name have no
/// key and make the index unusable.
pub fn selection(data: &[u8]) -> Option<Selection> {
    selection_of(&bald_coff_archive::Archive::parse(data).ok()?)
}

/// `selection` of an archive already parsed.
pub fn selection_of(archive: &bald_coff_archive::Archive<'_>) -> Option<Selection> {
    // An archive without an index (a Rust facade crate's rlib) offers a
    // link nothing: its selection is empty.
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
    // Each member's names, in index order, hashed together.
    let mut entries: Vec<(usize, &[u8])> = Vec::with_capacity(archive.index.len());
    for &(symbol, offset) in &archive.index {
        let at = archive
            .members
            .binary_search_by_key(&offset, |(offset, _)| *offset)
            .ok()?;
        if archive.names.get(at)?.is_empty() {
            return None;
        }
        entries.push((at, symbol));
    }
    entries.sort_by_key(|entry| entry.0);
    let mut members: Vec<(u64, u64)> = entries
        .chunk_by(|a, b| a.0 == b.0)
        .map(|group| {
            let mut names = Vec::new();
            for (_, name) in group {
                names.extend_from_slice(name);
                names.push(0);
            }
            (
                member_key(&archive.names[group[0].0]),
                twox_hash::XxHash3_128::oneshot(&names) as u64,
            )
        })
        .collect();
    members.sort_unstable();
    Some((
        twox_hash::XxHash3_128::oneshot(&rest).to_le_bytes(),
        members,
    ))
}

/// What a full incremental link records about its archives, each parsed
/// once: per archive its selection digest (`bald_pe_incremental`) and
/// index by member, and the names it would bind to imports.
pub fn record(
    paths: &[std::path::PathBuf],
    datas: &[&[u8]],
    delay_load: &[String],
) -> bald_pe_write_plan::ArchiveRecord {
    use rayon::prelude::*;
    let parsed: Vec<(String, Option<bald_coff_archive::Archive<'_>>)> = paths
        .par_iter()
        .zip(datas)
        .filter(|(_, data)| bald_coff_archive::is_archive(data))
        .map(|(path, data)| {
            (
                path.display().to_string(),
                bald_coff_archive::Archive::parse(data).ok(),
            )
        })
        .collect();
    let digests: Vec<_> = parsed
        .par_iter()
        .map(|(path, archive)| {
            let digest = archive
                .as_ref()
                .and_then(bald_pe_incremental::incremental::archive_digest_of);
            (path.clone(), digest.unwrap_or([0; 16]))
        })
        .collect();
    let indexes: Vec<_> = parsed
        .par_iter()
        .map(|(path, archive)| {
            archive
                .as_ref()
                .and_then(selection_of)
                .map(|(rest, index)| (path.clone(), rest, index))
        })
        .collect();
    let archives: Vec<_> = parsed
        .into_iter()
        .filter_map(|(_, archive)| archive)
        .collect();
    let importable = importable_of(&archives, delay_load);
    bald_pe_write_plan::ArchiveRecord {
        digests,
        indexes: indexes.into_iter().flatten().collect(),
        importable,
    }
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
pub fn importable_of(
    archives: &[bald_coff_archive::Archive<'_>],
    delay_load: &[String],
) -> bald_pe_write_plan::Importable {
    use rayon::prelude::*;
    use rustc_hash::FxHashMap;
    // Names import members offer, then each one's first definer.
    let offers: Vec<Vec<&[u8]>> = archives
        .par_iter()
        .map(|archive| {
            archive
                .index
                .iter()
                .filter(|&&(_, offset)| import_at(archive, offset).is_some())
                .map(|&(name, _)| name)
                .collect()
        })
        .collect();
    let offered: rustc_hash::FxHashSet<&[u8]> = offers.into_iter().flatten().collect();
    // Per archive: (name, its import member's body if it is one).
    type Definers<'a> = Vec<(&'a [u8], Option<&'a [u8]>)>;
    let candidates: Vec<Definers<'_>> = archives
        .par_iter()
        .map(|archive| {
            archive
                .index
                .iter()
                .filter(|(name, _)| offered.contains(name))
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
