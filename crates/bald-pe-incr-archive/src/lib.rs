//! What a re-placing PE patch records about input archives: each one's
//! symbol index by member, so a patch can tell index changes its own
//! changed members make from ones that could select differently, and the
//! names a full link would bind to imports.
use bald_pe_incr_state::state::name_key;

/// A member's key in a recorded index: a hash of its stable name.
pub fn member_key(name: &str) -> u64 {
    twox_hash::XxHash3_128::oneshot(name.as_bytes()) as u64
}

/// An archive's imports/bitcode/duplicate-provider-order digest, and its index
/// as (member key, digest of the names it defines), in archive member order.
pub type Selection = ([u8; 16], Vec<(u64, u64)>);

/// An archive's digest (`bald_pe_incremental::incremental::archive_digest_of`)
/// and its selection, in one walk of its index, hashing as it goes. The
/// selection is what a link reads from members it has no object for
/// (import records and bitcode), and the symbol index by member: which
/// members' symbols changed is all a patch needs to know. Members sharing
/// a name have no key and make the index unusable; a thin archive has none.
pub fn digest_and_selection(
    archive: &bald_coff_archive::Archive<'_>,
) -> (Option<[u8; 16]>, Option<Selection>) {
    prove::<true>(archive)
}

/// The complete index/import/bitcode digest, without allocating selection
/// metadata. Body-only archive edits need no more detailed proof.
pub fn digest(archive: &bald_coff_archive::Archive<'_>) -> Option<[u8; 16]> {
    prove::<false>(archive).0
}

fn prove<const SELECT: bool>(
    archive: &bald_coff_archive::Archive<'_>,
) -> (Option<[u8; 16]>, Option<Selection>) {
    use bald_coff_archive::Member;
    use twox_hash::XxHash3_128;
    let has_objects = archive
        .members
        .iter()
        .any(|(_, member)| matches!(member, Member::Coff(_)));
    let mut digest = (!(archive.index.is_empty() && has_objects)).then(XxHash3_128::new);
    let mut by_member: Option<Vec<Option<XxHash3_128>>> = (SELECT
        && !archive
            .members
            .iter()
            .any(|(_, member)| matches!(member, Member::Thin(_))))
    .then(|| (0..archive.members.len()).map(|_| None).collect());
    let length = |len: usize| (len as u64).to_le_bytes();
    let mut rest = XxHash3_128::new();
    // Index order chooses the first provider even if physical member order
    // stays fixed. Unique names may come and go independently; only duplicate
    // provider chains are an additional selection dependency.
    let mut first = rustc_hash::FxHashMap::with_capacity_and_hasher(
        if SELECT { archive.index.len() } else { 0 },
        Default::default(),
    );
    let mut location = None;
    for &(symbol, offset) in &archive.index {
        // Compiler archives group many symbols per member. Reuse that
        // lookup while still accepting arbitrary index order.
        let at = match location {
            Some((previous, at)) if previous == offset => at,
            _ => {
                let Ok(at) = archive.members.binary_search_by_key(&offset, |m| m.0) else {
                    return (None, None);
                };
                location = Some((offset, at));
                at
            }
        };
        let name = archive.names.get(at).map_or("", |name| name.as_ref());
        if SELECT {
            let previous = first.entry(symbol).or_insert(name);
            if *previous != name {
                rest.write(&[0]);
                for bytes in [symbol, previous.as_bytes(), name.as_bytes()] {
                    rest.write(&length(bytes.len()));
                    rest.write(bytes);
                }
            }
        }
        if let Some(digest) = &mut digest {
            digest.write(&length(symbol.len()));
            digest.write(symbol);
            if name.is_empty() {
                // Members sharing a name are known only by their offset.
                digest.write(&length(usize::MAX));
                digest.write(&length(offset as usize));
            } else {
                digest.write(&length(name.len()));
                digest.write(name.as_bytes());
            }
        }
        if name.is_empty() {
            by_member = None;
        }
        if let Some(by_member) = &mut by_member {
            let names = by_member[at].get_or_insert_with(XxHash3_128::new);
            names.write(symbol);
            names.write(&[0]);
        }
    }
    // What a link reads of members it has no object for: import records
    // and bitcode.
    for (_, member) in &archive.members {
        let body = match member {
            Member::Import(body) => body,
            Member::Coff(body)
                if body.starts_with(b"BC\xC0\xDE")
                    || body.starts_with(&[0xDE, 0xC0, 0x17, 0x0B]) =>
            {
                body
            }
            _ => continue,
        };
        if let Some(digest) = &mut digest {
            digest.write(&length(body.len()));
            digest.write(body);
        }
        if SELECT {
            rest.write(&[1]);
            rest.write(&length(body.len()));
            rest.write(body);
        }
    }
    let selection = by_member.map(|by_member| {
        let members: Vec<(u64, u64)> = by_member
            .iter()
            .enumerate()
            .filter_map(|(at, names)| {
                Some((
                    member_key(&archive.names[at]),
                    names.as_ref()?.finish_128() as u64,
                ))
            })
            .collect();
        (rest.finish_128().to_le_bytes(), members)
    });
    (
        digest.map(|digest| digest.finish_128().to_le_bytes()),
        selection,
    )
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
    let (digests, indexes): (Vec<_>, Vec<_>) = parsed
        .par_iter()
        .map(|(path, archive)| {
            let (digest, selection) = archive.as_ref().map_or((None, None), digest_and_selection);
            (
                (path.clone(), digest.unwrap_or([0; 16])),
                selection.map(|(rest, index)| (path.clone(), rest, index)),
            )
        })
        .unzip();
    let archives: Vec<_> = parsed
        .into_iter()
        .filter_map(|(path, archive)| Some((path, archive?)))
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
    archives: &[(String, bald_coff_archive::Archive<'_>)],
    delay_load: &[String],
) -> bald_pe_write_plan::Importable {
    use rayon::prelude::*;
    use rustc_hash::FxHashMap;
    // Names import members offer, then each one's first definer.
    let offers: Vec<Vec<&[u8]>> = archives
        .par_iter()
        .map(|(_, archive)| {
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
    type Definers<'a> = Vec<(&'a [u8], Option<(&'a [u8], &'a str)>)>;
    let candidates: Vec<Definers<'_>> = archives
        .par_iter()
        .map(|(path, archive)| {
            archive
                .index
                .iter()
                .filter(|(name, _)| offered.contains(name))
                .map(|&(name, offset)| {
                    (
                        name,
                        import_at(archive, offset).map(|body| (body, path.as_str())),
                    )
                })
                .collect()
        })
        .collect();
    let mut first: FxHashMap<&[u8], Option<(&[u8], &str)>> = FxHashMap::default();
    for (name, body) in candidates.into_iter().flatten() {
        first.entry(name).or_insert(body);
    }
    let mut out = bald_pe_write_plan::Importable::default();
    let mut specs: FxHashMap<bald_pe_write_plan::ImportSpec, u32> = FxHashMap::default();
    for (name, body) in first {
        let Some((import, library)) = body.and_then(|(b, library)| {
            Some((bald_coff_archive::parse_short_import(b).ok()?, library))
        }) else {
            continue;
        };
        let delayed = delay_load
            .iter()
            .any(|dll| dll.eq_ignore_ascii_case(&import.dll));
        // Role comes from the exact short-import symbol, even when the
        // CODE export's own spelling begins with __imp_.
        let slot = if name == import.name.as_bytes() {
            false
        } else if name.strip_prefix(b"__imp_") == Some(import.name.as_bytes()) {
            true
        } else {
            continue;
        };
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
            library: library.to_owned(),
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

#[cfg(test)]
mod tests {
    use super::*;

    /// The selection as defined: every name gathered, then hashed.
    fn selection_of(archive: &bald_coff_archive::Archive<'_>) -> Option<Selection> {
        // An archive without an index (a Rust facade crate's rlib) offers a
        // link nothing: its selection is empty.
        let mut rest = Vec::new();
        for (i, &(symbol, offset)) in archive.index.iter().enumerate() {
            let first = archive.index[..i].iter().find(|&&(name, _)| name == symbol);
            if let Some(&(_, previous)) = first {
                let name_at = |offset| {
                    let at = archive
                        .members
                        .binary_search_by_key(&offset, |m| m.0)
                        .unwrap();
                    archive.names[at].as_bytes()
                };
                if name_at(previous) != name_at(offset) {
                    rest.push(0);
                    for bytes in [symbol, name_at(previous), name_at(offset)] {
                        rest.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
                        rest.extend_from_slice(bytes);
                    }
                }
            }
        }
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
            rest.push(1);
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
        let members: Vec<(u64, u64)> = entries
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
        Some((
            twox_hash::XxHash3_128::oneshot(&rest).to_le_bytes(),
            members,
        ))
    }

    #[test]
    fn one_walk_matches_the_definitions() {
        let exports: Vec<bald_pe_write_types::ExportSymbol> = (0..40)
            .map(|i| bald_pe_write_types::ExportSymbol {
                symbol: None,
                name: format!("function_{i}"),
                ordinal: i + 1,
                explicit_ordinal: false,
                is_data: i % 7 == 0,
                noname: false,
                private: false,
                is_constant: false,
                forwarder: None,
                renames: None,
            })
            .collect();
        let mut data = bald_pe_implib::import_library(
            bald_coff_types::IMAGE_FILE_MACHINE_AMD64,
            "example.dll",
            &exports,
        )
        .unwrap();
        // Its members all share the DLL's name, as lld-link's do; name
        // each for itself so the index has keys.
        let mut at = 8;
        for i in 0.. {
            if at >= data.len() {
                break;
            }
            let size: usize = std::str::from_utf8(&data[at + 48..at + 58])
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            if i > 0 {
                let name = format!("m{i}/{:<16}", "");
                data[at..at + 16].copy_from_slice(&name.as_bytes()[..16]);
            }
            at += 60 + size + (size & 1);
        }
        let archive = bald_coff_archive::Archive::parse(&data).unwrap();
        assert!(!archive.index.is_empty());
        let (digest, selection) = digest_and_selection(&archive);
        assert_eq!(super::digest(&archive), digest);
        assert_eq!(
            digest,
            bald_pe_incremental::incremental::archive_digest_of(&archive)
        );
        assert!(digest.is_some());
        assert_eq!(selection, selection_of(&archive));
        assert!(selection.is_some_and(|s| !s.1.is_empty()));
    }
}
