//! What a re-placing PE patch records about input archives: each one's
//! symbol index by member, so a patch can tell index changes its own
//! changed members make from ones that could select differently, and the
//! names a full link would bind to imports.
pub mod selection;
use bald_pe_incr_state::state::name_key;

/// A member's key in a recorded index: a hash of its stable name.
pub fn member_key(name: &str) -> u64 {
    twox_hash::XxHash3_128::oneshot(name.as_bytes()) as u64
}

/// An archive's opaque imports/bitcode digest and a versioned index containing
/// duplicate-provider order followed by per-member defined-name digests.
pub type Selection = ([u8; 16], Vec<(u64, u64)>);

/// An archive's digest (`bald_pe_incremental::incremental::archive_digest_of`)
/// and its selection, in one walk of its index, hashing as it goes. The
/// selection is what a link reads from members it has no object for
/// (import records and bitcode), and the symbol index by member: which
/// members' symbols changed is all a patch needs to know. Members sharing
/// a name have no key and make the index unusable. Thin member bodies remain
/// independently guarded by their recorded source inputs.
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
    let thin = archive
        .members
        .iter()
        .any(|(_, member)| matches!(member, Member::Thin(_)));
    let mut by_member: Option<Vec<Option<XxHash3_128>>> =
        SELECT.then(|| (0..archive.members.len()).map(|_| None).collect());
    let length = |len: usize| (len as u64).to_le_bytes();
    let mut rest = XxHash3_128::new();
    let mut order = XxHash3_128::new();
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
                order.write(&[0]);
                for bytes in [symbol, previous.as_bytes(), name.as_bytes()] {
                    order.write(&length(bytes.len()));
                    order.write(bytes);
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
            Member::Import(body) => *body,
            Member::Coff(body) => match bald_coff_types::sections::lto_bitcode(body) {
                Some(bitcode) => bitcode,
                None => continue,
            },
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
        let mut members: Vec<(u64, u64)> = by_member
            .iter()
            .enumerate()
            .filter_map(|(at, names)| {
                Some((
                    member_key(&archive.names[at]),
                    names.as_ref()?.finish_128() as u64,
                ))
            })
            .collect();
        selection::prepend_order(&mut members, order.finish_128(), thin);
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
    auto_import: bool,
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
    let (importable, auto_imports) = import_candidates(&archives, delay_load, auto_import);
    bald_pe_write_plan::ArchiveRecord {
        auto_imports,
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
    import_candidates(archives, delay_load, false).0
}
fn import_candidates(
    archives: &[(String, bald_coff_archive::Archive<'_>)],
    delay_load: &[String],
    auto_import: bool,
) -> (bald_pe_write_plan::Importable, Vec<(u128, u128, Vec<u8>)>) {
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
    let mut offered: rustc_hash::FxHashSet<&[u8]> = offers.into_iter().flatten().collect();
    if auto_import {
        let bare: Vec<_> = offered
            .iter()
            .filter_map(|name| name.strip_prefix(b"__imp_"))
            .collect();
        offered.extend(bare);
    }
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
    let mut auto_imports = Vec::new();
    if auto_import {
        for (&name, &candidate) in &first {
            let Some(bare) = name.strip_prefix(b"__imp_") else {
                continue;
            };
            let Some((body, _)) = candidate else {
                continue;
            };
            let Ok(import) = bald_coff_archive::parse_short_import(body) else {
                continue;
            };
            if import.import_type != bald_coff_archive::IMPORT_TYPE_DATA
                || delay_load
                    .iter()
                    .any(|dll| dll.as_bytes().eq_ignore_ascii_case(&import.dll))
            {
                continue;
            }
            // A native bare provider keeps this candidate dormant. Retain the
            // data IAT's provenance so retiring that provider can activate it.
            // A different import's bare definition still wins in archive order.
            if first.get(bare).is_some_and(|provider| {
                provider.is_some_and(|(other, _)| !std::ptr::eq(other, body))
            }) {
                continue;
            }
            auto_imports.push((name_key(bare), name_key(name), name.to_vec()));
        }
        auto_imports.sort_unstable();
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
            .any(|dll| dll.as_bytes().eq_ignore_ascii_case(&import.dll));
        // A CODE export can itself begin with __imp_. The short import's
        // exact advertised names determine the role, not its spelling prefix.
        let slot = if name == import.name.as_slice() {
            false
        } else if name.strip_prefix(b"__imp_") == Some(import.name.as_slice()) {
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
    (out, auto_imports)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The selection as defined: every name gathered, then hashed.
    fn selection_of(archive: &bald_coff_archive::Archive<'_>) -> Option<Selection> {
        // An archive without an index (a Rust facade crate's rlib) offers a
        // link nothing: its selection is empty.
        let mut rest = Vec::new();
        let mut order = Vec::new();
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
                    order.push(0);
                    for bytes in [symbol, name_at(previous), name_at(offset)] {
                        order.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
                        order.extend_from_slice(bytes);
                    }
                }
            }
        }
        for (_, member) in &archive.members {
            let body = match member {
                bald_coff_archive::Member::Import(body) => body,
                bald_coff_archive::Member::Coff(body) => {
                    match bald_coff_types::sections::lto_bitcode(body) {
                        Some(bitcode) => bitcode,
                        None => continue,
                    }
                }
                bald_coff_archive::Member::Thin(_) => continue,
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
        super::selection::prepend_order(
            &mut members,
            twox_hash::XxHash3_128::oneshot(&order),
            archive
                .members
                .iter()
                .any(|(_, member)| matches!(member, bald_coff_archive::Member::Thin(_))),
        );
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
                name: format!("function_{i}").into(),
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
            b"example.dll",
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
    #[test]
    fn fat_lto_payloads_are_opaque_archive_dependencies() {
        use bald_coff_archive::{Archive, Member};
        let mut body = vec![0; 86];
        body[..4].copy_from_slice(&[0x64, 0x86, 1, 0]);
        body[8..12].copy_from_slice(&72u32.to_le_bytes());
        body[20..22].copy_from_slice(b"/4");
        body[36..40].copy_from_slice(&12u32.to_le_bytes());
        body[40..44].copy_from_slice(&60u32.to_le_bytes());
        body[60..64].copy_from_slice(b"BC\xc0\xde");
        body[72..76].copy_from_slice(&14u32.to_le_bytes());
        body[76..].copy_from_slice(b".llvm.lto\0");
        let prove = |bytes: &[u8]| {
            let archive = Archive {
                members: vec![(1, Member::Coff(bytes))],
                names: vec!["fat".into()],
                index: vec![(b"value", 1)],
                sorted_index: false,
            };
            let proof = digest_and_selection(&archive);
            assert_eq!(proof.0, digest(&archive));
            assert_eq!(
                proof.0,
                bald_pe_incremental::incremental::archive_digest_of(&archive)
            );
            assert_eq!(proof.1, selection_of(&archive));
            proof
        };
        let original = prove(&body);
        body[4] = 1; // Native COFF metadata is outside the IR dependency.
        assert_eq!(original, prove(&body));
        body[64] = 1;
        let edited = prove(&body);
        assert_ne!(original.0, edited.0);
        assert_ne!(original.1.as_ref().unwrap().0, edited.1.as_ref().unwrap().0);
        body[60] = 0;
        let native = prove(&body);
        assert_ne!(edited.0, native.0);
        body[64] = 2;
        assert_eq!(native, prove(&body));
    }

    #[test]
    fn auto_import_candidates_prove_bare_and_iat_archive_precedence() {
        use bald_coff_archive::{Archive, Member};
        let export = bald_pe_write_types::ExportSymbol {
            symbol: None,
            name: "value".into(),
            ordinal: 1,
            explicit_ordinal: false,
            is_data: true,
            noname: false,
            private: false,
            is_constant: false,
            forwarder: None,
            renames: None,
        };
        let data = bald_pe_implib::import_library(
            bald_coff_types::IMAGE_FILE_MACHINE_AMD64,
            b"provider.dll",
            &[export],
        )
        .unwrap();
        let parsed = Archive::parse(&data).unwrap();
        let body = parsed
            .members
            .iter()
            .find_map(|(_, member)| match member {
                Member::Import(body)
                    if bald_coff_archive::parse_short_import(body)
                        .is_ok_and(|import| import.name == "value") =>
                {
                    Some(*body)
                }
                _ => None,
            })
            .unwrap();
        let import = || Archive {
            members: vec![(1, Member::Import(body))],
            names: vec!["import".into()],
            index: vec![(b"__imp_value", 1)],
            sorted_index: false,
        };
        let real = |name: &'static [u8]| Archive {
            members: vec![(1, Member::Coff(b"real"))],
            names: vec!["real".into()],
            index: vec![(name, 1)],
            sorted_index: false,
        };
        let expected = vec![(
            super::name_key(b"value"),
            super::name_key(b"__imp_value"),
            b"__imp_value".to_vec(),
        )];
        assert_eq!(
            super::import_candidates(&[("import".into(), import())], &[], true).1,
            expected
        );
        assert!(
            super::import_candidates(
                &[("import".into(), import())],
                &["PROVIDER.DLL".into()],
                true
            )
            .1
            .is_empty()
        );
        for archives in [
            vec![("real".into(), real(b"value")), ("import".into(), import())],
            vec![("import".into(), import()), ("real".into(), real(b"value"))],
        ] {
            assert_eq!(super::import_candidates(&archives, &[], true).1, expected);
        }
        assert!(
            super::import_candidates(
                &[
                    ("real".into(), real(b"__imp_value")),
                    ("import".into(), import())
                ],
                &[],
                true
            )
            .1
            .is_empty()
        );
        assert!(
            super::import_candidates(&[("import".into(), import())], &[], false)
                .1
                .is_empty()
        );
    }
}
