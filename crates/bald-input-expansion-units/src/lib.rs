//! Existing object/member constructors shared by input expansion.
pub mod archive;
pub mod kind;
mod pending;
use anyhow::Result;
use bald_input_binary_object::binary_object;
use bald_input_cache_format::Key;
use bald_input_cache_state as cache;
use bald_input_expansion_group::RawGroup;
use bald_input_expansion_group::path::FilePath;
use bald_input_load::{InputContext, InputTime, mmap_input_at};
use bald_input_parse::{parse_object, parse_object_or_lto};
use bald_input_scan::{MemberScan, scan_member_retained};
use bald_input_storage::LinkStorage;
use bald_input_types::{LtoUnit, MemberUnit, RawInput};
/// An LTO unit for bitcode `scan` describes.
pub fn lto_unit<'link>(
    storage: &'link LinkStorage,
    name: &'link str,
    data: &'link [u8],
    scan: MemberScan<'link>,
    lazy: bool,
    (archive_name_len, rank): (u32, u32),
) -> RawInput<'link> {
    let (name, archive_offset) = match bald_input_archive::lto::parts(name, archive_name_len as usize) {
        Some((archive, member, offset)) => {
            let shown = bald_input_archive::lto::display(archive, member);
            let shown = if shown == name { name } else { storage.retain(shown).as_str() };
            (shown, std::num::NonZeroU64::new(offset))
        }
        None => (name, None),
    };
    // SAFETY: metadata teardown does not read borrowed input.
    RawInput::Lto(storage.with_arena(|arena| unsafe {
        arena.boxed_borrowed(LtoUnit {
            read_until: 0,
            has_object_only: scan.has_object_only,
            grouped: false.into(),
            name,
            archive_name_len,
            archive_offset,
            rank,
            data,
            syms: scan.summary_known.then_some(scan.symbols),
            meta: scan.metadata,
            lazy,
        })
    }))
}
/// A unit that joins the link only if it defines something still needed.
pub(crate) fn lazy_unit<'link>(
    storage: &'link LinkStorage,
    name: &'link str,
    data: &'link [u8],
    (archive_name_len, rank): (u32, u32),
) -> Result<RawInput<'link>> {
    lazy_unit_at(storage, name, data, (archive_name_len, rank), None)
}
/// A physical archive offset is retained only for members proven to be IR.
pub(crate) fn lazy_unit_at<'link>(
    storage: &'link LinkStorage,
    name: &'link str,
    data: &'link [u8],
    (archive_name_len, rank): (u32, u32),
    archive_offset: Option<usize>,
) -> Result<RawInput<'link>> {
    lazy_indexed_unit_at(storage, name, data, (archive_name_len, rank), archive_offset, None)
}
fn lazy_indexed_unit_at<'link>(
    storage: &'link LinkStorage,
    name: &'link str,
    data: &'link [u8],
    (archive_name_len, rank): (u32, u32),
    archive_offset: Option<usize>,
    indexed: Option<(&bald_input_archive::index::Index<'link>, usize)>,
) -> Result<RawInput<'link>> {
    let scan = scan_member_retained(storage, name, data)?;
    lazy_scanned_unit_at(storage, name, data, (archive_name_len, rank), archive_offset, (indexed, scan))
}
fn lazy_scanned_unit_at<'link>(
    storage: &'link LinkStorage,
    name: &'link str,
    data: &'link [u8],
    (archive_name_len, rank): (u32, u32),
    archive_offset: Option<usize>,
    (indexed, mut scan): (Option<(&bald_input_archive::index::Index<'link>, usize)>, MemberScan<'link>),
) -> Result<RawInput<'link>> {
    if let Some((index, offset)) = indexed {
        let names = index.names(offset);
        let definition = |symbol: &&bald_input_types::LazySym<'_>| {
            matches!(
                symbol,
                bald_input_types::LazySym::Def(_)
                    | bald_input_types::LazySym::StrongDef(_)
                    | bald_input_types::LazySym::Common(_)
            )
        };
        // Avoid sorting when the index lists every definition in native order.
        if !scan.symbols.iter().filter(definition).map(|symbol| symbol.name()).eq(names.iter().copied()) {
            let mut names = names.to_vec();
            names.sort_unstable();
            let unindexed = |symbol: &bald_input_types::LazySym<'_>| {
                definition(&symbol) && names.binary_search(&symbol.name()).is_err()
            };
            if scan.symbols.iter().any(unindexed) {
                let symbols: Vec<_> =
                    scan.symbols
                        .iter()
                        .map(|symbol| {
                            if unindexed(symbol) {
                                bald_input_types::LazySym::WeakUndef(symbol.name())
                            } else {
                                *symbol
                            }
                        })
                        .collect();
                scan.symbols = storage.with_arena(|arena| arena.copy_slice(&symbols));
                scan.metadata = storage.with_arena(|arena| {
                    let metadata = arena.copy_slice(scan.metadata);
                    if let Some(first) = metadata.first_mut() {
                        first.flags &= !bald_input_types::GsymMeta::PLAIN_NATIVE_MEMBER;
                    }
                    metadata
                });
            }
        }
    }
    if scan.is_lto {
        if let Some(offset) = archive_offset
            && bald_input_archive::lto::parts(name, archive_name_len as usize).is_none()
        {
            storage.note_lto_archive_member(name, archive_name_len as usize, offset);
        }
        let origin = (archive_name_len, rank);
        return Ok(lto_unit(storage, name, data, scan, true, origin));
    }
    // SAFETY: metadata teardown does not read borrowed input.
    Ok(RawInput::Member(storage.with_arena(|arena| unsafe {
        arena.boxed_borrowed(MemberUnit {
            grouped: false.into(),
            has_deplibs: scan.has_deplibs,
            name,
            archive_name_len,
            rank,
            read_until: rank.into(),
            data,
            syms: scan.symbols,
            meta: scan.metadata,
        })
    })))
}

/// An object, or bitcode for an unconditional LTO unit.
#[inline]
pub(crate) fn eager_unit<'link>(
    storage: &'link LinkStorage,
    recorder: cache::CacheRecorder<'link>,
    name: &'link str,
    data: &'link [u8],
    cache_key: Option<Key<'link>>,
    (archive_name_len, rank): (u32, u32),
) -> Result<RawInput<'link>> {
    eager_unit_at(storage, recorder, name, data, cache_key, (archive_name_len, rank), None)
}
/// Unconditional IR members retain the same identity as lazy occurrences.
pub(crate) fn eager_unit_at<'link>(
    storage: &'link LinkStorage,
    recorder: cache::CacheRecorder<'link>,
    name: &'link str,
    data: &'link [u8],
    cache_key: Option<Key<'link>>,
    (archive_name_len, rank): (u32, u32),
    archive_offset: Option<usize>,
) -> Result<RawInput<'link>> {
    Ok(match parse_object_or_lto(storage, recorder, name, data, cache_key)? {
        Some(object) => {
            object.origin = (object.origin).with_archive_name_len(archive_name_len).with_rank(rank);
            RawInput::Object(object)
        }
        None => {
            let scan = scan_member_retained(storage, name, data)?;
            if let Some(offset) = archive_offset
                && bald_input_archive::lto::parts(name, archive_name_len as usize).is_none()
            {
                storage.note_lto_archive_member(name, archive_name_len as usize, offset);
            }
            lto_unit(storage, name, data, scan, false, (archive_name_len, rank))
        }
    })
}

/// A --start-lib object stays lazy; archives and DSOs retain their usual mode.
pub fn lazy_object<'link>(
    storage: &'link LinkStorage,
    path: &'link str,
    data: &'link [u8],
    rank: u32,
) -> Result<RawGroup<'link>> {
    Ok(RawGroup::One(lazy_unit(storage, path, data, (0, rank))?, data.len() as u64))
}

/// Wrap binary data as a machine-neutral object with _binary_<name> symbols.
pub fn binary_input<'link>(
    input_context: &InputContext<'link>,
    path: FilePath<'link>,
    rank: u32,
    position: usize,
) -> Result<RawGroup<'link>> {
    let data = mmap_input_at(input_context, path.as_path(), position)?;
    let storage = input_context.storage();
    let obj = binary_object(storage, path.as_path(), data, input_context.lld());
    let path = path.name(storage);
    let object = parse_object(storage, path, obj)?;
    object.origin = object.origin.with_rank(rank);
    object.name_flags = object.name_flags.with_binary_root(!input_context.lld());
    Ok(RawGroup::One(RawInput::Object(object), obj.len() as u64))
}

pub fn expand_object<'link>(
    input_context: &InputContext<'link>,
    path: &'link str,
    data: &'link [u8],
    time: InputTime,
    rank: u32,
    cacheable: bool,
) -> Result<RawGroup<'link>> {
    let recorder = input_context.cache_recorder();
    let key = (cacheable && recorder.is_enabled()).then_some(Key {
        path,
        mtime_ns: time.time.mtime_ns,
        stamp: time.time.stamp,
        racy: time.racy,
    });
    let unit = eager_unit(input_context.storage(), recorder, path, data, key, (0, rank))?;
    Ok(RawGroup::One(unit, data.len() as u64))
}
