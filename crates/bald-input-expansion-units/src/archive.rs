//! Archive expansion beside the object and lazy-member constructors.
use crate::{eager_unit_at, lazy_indexed_unit_at, lazy_scanned_unit_at, pending};
use anyhow::Result;
use bald_error::implementation::integer_context as int_context;
use bald_input_archive as archive;
use bald_input_cache_state as cache;
use bald_input_expansion_group::RawGroup;
use bald_input_load::InputContext;
use bald_input_scan::is_bitcode;
use bald_input_types::{MemberUnit, RawInput};
use rayon::prelude::*;
use std::path::Path;

pub fn expand<'link>(
    input_context: &InputContext<'link>,
    path: &'link str,
    data: &'link [u8],
    thin: bool,
    (whole_archive, _as_needed, copy_needed, static_mode): (bool, bool, bool, bool),
    (rank, grouped): (u32, bool),
    (source_path, position): (&Path, usize),
) -> Result<RawGroup<'link>> {
    let storage = input_context.storage();
    let archive::ExpandedArchive { members, member_bytes, member_spans, index } =
        archive::parse_archive_at_path_with_stats(
            input_context,
            path,
            source_path,
            data,
            thin,
            position,
            !input_context.lld() && !whole_archive,
        )?;
    if let Some(reports) = input_context.archive_reports() {
        // lld counts the members it can load: relocatable ELF and bitcode.
        let loadable = |member: &&archive::Member<'_>| {
            is_bitcode(member.data)
                || member.data.starts_with(b"\x7fELF")
                    && member.data.get(16..18).is_some_and(|kind| {
                        if member.data[5] == bald_elf_types::ELFDATA2MSB { kind == [0, 1] } else { kind == [1, 0] }
                    })
                || thin && bald_input_storage::is_missing_thin_member(member.data)
        };
        reports.record(path, position, members.iter().filter(loadable).map(|member| member.name));
    }
    let min_len = bald_performance_policy::extraction::PRODUCTION.archive_expansion_min_len(
        thin,
        members.len(),
        data.len(),
        rayon::current_num_threads,
    );
    let archive_name_len = u32::try_from(path.len()).map_err(|e| int_context(e, "archive path length overflow"))?;
    let rlib = path.ends_with(".rlib");
    let construct = |member: archive::Member<'link>,
                     offset: usize,
                     scan: Option<bald_input_scan::MemberScan<'link>>,
                     proven: bool,
                     included: bool| {
        let indexed = index.as_ref().filter(|_| !proven).map(|index| (index, offset));
        if !included {
            return Ok(RawInput::Member(storage.with_arena(|arena| unsafe {
                arena.boxed_borrowed(MemberUnit {
                    grouped: grouped.into(),
                    has_deplibs: false,
                    name: member.name,
                    archive_name_len,
                    rank,
                    read_until: rank.into(),
                    data: member.data,
                    syms: &[],
                    meta: &[],
                })
            })));
        }
        let nonrel = member.data.starts_with(b"\x7fELF")
            && member.data.get(16..18).is_some_and(|kind| {
                if member.data[5] == bald_elf_types::ELFDATA2MSB { kind != [0, 1] } else { kind != [1, 0] }
            });
        if nonrel {
            anyhow::ensure!(
                !input_context.lld() || !whole_archive,
                "{}: not a relocatable object file in --whole-archive",
                member.name
            );
            if !input_context.lld() && matches!(crate::kind::detect_kind(member.data), crate::kind::Kind::SharedObject)
            {
                let fallback = archive::lto::parts(member.name, path.len())
                    .map(|(_, name, _)| name)
                    .or_else(|| member.name.strip_prefix(path)?.strip_prefix('(')?.strip_suffix(')'))
                    .unwrap_or(member.name);
                let data = storage.with_arena(|arena| arena.aligned_copy(member.data));
                let RawGroup::One(RawInput::Dso(mut dso), _) = bald_input_shared::expand_shared_object(
                    input_context,
                    (member.name, None),
                    Some(fallback.as_bytes()),
                    (!whole_archive, copy_needed),
                    data,
                    false,
                    (rank, true),
                )?
                else {
                    unreachable!("shared expansion returns one DSO")
                };
                dso.archive_mode = Some(static_mode);
                return Ok(RawInput::Dso(dso));
            }
        }
        let foreign = nonrel || (!member.data.starts_with(b"\x7fELF") && !is_bitcode(member.data));
        let missing = thin && bald_input_storage::is_missing_thin_member(member.data) && index.is_some();
        if foreign && !missing && input_context.lld() && !(rlib && member.name.ends_with("(lib.rmeta)")) {
            let inner = member.name.get(path.len() + 1..member.name.len() - 1).unwrap_or(member.name);
            input_context.warn(format_args!("{path}: archive member '{inner}' is neither ET_REL nor LLVM bitcode"));
        }
        if whole_archive && !nonrel {
            let recorder = cache::CacheRecorder::disabled();
            return eager_unit_at(
                storage,
                recorder,
                member.name,
                member.data,
                None,
                (archive_name_len, rank),
                Some(offset),
            );
        }
        if missing {
            let names = index.as_ref().unwrap().names(offset);
            let (syms, meta) = bald_input_scan::retain_summary(
                storage,
                storage.name_hash().keys(),
                names.len(),
                names.iter().copied().map(bald_input_types::LazySym::StrongDef),
            );
            return Ok(RawInput::Member(storage.with_arena(|arena| unsafe {
                arena.boxed_borrowed(MemberUnit {
                    grouped: grouped.into(),
                    has_deplibs: false,
                    name: member.name,
                    archive_name_len,
                    rank,
                    read_until: rank.into(),
                    data: member.data,
                    syms,
                    meta,
                })
            })));
        }
        if foreign || (rlib && member.name.ends_with("(lib.rmeta)")) {
            return Ok(RawInput::Member(storage.with_arena(|arena| unsafe {
                arena.boxed_borrowed(MemberUnit {
                    grouped: grouped.into(),
                    has_deplibs: false,
                    name: member.name,
                    archive_name_len,
                    rank,
                    read_until: rank.into(),
                    data: member.data,
                    syms: &[],
                    meta: &[],
                })
            })));
        }
        let unit = if let Some(scan) = scan {
            lazy_scanned_unit_at(
                storage,
                member.name,
                member.data,
                (archive_name_len, rank),
                Some(offset),
                (indexed, scan),
            )?
        } else {
            lazy_indexed_unit_at(storage, member.name, member.data, (archive_name_len, rank), Some(offset), indexed)?
        };
        if grouped {
            match &unit {
                RawInput::Member(unit) => unit.grouped.store(true, std::sync::atomic::Ordering::Relaxed),
                RawInput::Lto(unit) => unit.grouped.store(true, std::sync::atomic::Ordering::Relaxed),
                RawInput::Object(_) | RawInput::Dso(_) => {}
            }
        }
        Ok(unit)
    };
    let units = if let Some(index) = &index {
        let pending = pending::prepare(storage, members, member_spans, index, rlib, min_len)?;
        let proven = pending::certify(index, &pending);
        if !proven {
            anyhow::ensure!(index.validate().is_some(), "{path}: malformed GNU archive index");
        }
        if rayon::current_num_threads() == 1 {
            pending
                .into_iter()
                .map(|pending| construct(pending.member, pending.offset, pending.scan, proven, pending.included))
                .collect::<Result<_>>()?
        } else {
            pending
                .into_par_iter()
                .with_min_len(min_len)
                .map(|pending| construct(pending.member, pending.offset, pending.scan, proven, pending.included))
                .collect::<Result<_>>()?
        }
    } else {
        members
            .into_par_iter()
            .zip(member_spans.into_par_iter())
            .with_min_len(min_len)
            .map(|(member, (offset, _))| construct(member, offset, None, true, true))
            .collect::<Result<_>>()?
    };
    Ok(RawGroup::Many(units, member_bytes))
}
