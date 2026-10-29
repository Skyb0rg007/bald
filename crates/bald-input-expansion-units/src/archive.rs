//! Archive expansion beside the object and lazy-member constructors.
use crate::{eager_unit, lazy_unit};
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
    whole_archive: bool,
    (rank, grouped): (u32, bool),
    (source_path, position): (&Path, usize),
) -> Result<RawGroup<'link>> {
    let storage = input_context.storage();
    let archive::ExpandedArchive {
        members,
        member_bytes,
    } = archive::parse_archive_at_path_with_stats(
        input_context,
        path,
        source_path,
        data,
        thin,
        position,
    )?;
    let min_len = bald_performance_policy::extraction::PRODUCTION.archive_expansion_min_len(
        thin,
        members.len(),
        data.len(),
        rayon::current_num_threads,
    );
    let archive_name_len =
        u32::try_from(path.len()).map_err(|e| int_context(e, "archive path length overflow"))?;
    let rlib = path.ends_with(".rlib");
    members
        .into_par_iter()
        .with_min_len(min_len)
        .map(|member| {
            // ELF shared objects and executables are not relocatable members.
            // Like LLD, retain no extraction candidates for them in either mode.
            let nonrel = member.data.starts_with(b"\x7fELF")
                && member.data.get(16..18).is_some_and(|kind| {
                    if member.data[5] == bald_elf_types::ELFDATA2MSB {
                        kind != [0, 1]
                    } else {
                        kind != [1, 0]
                    }
                });
            if nonrel {
                eprintln!(
                    "bald: warning: archive member '{}' is neither ET_REL nor LLVM bitcode",
                    member.name
                );
            }
            if whole_archive && !nonrel {
                let recorder = cache::CacheRecorder::disabled();
                return eager_unit(
                    storage,
                    recorder,
                    member.name,
                    member.data,
                    None,
                    (archive_name_len, rank),
                );
            }
            let foreign =
                nonrel || (!member.data.starts_with(b"\x7fELF") && !is_bitcode(member.data));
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
            let unit = lazy_unit(storage, member.name, member.data, (archive_name_len, rank))?;
            if grouped {
                match &unit {
                    RawInput::Member(unit) => unit
                        .grouped
                        .store(true, std::sync::atomic::Ordering::Relaxed),
                    RawInput::Lto(unit) => unit
                        .grouped
                        .store(true, std::sync::atomic::Ordering::Relaxed),
                    RawInput::Object(_) | RawInput::Dso(_) => {}
                }
            }
            Ok(unit)
        })
        .collect::<Result<_>>()
        .map(|units| RawGroup::Many(units, member_bytes))
}
