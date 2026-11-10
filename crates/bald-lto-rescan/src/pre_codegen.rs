//! Views for discovering IR providers before GNU's actual post-codegen rescan.
use bald_input_storage::LinkStorage;
use bald_input_types::{GsymMeta, LtoUnit, MemberUnit, RawInput};
use std::sync::atomic::Ordering;

pub fn inputs<'link>(
    storage: &'link LinkStorage,
    raw: &[RawInput<'link>],
    live: &[bool],
    commons: bool,
) -> Vec<RawInput<'link>> {
    let common_names: rustc_hash::FxHashSet<_> = raw
        .iter()
        .zip(live)
        .filter(|(_, live)| **live && commons)
        .filter_map(|(input, _)| if let RawInput::Lto(input) = input { Some(input) } else { None })
        .flat_map(|input| {
            input.syms.into_iter().flatten().enumerate().filter_map(|(index, symbol)| match symbol {
                bald_input_types::LazySym::Common(name)
                    if !input.has_object_only
                        || input.meta.get(index).is_some_and(|m| m.flags & GsymMeta::PLUGIN_IR_SOURCE != 0) =>
                {
                    Some(*name)
                }
                _ => None,
            })
        })
        .collect();
    let is_common_upgrade = |symbol: &bald_input_types::LazySym<'_>| matches!(symbol, bald_input_types::LazySym::StrongDef(name) if common_names.contains(name));
    raw.iter()
        .zip(live)
        .map(|(unit, live)| match unit {
            RawInput::Lto(input) if *live && input.lazy => {
                let copy = LtoUnit { grouped: input.grouped.load(Ordering::Relaxed).into(), lazy: false, ..**input };
                // SAFETY: metadata teardown never reads borrowed inputs.
                RawInput::Lto(storage.with_arena(|arena| unsafe { arena.boxed_borrowed(copy) }))
            }
            RawInput::Member(input) if *live => {
                // Already extracted native members are irrevocable. Their eager
                // summaries participate in selection, never plugin codegen.
                let copy = LtoUnit {
                    has_object_only: false,
                    grouped: input.grouped.load(Ordering::Relaxed).into(),
                    archive_offset: None,
                    name: input.name,
                    archive_name_len: input.archive_name_len,
                    rank: input.rank,
                    data: input.data,
                    syms: Some(input.syms),
                    meta: input.meta,
                    lazy: false,
                };
                // SAFETY: metadata teardown never reads borrowed inputs.
                RawInput::Lto(storage.with_arena(|arena| unsafe { arena.boxed_borrowed(copy) }))
            }
            RawInput::Member(input)
                if !common_names.is_empty()
                    && input.read_until.load(Ordering::Relaxed) == u32::MAX
                    && input.syms.iter().any(is_common_upgrade) =>
            {
                // A native upgrade after the plugin insertion point happens
                // after IR resolution and internalization. Discover IR providers
                // here without allowing that later native COMMON upgrade to
                // preempt an IR COMMON or recursively claim unrelated bitcode.
                // Plain references can still select every native definition.
                let metadata: Vec<_> = input
                    .meta
                    .iter()
                    .zip(input.syms)
                    .map(|(row, symbol)| GsymMeta {
                        flags: row.flags | if is_common_upgrade(symbol) { GsymMeta::NON_DATA_DEFINITION } else { 0 },
                        ..*row
                    })
                    .collect();
                let copy = MemberUnit {
                    grouped: input.grouped.load(Ordering::Relaxed).into(),
                    read_until: input.read_until.load(Ordering::Relaxed).into(),
                    meta: storage.retain(metadata).as_slice(),
                    ..**input
                };
                // SAFETY: the summary and all borrowed metadata belong to storage.
                RawInput::Member(storage.with_arena(|arena| unsafe { arena.boxed_borrowed(copy) }))
            }
            RawInput::Object(_) | RawInput::Lto(_) | RawInput::Member(_) | RawInput::Dso(_) => unit.clone(),
        })
        .collect()
}

/// Keep GNU's COMMON map entries even when the backend internalizes their storage.
pub fn preserve_commons(
    claimed: &[bald_lto_resolution::ClaimedFile<'_>],
    resolutions: &bald_lto_resolution::Resolutions,
    ir: &mut Option<Box<bald_lto_abi::IrFacts>>,
) {
    use bald_lto_abi::{LDPK_COMMON, LDPR_PREVAILING_DEF, LDPR_PREVAILING_DEF_IRONLY, LDPR_PREVAILING_DEF_IRONLY_EXP};
    for (file, (_, answers)) in claimed.iter().zip(&resolutions.values) {
        for (symbol, answer) in file.symbols.iter().zip(answers) {
            if symbol.kind == LDPK_COMMON
                && [LDPR_PREVAILING_DEF, LDPR_PREVAILING_DEF_IRONLY, LDPR_PREVAILING_DEF_IRONLY_EXP].contains(answer)
            {
                ir.get_or_insert_with(Default::default).common_definitions.push(symbol.name.clone());
            }
        }
    }
}
