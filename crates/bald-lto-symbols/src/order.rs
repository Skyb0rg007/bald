//! Preserve pre-codegen resolution while generated sections follow native ones.
use anyhow::Result;
use bald_input_parse::parse_object;
use bald_input_scan::scan_member_retained;
use bald_input_storage::LinkStorage;
use bald_input_types::{MemberUnit, ObjectFile, RawInput};
use bald_lto_abi::{LDPR_PREVAILING_DEF, LDPR_PREVAILING_DEF_IRONLY, LDPR_PREVAILING_DEF_IRONLY_EXP};
use bald_lto_resolution::{ClaimedFile, Resolutions};
use rustc_hash::{FxHashMap, FxHashSet};
use std::sync::atomic::Ordering;

pub fn prevailing(claimed: &[ClaimedFile<'_>], resolutions: &Resolutions) -> FxHashMap<Vec<u8>, u8> {
    let mut names = FxHashMap::default();
    for symbol in selected(claimed, resolutions, false) {
        names.insert(symbol.name.clone(), symbol.kind);
        // Codegen emits the original @@ spelling, but its prevailing owner
        // also preempts native definitions of the plain lookup name.
        if symbol.name.contains(&b'@')
            && let Some(at) = symbol.name.windows(2).position(|pair| pair == b"@@")
        {
            names.insert(symbol.name[..at].to_vec(), symbol.kind);
        }
    }
    names
}

/// Prevailing IR definitions whose owner is an excluded archive member.
pub fn excluded(
    claimed: &[ClaimedFile<'_>],
    resolutions: &Resolutions,
    overrides: impl Fn(&[u8], bool) -> bool,
) -> FxHashSet<Vec<u8>> {
    selected(claimed, resolutions, true)
        // Explicit .symver spellings stay localized, as they do for native members.
        .filter(|symbol| {
            symbol.name.contains(&b'@') || !overrides(&symbol.name, symbol.kind == bald_lto_abi::LDPK_COMMON)
        })
        .map(|symbol| symbol.name.clone())
        .collect()
}

fn selected<'a>(
    claimed: &'a [ClaimedFile<'_>],
    resolutions: &'a Resolutions,
    excluded: bool,
) -> impl Iterator<Item = &'a bald_lto_abi::PluginSym> {
    claimed
        .iter()
        .zip(&resolutions.values)
        .filter(move |(file, _)| !excluded || file.excluded)
        .flat_map(|(file, (handle, answers))| {
            debug_assert_eq!(file.handle, *handle);
            file.symbols.iter().zip(answers)
        })
        .filter(|(_, answer)| {
            matches!(**answer, LDPR_PREVAILING_DEF | LDPR_PREVAILING_DEF_IRONLY | LDPR_PREVAILING_DEF_IRONLY_EXP)
        })
        .map(|(symbol, _)| symbol)
}

/// Native members extracted for IR stay included even when codegen removes
/// their triggering references, and retain the original extraction order.
pub fn retain_members<'link>(
    storage: &'link LinkStorage,
    raw: &mut [RawInput<'link>],
    live: &[bool],
    extracted: &[u32],
    ranks: Option<&[usize]>,
) -> Result<()> {
    let ranks = ranks.filter(|ranks| !ranks.is_sorted());
    for (index, unit) in raw.iter_mut().enumerate() {
        if live[index]
            && let RawInput::Member(member) = unit
        {
            let object = parse_object(storage, member.name, member.data)?;
            let mut origin = object
                .origin
                .with_archive_name_len(member.archive_name_len)
                .with_rank(member.rank)
                .with_extraction_order(extracted[index]);
            if let Some(ranks) = ranks {
                origin = origin.with_load_order(ranks[index] as u32 + 1, extracted[index] != 0);
            }
            *unit = storage.with_arena(|arena| {
                // SAFETY: the object and every borrowed view belong to link storage.
                RawInput::Object(unsafe { arena.boxed_borrowed(ObjectFile { origin, ..object.clone() }) })
            });
        } else if live[index]
            && let (Some(ranks), RawInput::Object(object)) = (ranks, &*unit)
        {
            let origin = object.origin.with_load_order(ranks[index] as u32 + 1, object.origin.extraction_order() != 0);
            *unit = storage.with_arena(|arena| {
                // SAFETY: the object and every borrowed view belong to link storage.
                RawInput::Object(unsafe { arena.boxed_borrowed(ObjectFile { origin, ..(**object).clone() }) })
            });
        }
    }
    Ok(())
}

pub fn suppress_native<'link>(
    storage: &'link LinkStorage,
    raw: &mut [RawInput<'link>],
    generated: std::ops::Range<usize>,
    prevailing: &FxHashMap<Vec<u8>, u8>,
    allow_multiple: bool,
) -> Result<()> {
    suppress_native_groups(storage, raw, generated, prevailing, allow_multiple, None)
}

pub fn suppress_native_groups<'link>(
    storage: &'link LinkStorage,
    raw: &mut [RawInput<'link>],
    generated: std::ops::Range<usize>,
    prevailing: &FxHashMap<Vec<u8>, u8>,
    allow_multiple: bool,
    groups: Option<&bald_lto_comdat::Selection>,
) -> Result<()> {
    if prevailing.is_empty() {
        return Ok(());
    }
    let (before, tail) = raw.split_at_mut(generated.start);
    let (generated, after) = tail.split_at_mut(generated.end - generated.start);
    // A prevailing IR name can disappear through internalization. Only inspect
    // generated symbols when a late member actually competes for that name.
    let emitted = std::cell::OnceCell::new();
    let was_emitted = |name: &[u8]| {
        let names: &FxHashSet<&[u8]> = emitted.get_or_init(|| {
            generated
                .iter()
                .filter_map(|unit| match unit {
                    RawInput::Object(object) => Some(object),
                    RawInput::Member(_) | RawInput::Lto(_) | RawInput::Dso(_) => None,
                })
                .flat_map(|object| {
                    object.symbols[object.first_global..]
                        .iter()
                        .filter(|symbol| !symbol.is_undef())
                        .map(|symbol| object.sym_name(symbol))
                })
                .collect()
        });
        names.contains(name)
    };
    for unit in before.iter_mut().chain(after) {
        let (name, bytes, versioned) = match unit {
            RawInput::Object(object) => (object.name, object.data, object.versioned_globals),
            RawInput::Member(member) => (
                member.name,
                member.data,
                member
                    .meta
                    .first()
                    .is_some_and(|row| row.flags & bald_input_types::GsymMeta::MEMBER_NAMES_HOLD_AT != 0),
            ),
            RawInput::Lto(_) | RawInput::Dso(_) => continue,
        };
        // Unselected members can be needed by new backend calls. Their
        // strong definitions still override weak IR or diagnose duplicates;
        // weak ties and UNIQUE versus weak IR retain the earlier position.
        let late = matches!(unit, RawInput::Member(_));
        let Some(bytes) = bald_lto_wrap::suppress_definitions_and_groups(
            bytes,
            |name, binding| {
                // A native default version competes with the plain IR name.
                // Non-default versions remain independent definitions.
                prevailing
                    .get(name)
                    .or_else(|| {
                        versioned
                            .then(|| name.windows(2).position(|pair| pair == b"@@"))
                            .flatten()
                            .and_then(|at| prevailing.get(&name[..at]))
                    })
                    .is_some_and(|&kind| {
                        !late
                            || (binding == 2
                                || binding == 10 && kind == bald_lto_abi::LDPK_WEAKDEF
                                || allow_multiple && kind == bald_lto_abi::LDPK_DEF)
                                && (was_emitted(name)
                                    || versioned
                                        && name
                                            .windows(2)
                                            .position(|pair| pair == b"@@")
                                            .is_some_and(|at| was_emitted(&name[..at])))
                    })
            },
            groups.filter(|_| late).map(|groups| |name: &[u8]| groups.ir_signature(storage.name_hash().keys(), name)),
        ) else {
            continue;
        };
        let bytes = storage.retain(bytes).as_slice();
        *unit = match unit {
            RawInput::Object(original) => {
                let parsed = parse_object(storage, name, bytes)?;
                bald_input_parse::object_only::preserve_native_payload(parsed, original);
                storage.with_arena(|arena| {
                    // SAFETY: all borrowed metadata belongs to link storage.
                    RawInput::Object(unsafe {
                        arena.boxed_borrowed(ObjectFile { origin: original.origin, ..parsed.clone() })
                    })
                })
            }
            RawInput::Member(original) => {
                let summary = scan_member_retained(storage, name, bytes)?;
                let (symbols, metadata) = crate::retained_catalog(storage, original, summary.symbols, summary.metadata);
                storage.with_arena(|arena| {
                    // SAFETY: bytes and symbol metadata belong to link storage.
                    RawInput::Member(unsafe {
                        arena.boxed_borrowed(MemberUnit {
                            grouped: original.grouped.load(std::sync::atomic::Ordering::Relaxed).into(),
                            name,
                            data: bytes,
                            syms: symbols,
                            meta: metadata,
                            has_deplibs: summary.has_deplibs,
                            archive_name_len: original.archive_name_len,
                            rank: original.rank,
                            read_until: original.read_until.load(Ordering::Relaxed).into(),
                        })
                    })
                })
            }
            RawInput::Lto(_) | RawInput::Dso(_) => unreachable!(),
        };
    }
    Ok(())
}

/// LLD resolves equal definitions by their actual file load rank. GNU keeps
/// physical positions and uses extraction order only between archive members.
pub fn position(index: usize, extracted: u32, ranks: Option<&[usize]>) -> bald_lto_comdat::Place {
    match ranks {
        Some(ranks) => bald_lto_comdat::Place { index: ranks[index], extracted: 0 },
        None => bald_lto_comdat::Place { index, extracted },
    }
}
