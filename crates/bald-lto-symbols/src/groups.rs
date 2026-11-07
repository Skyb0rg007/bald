//! Reconcile group ownership once all plugin claims are available.
use anyhow::Result;
use bald_input_parse::parse_object;
use bald_input_scan::scan_lazy_symbols;
use bald_input_storage::LinkStorage;
use bald_input_types::{FileRef, GsymMeta, LazySym, RawInput};
use bald_lto_abi::{LDPK_COMMON, LDPK_DEF, LDPK_WEAKDEF};
use bald_lto_comdat::{IrInput, NativeInput, Place, Selection};
use bald_lto_resolution::{ClaimedFile, NativeSymbols};
use rustc_hash::FxHashSet;
use std::ops::Range;

enum Candidate<'link> {
    Object(FileRef<'link>, Place),
    Member(&'link [LazySym<'link>], &'link str, Place),
    Summary(Vec<LazySym<'link>>, &'link str, Place, bool),
}
impl<'link> Candidate<'link> {
    fn record<'names>(
        self,
        native: &mut NativeSymbols<'names>,
        groups: Option<&Selection>,
        preserve: &mut impl FnMut(&[u8]) -> bool,
    ) -> Result<()>
    where
        'link: 'names,
    {
        match self {
            Self::Object(object, position) => {
                if let Some(groups) = groups {
                    let mask = groups.native_mask(NativeInput { object, position })?;
                    native.record_object_selected(object, position, mask.as_deref(), preserve)?;
                } else {
                    native.record_object(object, position, preserve)?;
                }
            }
            Self::Member(symbols, name, position) => {
                for &symbol in symbols {
                    native.record(symbol, name, position, false);
                }
            }
            Self::Summary(symbols, name, position, loaded) => {
                for symbol in symbols {
                    native.record(symbol, name, position, loaded);
                }
            }
        }
        Ok(())
    }
}
type Order<'a> = (&'a [usize], Option<&'a [bool]>, Option<&'a [u32]>, Option<&'a [usize]>);
fn visit<'link>(
    storage: &'link LinkStorage,
    raw: &[RawInput<'link>],
    order: Order<'_>,
    groups: bool,
    mut emit: impl FnMut(Candidate<'link>) -> Result<()>,
) -> Result<()> {
    let (positions, live, extracted, ranks) = order;
    for (index, unit) in raw.iter().enumerate() {
        let original = positions[index];
        let loaded = live.map(|rows| rows[original]);
        let position = crate::order::position(original, extracted.map_or(0, |rows| rows[original]), ranks);
        match unit {
            RawInput::Object(object) => emit(Candidate::Object(object, position))?,
            RawInput::Member(member) if loaded == Some(true) => {
                emit(Candidate::Object(parse_object(storage, member.name, member.data)?, position))?
            }
            RawInput::Member(member) if loaded.is_none() => {
                emit(Candidate::Member(member.syms, member.name, position))?
            }
            RawInput::Lto(unit) => {
                let loaded = !unit.lazy || loaded == Some(true);
                if groups
                    && loaded
                    && unit.data.starts_with(b"\x7fELF")
                    && let Ok(object) = parse_object(storage, unit.name, unit.data)
                {
                    emit(Candidate::Object(object, position))?;
                } else if let Ok(symbols) = scan_lazy_symbols(storage, unit.name, unit.data) {
                    emit(Candidate::Summary(symbols, unit.name, position, loaded))?;
                }
            }
            RawInput::Member(_) | RawInput::Dso(_) => {}
        }
    }
    Ok(())
}
pub fn select<'link: 'names, 'names, 'keys>(
    storage: &'link LinkStorage,
    raw: &[RawInput<'link>],
    order: Order<'_>,
    group_ranks: Option<&[usize]>,
    claimed: &[ClaimedFile<'_>],
    keys: impl Fn(&ClaimedFile<'_>) -> &'keys [(usize, Vec<u8>)],
    native: &mut NativeSymbols<'names>,
) -> Result<Option<Selection>> {
    // Only losing copies of actual IR definitions need to stay external.
    // Tiny IR inputs require no table; build larger membership sets lazily,
    // only if a native group really loses.
    let mut ir_names: Option<FxHashSet<&[u8]>> = None;
    let defined = |kind| matches!(kind, LDPK_DEF | LDPK_WEAKDEF | LDPK_COMMON);
    let tiny = claimed.len() == 1 && claimed[0].symbols.len() <= 8;
    let mut preserve = |name: &[u8]| {
        if tiny {
            return claimed[0].symbols.iter().any(|symbol| defined(symbol.kind) && symbol.name == name);
        }
        ir_names
            .get_or_insert_with(|| {
                claimed
                    .iter()
                    .flat_map(|file| &file.symbols)
                    .filter(|symbol| defined(symbol.kind))
                    .map(|symbol| symbol.name.as_slice())
                    .collect()
            })
            .contains(name)
    };
    if !claimed.iter().flat_map(|file| &file.symbols).any(|symbol| symbol.has_comdat) {
        visit(storage, raw, order, false, |candidate| candidate.record(native, None, &mut preserve))?;
        return Ok(None);
    }
    let mut candidates = Vec::new();
    visit(storage, raw, order, true, |candidate| {
        candidates.push(candidate);
        Ok(())
    })?;
    let objects: Vec<_> = candidates
        .iter()
        .filter_map(|candidate| match candidate {
            Candidate::Object(object, position) => Some(NativeInput { object, position: *position }),
            Candidate::Member(..) | Candidate::Summary(..) => None,
        })
        .collect();
    // A single IR file cannot lose to another IR group. For ordinary weak
    // groups keyed by their sole global, symbol resolution already selects
    // the same owner. Neither case needs a second table without native groups.
    let simple = (native.lld
        || !raw.iter().any(|unit| {
            matches!(unit, RawInput::Member(member)
        if !member.meta.first().is_some_and(|meta| meta.flags & GsymMeta::PLAIN_NATIVE_MEMBER != 0))
        }))
        && !objects.iter().any(|file| file.object.comdat_groups.iter().any(|group| group.comdat))
        && (claimed.len() == 1
            || claimed.iter().all(|file| {
                keys(file).is_empty()
                    && file.symbols.iter().filter(|symbol| symbol.has_comdat).all(|symbol| symbol.kind == LDPK_WEAKDEF)
            }));
    let selected = if simple {
        None
    } else {
        let ir: Vec<_> = claimed
            .iter()
            .map(|file| IrInput { position: file.position, symbols: &file.symbols, keys: keys(file) })
            .collect();
        Some(Selection::new_ordered(storage.name_hash().keys(), &objects, &ir, native.lld, group_ranks)?)
    };
    for candidate in candidates {
        candidate.record(native, selected.as_ref(), &mut preserve)?;
    }
    Ok(selected)
}
pub fn preserve<'link, 'keys>(
    storage: &'link LinkStorage,
    raw: &mut Vec<RawInput<'link>>,
    generated: Range<usize>,
    selection: Option<&Selection>,
    claimed: &[ClaimedFile<'_>],
    keys: impl Fn(&ClaimedFile<'_>) -> &'keys [(usize, Vec<u8>)],
    suppress_late: bool,
) -> Result<usize> {
    let Some(selection) = selection else {
        return Ok(0);
    };
    for (index, unit) in raw.iter_mut().enumerate() {
        if generated.contains(&index) {
            continue;
        }
        if suppress_late && let RawInput::Member(member) = unit {
            if member.meta.first().is_some_and(|meta| meta.flags & GsymMeta::PLAIN_NATIVE_MEMBER != 0) {
                continue;
            }
            // A later plugin rescan must respect groups already claimed by
            // IR, even when codegen emits their definitions outside a group.
            if let Some(bytes) = bald_lto_wrap::suppress_groups(member.data, |name: &[u8]| {
                selection.ir_signature(storage.name_hash().keys(), name)
            }) {
                let bytes = storage.retain(bytes).as_slice();
                let summary = bald_input_scan::scan_member_retained(storage, member.name, bytes)?;
                let (syms, meta) = crate::retained_catalog(storage, member, summary.symbols, summary.metadata);
                *unit = storage.with_arena(|arena| {
                    // SAFETY: all symbol views and bytes belong to link storage.
                    RawInput::Member(unsafe {
                        arena.boxed_borrowed(bald_input_types::MemberUnit {
                            data: bytes,
                            syms,
                            meta,
                            grouped: member.grouped.load(std::sync::atomic::Ordering::Relaxed).into(),
                            read_until: member.read_until.load(std::sync::atomic::Ordering::Relaxed).into(),
                            ..**member
                        })
                    })
                });
            }
            continue;
        }
        let RawInput::Object(object) = unit else {
            continue;
        };
        let Some(mask) = selection.native_ir_mask(object) else {
            continue;
        };
        let Some(bytes) = bald_lto_wrap::discard_groups(object.data, &mask) else {
            continue;
        };
        let bytes = storage.retain(bytes);
        let parsed = parse_object(storage, object.name, bytes)?;
        bald_input_parse::object_only::preserve_native_payload(parsed, object);
        let origin = object.origin;
        *unit = storage.with_arena(|arena| {
            // SAFETY: both parsed metadata and original origin are link-owned.
            RawInput::Object(unsafe { arena.boxed_borrowed(bald_input_types::ObjectFile { origin, ..parsed.clone() }) })
        });
    }
    let objects: Vec<_> = raw[generated.clone()]
        .iter()
        .filter_map(|unit| match unit {
            RawInput::Object(object) => Some(*object),
            RawInput::Lto(_) | RawInput::Member(_) | RawInput::Dso(_) => None,
        })
        .collect();
    let ir: Vec<_> = claimed
        .iter()
        .map(|file| IrInput { position: file.position, symbols: &file.symbols, keys: keys(file) })
        .collect();
    let missing = selection.missing(&objects, &ir);
    if missing.is_empty() {
        return Ok(0);
    }
    let holder = bald_lto_comdat::object::holder(storage, &missing)?;
    raw.insert(generated.start, RawInput::Object(holder));
    Ok(1)
}
