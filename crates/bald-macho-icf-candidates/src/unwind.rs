//! Exception metadata is part of a function's identity, even when its
//! instructions never refer to it. Borrow LSDA bytes and append their
//! dependencies to the handler's existing refinement node.

use bald_binary_read::{read_u32_le, read_u64_le};
use bald_macho_icf_types::RefinementTarget;
use bald_macho_icf_types::metadata::{ExceptionTable, MetadataRange, UnwindRecord, UnwindRecords};
use bald_macho_ids::{InputSectionId, InputSymbolId, ObjectId, SymbolId};
use bald_macho_input::{MachoObject, MachoSection};
use bald_macho_names::ObjectNames;
use bald_macho_types::RelocationInfo;

fn pointer(
    object: &MachoObject,
    section: &MachoSection,
    relocation: RelocationInfo,
) -> Option<(InputSectionId, u64)> {
    let value = read_u64_le(
        object.section_bytes(section),
        usize::try_from(relocation.r_address).ok()?,
    )?;
    let (target, address) = if relocation.is_extern() {
        let index = relocation.symbolnum() as usize;
        let symbol = object.symbols.get(index)?;
        if !symbol.is_defined_sect() {
            return None;
        }
        (
            *object.sym_sect.get(index)?,
            symbol.n_value.checked_add(value)?,
        )
    } else {
        (
            InputSectionId::from_macho_ordinal(relocation.symbolnum())?,
            value,
        )
    };
    Some((
        target,
        address.checked_sub(object.sections.get(target.index())?.addr)?,
    ))
}

pub(crate) fn scan(
    object: &MachoObject,
    code: &[usize],
    oi: ObjectId,
    names: &ObjectNames,
    ids: &[u32],
    screened: bool,
) -> UnwindRecords {
    let mut records = UnwindRecords::default();
    if code.is_empty() {
        return records;
    }
    let mut boundaries = Vec::new();
    let mut first_boundary = None;
    let mut orders = Vec::new();
    for section in object
        .sections
        .iter()
        .filter(|s| s.sectname == "__compact_unwind")
    {
        // Ordinary frames carry no personality or LSDA. Keep them on the
        // existing code-only path without allocating per-record metadata.
        if !section
            .relocs
            .iter()
            .any(|r| matches!(r.r_address % 32, 16 | 24))
        {
            continue;
        }
        let bytes = object.section_bytes(section);
        let mut single = [[None; 3]];
        let mut multiple = Vec::new();
        let relocs = if bytes.len() == 32 {
            &mut single[..]
        } else {
            multiple.resize(bytes.len() / 32, [None; 3]);
            &mut multiple[..]
        };
        for &r in &section.relocs {
            let Ok(address) = usize::try_from(r.r_address) else {
                continue;
            };
            let field = match address % 32 {
                0 => 0,
                16 => 1,
                24 => 2,
                _ => continue,
            };
            if let Some(record) = relocs.get_mut(address / 32) {
                record[field].get_or_insert(r);
            }
        }
        if relocs.len() > 1 {
            let count = relocs
                .iter()
                .filter(|r| r[1].is_some() || r[2].is_some())
                .count();
            let capacity = count.min(code.len());
            if matches!(records, UnwindRecords::Empty) && capacity > 1 {
                records = UnwindRecords::Many(Vec::with_capacity(capacity));
            }
            boundaries.reserve(count);
        }
        for (index, [function, personality, lsda]) in relocs.iter().copied().enumerate() {
            if personality.is_none() && lsda.is_none() {
                continue;
            }
            let Some((function, offset)) = function.and_then(|r| pointer(object, section, r))
            else {
                continue;
            };
            let lsda = lsda.and_then(|r| pointer(object, section, r));
            if let Some((section, offset)) = lsda {
                let boundary = (section.index(), offset);
                if let Some(first) = first_boundary.take() {
                    boundaries.extend([first, boundary]);
                } else if boundaries.is_empty() {
                    first_boundary = Some(boundary);
                } else {
                    boundaries.push(boundary);
                }
            }
            if (screened && code.binary_search(&function.index()).is_err())
                || (!screened && ids[function.index()] == u32::MAX)
            {
                continue;
            }
            let lsda = lsda.map(|(id, offset)| {
                let section = &object.sections[id.index()];
                // Unsupported ranges keep this function out of folding;
                // they must not look like a frame without an LSDA.
                let invalid = MetadataRange {
                    section: id,
                    start: 0,
                    end: 0,
                    reloc_from: 0,
                    reloc_to: 0,
                    order: 2,
                };
                let Ok(start) = u32::try_from(offset) else {
                    return invalid;
                };
                let Ok(end) = u32::try_from(section.size) else {
                    return invalid;
                };
                if start >= end || end > i32::MAX as u32 || section.is_zerofill() {
                    return invalid;
                }
                let order_of = || {
                    if section
                        .relocs
                        .windows(2)
                        .all(|r| r[0].r_address <= r[1].r_address)
                    {
                        0
                    } else if section
                        .relocs
                        .windows(2)
                        .all(|r| r[0].r_address >= r[1].r_address)
                    {
                        1
                    } else {
                        2
                    }
                };
                let order = if section.relocs.len() < 2 {
                    0
                } else if bytes.len() == 32 {
                    order_of()
                } else {
                    if orders.is_empty() {
                        orders.resize(object.sections.len(), None);
                    }
                    *orders[id.index()].get_or_insert_with(order_of)
                };
                MetadataRange {
                    section: id,
                    start,
                    end,
                    reloc_from: 0,
                    reloc_to: 0,
                    order,
                }
            });
            let personality = personality.and_then(|r| object.pointer_symbol(bytes, &r));
            records.push(UnwindRecord {
                function: function.index(),
                offset,
                encoding_length: u64::from(read_u32_le(bytes, index * 32 + 8).unwrap())
                    | (u64::from(read_u32_le(bytes, index * 32 + 12).unwrap()) << 32),
                lsda: match lsda {
                    Some(range) => ExceptionTable::Borrowed { range, personality },
                    None => ExceptionTable::Absent(personality),
                },
            });
        }
    }
    boundaries.sort_unstable();
    boundaries.dedup();
    let mut next_boundary = 0;
    let mut previous: Option<MetadataRange> = None;
    for record in records.as_mut_slice() {
        if let ExceptionTable::Borrowed { range, personality } = &mut record.lsda {
            let key = (range.section.index(), u64::from(range.start));
            if previous.is_some_and(|prev| {
                (prev.section.index(), prev.start) > (range.section.index(), range.start)
            }) {
                next_boundary = boundaries.partition_point(|&boundary| boundary <= key);
            } else {
                while boundaries
                    .get(next_boundary)
                    .is_some_and(|&boundary| boundary <= key)
                {
                    next_boundary += 1;
                }
            }
            if let Some(&(section, offset)) = boundaries.get(next_boundary)
                && section == range.section.index()
            {
                range.end = range.end.min(u32::try_from(offset).unwrap_or(range.end));
            }
            range.set_bounds(object, previous);
            previous = Some(*range);
            if let Some(words) = range.inline_signature(object)
                && let Some(symbol) = *personality
                && let Some(RefinementTarget::Name(personality)) = table_target(
                    object,
                    oi,
                    names,
                    ids,
                    &RelocationInfo {
                        r_address: 0,
                        r_info: symbol.get() | (1 << 27),
                    },
                )
                && let Some(r) = range.relocations(object).next()
                && let Some(RefinementTarget::Name(exception)) =
                    table_target(object, oi, names, ids, r)
            {
                record.lsda = ExceptionTable::Inline {
                    words,
                    names: [personality, exception],
                };
            }
        }
    }
    records.as_mut_slice().sort_by_key(|record| record.function);
    records
}

pub(crate) fn target_count(object: &MachoObject, record: &UnwindRecord) -> usize {
    match &record.lsda {
        ExceptionTable::Inline { .. } => 1,
        ExceptionTable::Borrowed { range, .. } => 2 + range.relocations(object).count(),
        ExceptionTable::Absent(_) => 2,
    }
}

pub(crate) fn append(
    object: &MachoObject,
    oi: ObjectId,
    names: &ObjectNames,
    ids: &[u32],
    record: &UnwindRecord,
    index: u32,
    targets: &mut Vec<RefinementTarget>,
) {
    targets.push(RefinementTarget::Metadata(index));
    if matches!(record.lsda, ExceptionTable::Inline { .. }) {
        return;
    }
    targets.push(
        record
            .personality()
            .and_then(|symbol| {
                table_target(
                    object,
                    oi,
                    names,
                    ids,
                    &RelocationInfo {
                        r_address: 0,
                        r_info: symbol.get() | (1 << 27),
                    },
                )
            })
            .unwrap_or(RefinementTarget::Constant(u64::MAX)),
    );
    if let ExceptionTable::Borrowed { range, .. } = &record.lsda {
        targets.extend(
            range.relocations(object).map(|r| {
                table_target(object, oi, names, ids, r).unwrap_or(RefinementTarget::Missing)
            }),
        );
    }
}

pub(crate) fn table_target(
    object: &MachoObject,
    oi: ObjectId,
    names: &ObjectNames,
    ids: &[u32],
    relocation: &RelocationInfo,
) -> Option<RefinementTarget> {
    if relocation.is_extern() {
        let symbol = SymbolId::from_raw(relocation.symbolnum());
        let definition = object.symbols.get(symbol.index())?;
        // Type-info definitions are weak and coalesce by name across
        // objects. Code references still refine by the candidate's class.
        if definition.is_absolute() {
            return Some(RefinementTarget::Constant(definition.n_value));
        }
        if !definition.is_defined_sect()
            || (definition.is_ext()
                && definition.is_weak_def()
                && ids[object.sym_sect[symbol.index()].index()] == u32::MAX)
        {
            return Some(RefinementTarget::Name(
                names.get(InputSymbolId::new(oi, symbol)),
            ));
        }
    }
    super::target_of(object, oi, names, ids, relocation)
}
