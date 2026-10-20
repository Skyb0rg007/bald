//! Exception metadata is part of a function's identity, even when its
//! instructions never refer to it. Borrow LSDA bytes and append their
//! dependencies to the handler's existing refinement node.

use bald_binary_read::{read_u32_le, read_u64_le};
use bald_macho_icf_types::RefinementTarget;
use bald_macho_icf_types::metadata::{
    ExceptionTable, MetadataRange, ObjectUnwind, PlainFrames, UnwindRecord, UnwindRecords,
};
use bald_macho_ids::{InputSectionId, ObjectId};
use bald_macho_input::{MachoObject, MachoSection};
use bald_macho_types::{
    RelocationInfo, UNWIND_ARM64_MODE_DWARF, UNWIND_MODE_MASK, UNWIND_X86_64_MODE_DWARF,
};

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
    names: super::Bindings<'_>,
    ids: &[u32],
    screened: bool,
) -> ObjectUnwind {
    let mut unwind = ObjectUnwind::default();
    if code.is_empty() {
        return unwind;
    }
    let records = &mut unwind.exceptions;
    let selected = |function: InputSectionId| {
        if screened {
            code.binary_search(&function.index()).is_ok()
        } else {
            ids.get(function.index()).is_some_and(|&id| id != u32::MAX)
        }
    };
    let mut boundaries = Vec::new();
    let mut first_boundary = None;
    let mut orders = Vec::new();
    for section in object
        .sections
        .iter()
        .filter(|s| s.sectname == "__compact_unwind")
    {
        let bytes = object.section_bytes(section);
        // Ordinary frames need just two exact scalars. Walk their function
        // relocations directly, without building exception records or targets.
        if section.relocs.iter().all(|r| r.r_address % 32 == 0) {
            for &r in &section.relocs {
                let Some((function, offset)) = pointer(object, section, r) else {
                    continue;
                };
                if selected(function) {
                    plain_frame(
                        (object, oi),
                        &mut unwind.plain,
                        function,
                        offset,
                        bytes,
                        r.r_address as usize,
                    );
                }
            }
            continue;
        }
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
                *records = UnwindRecords::Many(Vec::with_capacity(capacity));
            }
            boundaries.reserve(count);
        }
        for (index, [function, personality, lsda]) in relocs.iter().copied().enumerate() {
            let Some((function, offset)) = function.and_then(|r| pointer(object, section, r))
            else {
                continue;
            };
            if personality.is_none() && lsda.is_none() {
                if selected(function) {
                    plain_frame(
                        (object, oi),
                        &mut unwind.plain,
                        function,
                        offset,
                        bytes,
                        index * 32,
                    );
                }
                continue;
            }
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
            if !selected(function) {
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
            let [offset, encoding_length] = frame_identity(
                (object, oi),
                function,
                offset,
                u64::from(read_u32_le(bytes, index * 32 + 8).unwrap())
                    | (u64::from(read_u32_le(bytes, index * 32 + 12).unwrap()) << 32),
            );
            records.push(UnwindRecord {
                function: function.index(),
                offset,
                encoding_length,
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
                && let Some(RefinementTarget::Name(exception)) = super::target_of(
                    object,
                    oi,
                    names,
                    ids,
                    r,
                    Some(&object.sections[range.section.index()]),
                )
            {
                record.lsda = ExceptionTable::Inline {
                    words,
                    names: [personality, exception],
                };
            }
        }
    }
    records.as_mut_slice().sort_by_key(|record| record.function);
    unwind
}

/// A frame in the DWARF mode keeps its CFI and LSDA in `__eh_frame`, which
/// nothing here compares, so it gets an identity no other frame shares: two
/// such functions with the same code can still unwind differently.
fn frame_identity(
    (object, oi): (&MachoObject, ObjectId),
    function: InputSectionId,
    offset: u64,
    encoding_length: u64,
) -> [u64; 2] {
    let dwarf = if object.cputype & 0xff == 12 {
        UNWIND_ARM64_MODE_DWARF
    } else {
        UNWIND_X86_64_MODE_DWARF
    };
    if (encoding_length >> 32) as u32 & UNWIND_MODE_MASK == dwarf {
        [u64::MAX - oi.index() as u64, function.index() as u64]
    } else {
        [offset, encoding_length]
    }
}

fn plain_frame(
    (object, oi): (&MachoObject, ObjectId),
    frames: &mut Vec<PlainFrames>,
    function: InputSectionId,
    offset: u64,
    bytes: &[u8],
    record: usize,
) {
    let Some(encoding_length) = read_u64_le(bytes, record + 8) else {
        return;
    };
    if frames.is_empty() {
        frames.resize_with(object.sections.len(), PlainFrames::default);
    }
    frames[function.index()].push(frame_identity(
        (object, oi),
        function,
        offset,
        encoding_length,
    ));
}

pub(crate) fn target_count(object: &MachoObject, record: &UnwindRecord) -> usize {
    match &record.lsda {
        ExceptionTable::Inline { .. } => 1,
        ExceptionTable::Borrowed { range, .. } => 2 + range.relocations(object).count(),
        ExceptionTable::Absent(None) => 1,
        ExceptionTable::Absent(Some(_)) => 2,
    }
}

pub(crate) fn append(
    object: &MachoObject,
    oi: ObjectId,
    names: super::Bindings<'_>,
    ids: &[u32],
    record: &UnwindRecord,
    index: u32,
    targets: &mut Vec<RefinementTarget>,
) {
    targets.push(RefinementTarget::Metadata(index));
    if matches!(
        record.lsda,
        ExceptionTable::Inline { .. } | ExceptionTable::Absent(None)
    ) {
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
        targets.extend(range.relocations(object).map(|r| {
            super::target_of(
                object,
                oi,
                names,
                ids,
                r,
                Some(&object.sections[range.section.index()]),
            )
            .unwrap_or(RefinementTarget::Missing)
        }));
    }
}

pub(crate) fn table_target(
    object: &MachoObject,
    oi: ObjectId,
    names: super::Bindings<'_>,
    ids: &[u32],
    relocation: &RelocationInfo,
) -> Option<RefinementTarget> {
    super::target_of(object, oi, names, ids, relocation, None)
}
