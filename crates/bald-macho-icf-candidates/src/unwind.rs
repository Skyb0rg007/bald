//! Exception metadata is part of a function's identity, even when its
//! instructions never refer to it. Borrow LSDA bytes and append their
//! dependencies to the handler's existing refinement node.

use bald_binary_read::{read_u32_le, read_u64_le};
use bald_macho_icf_types::{RefinementTarget, hash, hash_bytes};
use bald_macho_ids::{InputSectionId, InputSymbolId, ObjectId, SymbolId};
use bald_macho_input::{MachoObject, MachoSection};
use bald_macho_names::ObjectNames;
use bald_macho_types::RelocationInfo;

#[derive(Default)]
pub(crate) struct Info {
    records: Vec<(usize, Record)>,
}

impl Info {
    pub fn records(&self, section: usize) -> &[(usize, Record)] {
        let from = self.records.partition_point(|&(index, _)| index < section);
        let count = self.records[from..].partition_point(|&(index, _)| index == section);
        &self.records[from..from + count]
    }
}

pub(crate) struct Record {
    offset: u64,
    encoding_length: u64,
    personality: Option<SymbolId>,
    lsda: Option<(InputSectionId, u64)>,
}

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

pub(crate) fn scan(object: &MachoObject, code: &[usize]) -> Info {
    let mut info = Info::default();
    if code.is_empty() {
        return info;
    }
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
        let mut relocs = vec![[None; 3]; bytes.len() / 32];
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
        for (index, [function, personality, lsda]) in relocs.into_iter().enumerate() {
            if personality.is_none() && lsda.is_none() {
                continue;
            }
            let Some((function, offset)) = function.and_then(|r| pointer(object, section, r))
            else {
                continue;
            };
            if code.binary_search(&function.index()).is_err() {
                continue;
            }
            let lsda = lsda.and_then(|r| pointer(object, section, r));
            info.records.push((
                function.index(),
                Record {
                    offset,
                    encoding_length: u64::from(read_u32_le(bytes, index * 32 + 8).unwrap())
                        | (u64::from(read_u32_le(bytes, index * 32 + 12).unwrap()) << 32),
                    personality: personality.and_then(|r| object.pointer_symbol(bytes, &r)),
                    lsda,
                },
            ));
        }
    }
    info.records.sort_by_key(|&(section, _)| section);
    info
}

pub(crate) fn target_count(object: &MachoObject, record: &Record) -> usize {
    record.lsda.map_or(4, |(section, _)| {
        5 + object.sections[section.index()].relocs.len()
    })
}

pub(crate) fn append(
    object: &MachoObject,
    oi: ObjectId,
    names: &ObjectNames,
    ids: &[u32],
    record: &Record,
    targets: &mut Vec<RefinementTarget>,
) {
    targets.extend([
        RefinementTarget::Constant(record.offset),
        RefinementTarget::Constant(record.encoding_length),
        record
            .personality
            .map_or(RefinementTarget::Constant(u64::MAX), |symbol| {
                RefinementTarget::Name(names.get(InputSymbolId::new(oi, symbol)))
            }),
        RefinementTarget::Constant(record.lsda.map_or(u64::MAX, |(_, offset)| offset)),
    ]);
    if let Some((section, _)) = record.lsda {
        targets.push(RefinementTarget::Bytes(section));
        targets.extend(
            object.sections[section.index()].relocs.iter().map(|r| {
                table_target(object, oi, names, ids, r).unwrap_or(RefinementTarget::Missing)
            }),
        );
    }
}

pub(crate) fn shape(object: &MachoObject, section: InputSectionId) -> u64 {
    let section = &object.sections[section.index()];
    let mut seed = hash_bytes(0x7d37_c013, object.section_bytes(section));
    seed = hash(seed, section.relocs.len() as u64);
    for r in &section.relocs {
        seed = hash(
            seed,
            u64::from(r.r_info & 0xff00_0000) | ((r.r_address as u64) << 32),
        );
    }
    seed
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
