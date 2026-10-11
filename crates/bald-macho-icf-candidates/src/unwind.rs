//! Exception metadata is part of a function's identity, even when its
//! instructions never refer to it. LSDA atoms join the refinement graph;
//! their bytes and type-info relocations can split an otherwise equal pair.

use bald_binary_read::{read_u32_le, read_u64_le};
use bald_macho_icf_types::RefinementTarget;
use bald_macho_ids::{InputSectionId, InputSymbolId, ObjectId, SymbolId};
use bald_macho_input::{MachoObject, MachoSection};
use bald_macho_names::ObjectNames;
use bald_macho_types::RelocationInfo;
use rustc_hash::{FxHashMap, FxHashSet};

#[derive(Default)]
pub(crate) struct Info {
    pub tables: Vec<usize>,
    pub records: FxHashMap<usize, Vec<Record>>,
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
    let mut tables = FxHashSet::default();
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
            if let Some((table, _)) = lsda
                && code.binary_search(&table.index()).is_err()
                && tables.insert(table.index())
            {
                info.tables.push(table.index());
            }
            info.records
                .entry(function.index())
                .or_default()
                .push(Record {
                    offset,
                    encoding_length: u64::from(read_u32_le(bytes, index * 32 + 8).unwrap())
                        | (u64::from(read_u32_le(bytes, index * 32 + 12).unwrap()) << 32),
                    personality: personality.and_then(|r| object.pointer_symbol(bytes, &r)),
                    lsda,
                });
        }
    }
    info
}

pub(crate) fn targets(
    oi: ObjectId,
    names: &ObjectNames,
    ids: &[u32],
    record: &Record,
) -> [RefinementTarget; 4] {
    [
        RefinementTarget::Constant(record.offset),
        RefinementTarget::Constant(record.encoding_length),
        record
            .personality
            .map_or(RefinementTarget::Constant(u64::MAX), |symbol| {
                RefinementTarget::Name(names.get(InputSymbolId::new(oi, symbol)))
            }),
        record
            .lsda
            .map_or(RefinementTarget::Constant(u64::MAX), |(section, offset)| {
                let id = ids[section.index()];
                if id == u32::MAX {
                    RefinementTarget::Local(section, offset)
                } else {
                    RefinementTarget::Candidate(id as usize, offset)
                }
            }),
    ]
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
