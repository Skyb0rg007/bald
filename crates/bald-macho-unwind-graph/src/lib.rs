//! References from Mach-O unwind records to code, personality routines and LSDAs.
use bald_macho_ids::{AtomId, InputSectionId, ObjectId, SymbolId};
use bald_macho_input::{MachoObject, MachoSection};
use bald_macho_types::RelocationInfo;
use bald_ragged_table::RaggedTable;
use std::borrow::Cow;

use bald_macho_types::{ARM64_RELOC_SUBTRACTOR, CPU_TYPE_X86_64, X86_64_RELOC_SUBTRACTOR};

pub fn add_lsda_edges(objects: &[MachoObject], edges: &mut RaggedTable<Vec<AtomId>>) {
    use rayon::prelude::*;
    // Each object's edges stay within its own row.
    let rows: Vec<&mut [Vec<AtomId>]> = edges.iter_mut().collect();
    rows.into_par_iter()
        .zip(objects)
        .enumerate()
        .for_each(|(object_index, (row, object))| {
            let object_id = ObjectId::from_usize_unchecked(object_index);
            add_compact_unwind_edges(object, object_id, row);
            add_eh_frame_edges(object, object_id, row);
        });
}

fn add_compact_unwind_edges(object: &MachoObject, object_id: ObjectId, row: &mut [Vec<AtomId>]) {
    for section in object
        .sections
        .iter()
        .filter(|section| section.sectname == "__compact_unwind")
    {
        let record_count = section.size / 32;
        // Without LSDA or personality relocations there are no edges here.
        // Detect that once instead of searching its full relocation list
        // twice per record. Leave single-record sections on the small path.
        if record_count > 1
            && !section
                .relocs
                .iter()
                .any(|reloc| matches!(reloc.r_address as u64 % 32, 16 | 24))
        {
            continue;
        }
        let ordered = ordered_relocations(&section.relocs);
        let mut remaining = ordered.as_ref();
        for record in 0..record_count {
            let offset = record * 32;
            let relocs = take_before(&mut remaining, offset + 32);
            let function = relocation_at(relocs, offset).and_then(|reloc| atom(object, reloc));
            let lsda = relocation_at(relocs, offset + 24).and_then(|reloc| atom(object, reloc));
            if let (Some(function), Some(lsda)) = (function, lsda) {
                row[function.index()].push(AtomId::new(object_id, lsda));
            }
            let personality = relocation_at(relocs, offset + 16)
                .filter(|r| {
                    !r.is_extern()
                        || object
                            .symbols
                            .get(r.symbolnum() as usize)
                            .is_some_and(|s| !s.is_ext())
                })
                .and_then(|reloc| atom(object, reloc));
            if let (Some(function), Some(personality)) = (function, personality) {
                row[function.index()].push(AtomId::new(object_id, personality));
            }
        }
    }
}

fn add_eh_frame_edges(object: &MachoObject, object_id: ObjectId, row: &mut [Vec<AtomId>]) {
    for section in object
        .sections
        .iter()
        .filter(|section| section.sectname == "__eh_frame")
    {
        index_eh_frame(object, object_id, section, row);
    }
}

fn index_eh_frame(
    object: &MachoObject,
    object_id: ObjectId,
    section: &MachoSection,
    row: &mut [Vec<AtomId>],
) {
    let bytes = object.section_bytes(section);
    let subtractor = subtractor_type(object);
    let ordered = ordered_relocations(&section.relocs);
    let mut remaining = ordered.as_ref();
    // Most FDEs have only a function and an LSDA. Reuse their reference storage
    // across the section instead of allocating and freeing it for every FDE.
    let mut references = Vec::new();
    for entry in bald_eh_frame_read::records(bytes) {
        let Ok(bald_eh_frame_read::Entry::Record(record)) = entry else {
            break;
        };
        if record.format() != bald_eh_frame_read::Format::Dwarf32 {
            break;
        }
        let relocs = take_before(&mut remaining, record.end() as u64);
        if record.is_fde() && !relocs.is_empty() {
            frame_references(object, relocs, subtractor, &mut references);
            if let Some(&(_, function)) = references.first() {
                for &(_, other) in &references[1..] {
                    if object
                        .sections
                        .get(other.index())
                        .is_some_and(|section| section.sectname == "__gcc_except_tab")
                    {
                        row[function.index()].push(AtomId::new(object_id, other));
                    }
                }
            }
        }
    }
}

/// Relocations reached through each live function's FDE and its selected CIE.
/// Keep symbolic edges unresolved until reachability visits that function.
pub fn named_dependencies(
    objects: &[MachoObject],
) -> std::collections::HashMap<AtomId, Vec<RelocationInfo>> {
    let mut result: std::collections::HashMap<AtomId, Vec<RelocationInfo>> =
        std::collections::HashMap::new();
    for (oi, object) in objects.iter().enumerate() {
        for section in object
            .sections
            .iter()
            .filter(|s| s.sectname == "__eh_frame")
        {
            let ordered = ordered_relocations(&section.relocs);
            let mut remaining = ordered.as_ref();
            let mut cies = std::collections::BTreeMap::new();
            let mut references = Vec::new();
            for entry in bald_eh_frame_read::records(object.section_bytes(section)) {
                let Ok(bald_eh_frame_read::Entry::Record(record)) = entry else {
                    break;
                };
                let relocs = take_before(&mut remaining, record.end() as u64);
                if record.is_cie() {
                    cies.insert(record.offset(), relocs);
                    continue;
                }
                let Some(cie) = record
                    .id_offset()
                    .checked_sub(record.id() as usize)
                    .and_then(|offset| cies.get(&offset))
                else {
                    continue;
                };
                // Local LSDA edges were already indexed by add_lsda_edges.
                // Without CIE relocations there is no personality to resolve.
                if cie.is_empty() {
                    continue;
                }
                frame_references(object, relocs, subtractor_type(object), &mut references);
                let Some(&(_, function)) = references.first() else {
                    continue;
                };
                result
                    .entry(AtomId::from_indices_unchecked(oi, function.index()))
                    .or_default()
                    .extend(
                        cie.iter()
                            .chain(relocs)
                            .copied()
                            .filter(|r| r.r_type() != subtractor_type(object)),
                    );
            }
        }
    }
    result
}

fn frame_references(
    object: &MachoObject,
    relocs: &[RelocationInfo],
    subtractor: u8,
    references: &mut Vec<(i32, InputSectionId)>,
) {
    references.clear();
    references.extend(
        relocs
            .iter()
            .filter(|reloc| reloc.r_type() != subtractor)
            .filter_map(|reloc| atom(object, reloc).map(|target| (reloc.r_address, target))),
    );
    references.sort_unstable();
}

/// Keep the source relocation list intact: relocation application depends on
/// adjacent paired records. Stable sorting also preserves the first match at
/// duplicate addresses, including an unresolved first match.
fn ordered_relocations(relocs: &[RelocationInfo]) -> Cow<'_, [RelocationInfo]> {
    if relocs.is_sorted_by_key(|reloc| reloc.r_address as u64) {
        Cow::Borrowed(relocs)
    } else {
        let mut ordered = relocs.to_vec();
        ordered.sort_by_key(|reloc| reloc.r_address as u64);
        Cow::Owned(ordered)
    }
}

/// Records are contiguous and visited in offset order. Consume each relocation
/// once rather than searching the entire section again for every record.
fn take_before<'a>(remaining: &mut &'a [RelocationInfo], end: u64) -> &'a [RelocationInfo] {
    let count = remaining
        .iter()
        .take_while(|reloc| (reloc.r_address as u64) < end)
        .count();
    let (record, rest) = remaining.split_at(count);
    *remaining = rest;
    record
}

fn relocation_at(relocs: &[RelocationInfo], address: u64) -> Option<&RelocationInfo> {
    relocs
        .iter()
        .find(|reloc| reloc.r_address as u64 == address)
}

fn atom(object: &MachoObject, reloc: &RelocationInfo) -> Option<InputSectionId> {
    if reloc.is_extern() {
        let symbol_id = SymbolId::from_raw(reloc.symbolnum());
        let symbol = object.symbols.get(symbol_id.index())?;
        if !symbol.is_defined_sect() {
            return None;
        }
        object.sym_sect.get(symbol_id.index()).copied()
    } else {
        InputSectionId::from_macho_ordinal(reloc.symbolnum())
    }
}

#[inline]
pub fn subtractor_type(object: &MachoObject) -> u8 {
    if object.cputype == CPU_TYPE_X86_64 {
        X86_64_RELOC_SUBTRACTOR
    } else {
        ARM64_RELOC_SUBTRACTOR
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(relocs: &[RelocationInfo]) -> Vec<(i32, u32)> {
        relocs.iter().map(|r| (r.r_address, r.r_info)).collect()
    }

    #[test]
    fn ordered_record_ranges_match_full_scans() {
        for count in [0, 1, 129] {
            let mut input: Vec<_> = (0..count)
                .flat_map(|record| {
                    [0, 8, 24, 24].map(|field| RelocationInfo {
                        r_address: record * 32 + field,
                        r_info: (record * 32 + field) as u32,
                    })
                })
                .collect();
            input.extend([
                RelocationInfo {
                    r_address: -1,
                    r_info: 1,
                },
                RelocationInfo {
                    r_address: count * 32,
                    r_info: 2,
                },
            ]);
            for order in 0..3 {
                if order == 1 {
                    input.reverse();
                } else if order == 2 {
                    // Deterministic permutation, including duplicate addresses.
                    for i in 0..input.len() {
                        let j = (i * 73 + 17) % input.len();
                        input.swap(i, j);
                    }
                }
                let original = words(&input);
                let ordered = ordered_relocations(&input);
                let mut remaining = ordered.as_ref();
                for record in 0..count {
                    let start = (record * 32) as u64;
                    let end = start + 32;
                    let actual = take_before(&mut remaining, end);
                    let mut expected: Vec<_> = input
                        .iter()
                        .copied()
                        .filter(|r| (r.r_address as u64) >= start && (r.r_address as u64) < end)
                        .collect();
                    expected.sort_by_key(|r| r.r_address as u64);
                    assert_eq!(words(actual), words(&expected));
                    for field in [start, start + 24] {
                        assert_eq!(
                            relocation_at(actual, field).map(|r| r.r_info),
                            relocation_at(&input, field).map(|r| r.r_info),
                        );
                    }
                }
                assert_eq!(words(&input), original);
            }
        }
    }

    #[test]
    fn duplicate_addresses_keep_the_first_relocation() {
        let input = [
            RelocationInfo {
                r_address: 24,
                r_info: 99,
            },
            RelocationInfo {
                r_address: 0,
                r_info: 1,
            },
            RelocationInfo {
                r_address: 24,
                r_info: 2,
            },
        ];
        let ordered = ordered_relocations(&input);
        assert_eq!(relocation_at(&ordered, 24).unwrap().r_info, 99);
        assert!(matches!(ordered_relocations(&ordered), Cow::Borrowed(_)));
    }
}
