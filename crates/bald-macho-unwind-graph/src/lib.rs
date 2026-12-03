use bald_binary_read::endian::Endian;
use bald_macho_ids::{AtomId, InputSectionId, ObjectId, SymbolId};
use bald_macho_input::{MachoObject, MachoSection};
use bald_macho_types::RelocationInfo;
use bald_ragged_table::RaggedTable;
use std::borrow::Cow;

use bald_macho_types::{ARM64_RELOC_SUBTRACTOR, CPU_TYPE_X86_64, X86_64_RELOC_SUBTRACTOR};

/// Sparse per-object tables; CIE bytes are stored once, not per function.
pub struct NamedEdges {
    rows: Vec<Option<NamedRow>>,
}
struct NamedRow {
    heads: Vec<usize>,
    links: Vec<NamedLink>,
    relocations: Vec<RelocationInfo>,
}
struct NamedLink {
    span: std::ops::Range<usize>,
    next: usize,
}
impl NamedEdges {
    pub fn visit(&self, atom: AtomId, mut take: impl FnMut(&RelocationInfo)) {
        let Some(Some(row)) = self.rows.get(atom.object().index()) else {
            return;
        };
        let mut head = row.heads[atom.section().index()];
        while head != 0 {
            let link = &row.links[head - 1];
            for relocation in &row.relocations[link.span.clone()] {
                take(relocation);
            }
            head = link.next;
        }
    }
}

pub fn add_lsda_edges(objects: &[MachoObject], edges: &mut RaggedTable<Vec<AtomId>>) {
    let _ = add_edges(objects, edges);
}

/// Index local and symbolic unwind dependencies in one record walk.
pub fn add_edges(objects: &[MachoObject], edges: &mut RaggedTable<Vec<AtomId>>) -> NamedEdges {
    use rayon::prelude::*;
    let rows: Vec<&mut [Vec<AtomId>]> = edges.iter_mut().collect();
    let mut rows: Vec<Option<NamedRow>> = rows
        .into_par_iter()
        .zip(objects)
        .enumerate()
        .map(|(object_index, (row, object))| {
            let object_id = ObjectId::from_usize_unchecked(object_index);
            let mut named = None;
            add_compact_unwind_edges(object, object_id, row);
            add_eh_frame_edges(object, object_id, row, &mut named);
            named
        })
        .collect();
    if rows.iter().all(Option::is_none) {
        rows.clear();
    }
    NamedEdges { rows }
}

fn add_compact_unwind_edges(object: &MachoObject, object_id: ObjectId, row: &mut [Vec<AtomId>]) {
    for section in
        object.sections.iter().filter(|section| section.is_section(bald_macho_types::SectionKind::CompactUnwind))
    {
        let record_count = section.size / 32;
        // Without LSDA or personality relocations there are no edges here.
        // Detect that once instead of searching its full relocation list
        // twice per record. Leave single-record sections on the small path.
        if record_count > 1 && !section.relocs.iter().any(|reloc| matches!(reloc.r_address as u64 % 32, 16 | 24)) {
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
                .filter(|r| !r.is_extern() || object.symbols.get(r.symbolnum() as usize).is_some_and(|s| !s.is_ext()))
                .and_then(|reloc| atom(object, reloc));
            if let (Some(function), Some(personality)) = (function, personality) {
                row[function.index()].push(AtomId::new(object_id, personality));
            }
        }
    }
}

fn add_eh_frame_edges(
    object: &MachoObject,
    object_id: ObjectId,
    row: &mut [Vec<AtomId>],
    named: &mut Option<NamedRow>,
) {
    for section in object.sections.iter().filter(|section| section.is_section(bald_macho_types::SectionKind::EhFrame)) {
        index_eh_frame(object, object_id, section, row, named);
    }
}

fn index_eh_frame(
    object: &MachoObject,
    object_id: ObjectId,
    section: &MachoSection,
    row: &mut [Vec<AtomId>],
    named: &mut Option<NamedRow>,
) {
    let bytes = object.section_bytes(section);
    let subtractor = subtractor_type(object);
    let ordered = ordered_relocations(&section.relocs);
    let mut remaining = ordered.as_ref();
    // Most FDEs have only a function and an LSDA. Reuse their reference storage
    // across the section instead of allocating and freeing it for every FDE.
    let mut references = Vec::new();
    let mut cies = std::collections::BTreeMap::new();
    let mut last_cie = None;
    for entry in bald_eh_frame_read::records(bytes, Endian::Little) {
        let Ok(bald_eh_frame_read::Entry::Record(record)) = entry else {
            break;
        };
        if record.format() != bald_eh_frame_read::Format::Dwarf32 {
            break;
        }
        let relocs = take_before(&mut remaining, record.end() as u64);
        if record.is_cie() {
            if !relocs.is_empty() {
                let named = named_row(named, object);
                let begin = named.relocations.len();
                named.relocations.extend(relocs.iter().copied().filter(|r| r.r_type() != subtractor));
                let span = begin..named.relocations.len();
                cies.insert(record.offset(), span.clone());
                last_cie = Some((record.offset(), span));
            }
            continue;
        }
        if record.is_fde() && !relocs.is_empty() {
            frame_references(object, relocs, subtractor, &mut references);
            if let Some(&(_, function)) = references.first() {
                let cie_offset = record.id_offset().checked_sub(record.id() as usize);
                let cie = match &last_cie {
                    Some((offset, span)) if Some(*offset) == cie_offset => Some(span.clone()),
                    _ => cie_offset.and_then(|offset| cies.get(&offset).cloned()),
                };
                if let Some(cie) = cie {
                    // Indexing the CIE made the row.
                    let named = named_row(named, object);
                    let begin = named.relocations.len();
                    // The initial-location field names this already-live
                    // function; keep the other FDE references, including LSDAs.
                    let initial_location = record.id_offset() + 4;
                    named.relocations.extend(
                        relocs
                            .iter()
                            .copied()
                            .filter(|r| r.r_type() != subtractor && r.r_address as usize != initial_location),
                    );
                    let old_head = named.heads[function.index()];
                    if begin != named.relocations.len() {
                        named.links.push(NamedLink { span: begin..named.relocations.len(), next: old_head });
                        named.heads[function.index()] = named.links.len();
                    }
                    if begin != named.relocations.len() || old_head == 0 || named.links[old_head - 1].span != cie {
                        named.links.push(NamedLink { span: cie, next: named.heads[function.index()] });
                        named.heads[function.index()] = named.links.len();
                    }
                }
                for &(_, other) in &references[1..] {
                    if object.sections.get(other.index()).is_some_and(|section| section.sectname == "__gcc_except_tab")
                    {
                        row[function.index()].push(AtomId::new(object_id, other));
                    }
                }
            }
        }
    }
}

/// The object's named-edge row, made when its first CIE is indexed.
fn named_row<'a>(named: &'a mut Option<NamedRow>, object: &MachoObject) -> &'a mut NamedRow {
    named.get_or_insert_with(|| NamedRow {
        heads: vec![0; object.sections.len()],
        links: Vec::new(),
        relocations: Vec::new(),
    })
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
    } else if relocs.is_sorted_by(|a, b| a.r_address as u64 >= b.r_address as u64) {
        // Assemblers emit descending addresses. Reverse the runs of equal
        // addresses, keeping each run's order, as the stable sort would.
        let mut ordered = Vec::with_capacity(relocs.len());
        for run in relocs.chunk_by(|a, b| a.r_address == b.r_address).rev() {
            ordered.extend_from_slice(run);
        }
        Cow::Owned(ordered)
    } else {
        let mut ordered = relocs.to_vec();
        ordered.sort_by_key(|reloc| reloc.r_address as u64);
        Cow::Owned(ordered)
    }
}

/// Records are contiguous and visited in offset order. Consume each relocation
/// once rather than searching the entire section again for every record.
fn take_before<'a>(remaining: &mut &'a [RelocationInfo], end: u64) -> &'a [RelocationInfo] {
    let count = remaining.iter().take_while(|reloc| (reloc.r_address as u64) < end).count();
    let (record, rest) = remaining.split_at(count);
    *remaining = rest;
    record
}

fn relocation_at(relocs: &[RelocationInfo], address: u64) -> Option<&RelocationInfo> {
    relocs.iter().find(|reloc| reloc.r_address as u64 == address)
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
fn subtractor_type(object: &MachoObject) -> u8 {
    if object.cputype == CPU_TYPE_X86_64 { X86_64_RELOC_SUBTRACTOR } else { ARM64_RELOC_SUBTRACTOR }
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
                RelocationInfo { r_address: -1, r_info: 1 },
                RelocationInfo { r_address: count * 32, r_info: 2 },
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
    fn descending_input_orders_as_a_stable_sort() {
        let input: Vec<_> = [(-1, 0), (64, 1), (64, 2), (32, 3), (8, 4), (8, 5), (8, 6), (0, 7)]
            .map(|(r_address, r_info)| RelocationInfo { r_address, r_info })
            .into();
        let mut expected = input.clone();
        expected.sort_by_key(|r| r.r_address as u64);
        let ordered = ordered_relocations(&input);
        assert!(matches!(ordered, Cow::Owned(_)));
        assert_eq!(words(&ordered), words(&expected));
    }

    #[test]
    fn duplicate_addresses_keep_the_first_relocation() {
        let input = [
            RelocationInfo { r_address: 24, r_info: 99 },
            RelocationInfo { r_address: 0, r_info: 1 },
            RelocationInfo { r_address: 24, r_info: 2 },
        ];
        let ordered = ordered_relocations(&input);
        assert_eq!(relocation_at(&ordered, 24).unwrap().r_info, 99);
        assert!(matches!(ordered_relocations(&ordered), Cow::Borrowed(_)));
    }
}
