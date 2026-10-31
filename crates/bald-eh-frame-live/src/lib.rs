//! Cold record liveness for unwind references after function collection.
use bald_eh_frame_read::{Entry, Format, records_in};
use bald_input_types::ObjectFile;
use bald_reloc_records::Relocations;
use rustc_hash::FxHashSet;
use std::ops::Range;

/// Definitely dead FDEs and CIEs used by no surviving FDE. The predicate
/// receives the pc_begin relocation's symbol index. Unknown function targets
/// stay live; malformed framing or ownership makes the whole view conservative.
/// Call only when collection actually discarded input sections.
pub fn dead_ranges(
    object: &ObjectFile<'_>,
    section: usize,
    relas: &Relocations<'_>,
    discarded: impl Fn(usize) -> bool,
) -> Vec<Range<u64>> {
    target_ranges(object, section, relas, true, discarded)
}

/// LLD retains CIEs even when all their FDEs were discarded.
pub fn dead_fde_ranges(
    object: &ObjectFile<'_>,
    section: usize,
    relas: &Relocations<'_>,
    discarded: impl Fn(usize) -> bool,
) -> Vec<Range<u64>> {
    let mut dead = dead_ranges(object, section, relas, discarded);
    if let Ok(bytes) = object.section_bytes(section) {
        dead.retain(|range| {
            records_in(
                &bytes[range.start as usize..range.end as usize],
                object.big_endian,
            )
            .next()
            .is_some_and(|entry| matches!(entry, Ok(Entry::Record(record)) if record.is_fde()))
        });
    }
    dead
}

/// Diagnostic pruning is justified by current collection, not a neutral pointer alone.
pub fn collected_ranges(
    object: &ObjectFile<'_>,
    section: usize,
    relas: &Relocations<'_>,
    discarded: impl Fn(usize) -> bool,
) -> Vec<Range<u64>> {
    target_ranges(object, section, relas, false, discarded)
}

fn target_ranges(
    object: &ObjectFile<'_>,
    section: usize,
    relas: &Relocations<'_>,
    neutral: bool,
    discarded: impl Fn(usize) -> bool,
) -> Vec<Range<u64>> {
    let Ok(bytes) = object.section_bytes(section) else {
        return Vec::new();
    };
    ranges(bytes, object.big_endian, relas, |symbol, none| {
        object
            .symbols
            .get(symbol)
            .is_some_and(|sym| (neutral && none && sym.is_undef()) || discarded(symbol))
    })
}

fn ranges(
    bytes: &[u8],
    big: bool,
    relas: &Relocations<'_>,
    discarded: impl Fn(usize, bool) -> bool,
) -> Vec<Range<u64>> {
    let mut records = Vec::new();
    let mut cies = FxHashSet::default();
    let mut used = FxHashSet::default();
    let mut dead = Vec::new();
    let mut sorted;
    let relas = if relas.is_sorted_by_key(|row| row.r_offset) {
        *relas
    } else {
        sorted = relas.to_vec();
        sorted.sort_by_key(|row| row.r_offset);
        Relocations::Full(&sorted)
    };
    for entry in records_in(bytes, big) {
        let Ok(entry) = entry else { return Vec::new() };
        let Entry::Record(record) = entry else { break };
        if record.format() != Format::Dwarf32 {
            return Vec::new();
        }
        records.push(record);
        if record.is_cie() {
            cies.insert(record.offset());
            continue;
        }
        let Some(owner) = record.id_offset().checked_sub(record.id() as usize) else {
            return Vec::new();
        };
        if !cies.contains(&owner) || record.body().len() < 4 {
            return Vec::new();
        }
        let field = (record.id_offset() + 4) as u64;
        let at = relas.partition_point(|row| row.r_offset < field);
        let found = relas.get(at).filter(|row| row.r_offset == field);
        if found.is_some_and(|row| discarded(row.sym() as usize, row.rtype() == 0)) {
            dead.push(record.offset() as u64..record.end() as u64);
        } else {
            used.insert(owner);
        }
    }
    if dead.is_empty() {
        return dead;
    }
    for record in records {
        if record.is_cie() && !used.contains(&record.offset()) {
            dead.push(record.offset() as u64..record.end() as u64);
        }
    }
    dead.sort_unstable_by_key(|range| range.start);
    dead
}

/// Whether every framed record was proven dead. A partially live input
/// section retains GNU's undefined-reference diagnostics even for dead CIEs.
pub fn all_records_dead(bytes: &[u8], dead: &[Range<u64>]) -> bool {
    let mut end = 0;
    for range in dead {
        if range.start != end {
            return false;
        }
        end = range.end;
    }
    !dead.is_empty()
        && usize::try_from(end)
            .ok()
            .and_then(|end| bytes.get(end..))
            .is_some_and(|tail| tail.iter().all(|&b| b == 0))
}

#[cfg(test)]
mod tests {
    use super::{all_records_dead, ranges};
    use bald_elf_abi::Rela;
    use bald_reloc_records::Relocations;

    fn frames() -> (Vec<u8>, Vec<Rela>) {
        let mut bytes = Vec::new();
        let mut relas = Vec::new();
        for (cie, function) in [(0, 1), (24, 2)] {
            bytes.extend_from_slice(&4u32.to_le_bytes());
            bytes.extend_from_slice(&0u32.to_le_bytes());
            let at = bytes.len();
            bytes.extend_from_slice(&12u32.to_le_bytes());
            bytes.extend_from_slice(&((at + 4 - cie) as u32).to_le_bytes());
            bytes.extend_from_slice(&[0; 8]);
            relas.push(Rela {
                r_offset: (at + 8) as u64,
                r_info: function << 32 | 2,
                r_addend: 0,
            });
        }
        (bytes, relas)
    }

    #[test]
    fn dead_cie_ranges_and_unknown_targets_remain_conservative() {
        let (bytes, relas) = frames();
        let view = Relocations::Full(&relas);
        assert_eq!(
            ranges(&bytes, false, &view, |sym, _| sym == 1),
            vec![0..8, 8..24]
        );
        assert!(ranges(&bytes, false, &view, |_, _| false).is_empty());
        let mut malformed = bytes.clone();
        malformed[28..32].copy_from_slice(&999u32.to_le_bytes());
        assert!(ranges(&malformed, false, &view, |_, _| true).is_empty());
        assert!(ranges(&bytes[..bytes.len() - 1], false, &view, |_, _| true).is_empty());
    }

    #[test]
    fn shared_cie_is_live_and_unsorted_relocations_work() {
        let (mut bytes, mut relas) = frames();
        bytes[36..40].copy_from_slice(&36u32.to_le_bytes());
        relas.reverse();
        assert_eq!(
            ranges(&bytes, false, &Relocations::Full(&relas), |sym, _| sym == 1),
            vec![8..24, 24..32]
        );
    }

    #[test]
    fn cie_only_view_is_not_suppressed_without_a_dropped_fde() {
        let (bytes, _) = frames();
        let bytes = &bytes[..8];
        let dead = ranges(bytes, false, &Relocations::default(), |_, _| true);
        assert!(dead.is_empty());
        assert!(!all_records_dead(bytes, &dead));
    }

    #[test]
    fn whole_view_suppression_requires_every_record_dead() {
        let (mut bytes, relas) = frames();
        let view = Relocations::Full(&relas);
        let dead = ranges(&bytes, false, &view, |_, _| true);
        assert!(all_records_dead(&bytes, &dead));
        bytes.extend_from_slice(&[0; 4]);
        assert!(all_records_dead(&bytes, &dead));
        assert!(!all_records_dead(
            &bytes,
            &ranges(&bytes, false, &view, |sym, _| sym == 1)
        ));
        bytes.push(1);
        assert!(!all_records_dead(&bytes, &dead));
    }
}
