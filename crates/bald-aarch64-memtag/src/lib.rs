//! AArch64 MTE global descriptors. Ordinary objects skip metadata walks.
#![forbid(unsafe_code)]
pub mod relocations;
use anyhow::{Result, ensure};
use bald_input_types::{FileRef, SymbolValue};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::Placement;
use bald_layout_script_types::{OutSecs, ScriptWrite};
use bald_resolve_types::Resolution;

pub(crate) const STATIC: u32 = 0x7000_0007;
pub(crate) const DYNAMIC: u32 = 0x7000_0008;
pub(crate) const NAME: &[u8] = b".memtag.globals.dynamic";
#[derive(Clone)]
pub struct State {
    pub section: OutputSectionId,
    pub tags: relocations::Tags,
}

/// R_AARCH64_NONE entries are symbol membership records, not data writes.
pub fn symbol_bits(file: &bald_input_types::ObjectFile<'_>) -> Result<Vec<bool>> {
    let mut bits = vec![false; file.symbols.len()];
    for_each_symbol(file, |symbol| bits[symbol] = true)?;
    Ok(bits)
}
#[inline(always)]
pub fn for_each_symbol(file: &bald_input_types::ObjectFile<'_>, mut visit: impl FnMut(usize)) -> Result<()> {
    if file.name_flags.memtag() {
        for (index, section) in file.sections.iter().enumerate() {
            if section.sh_type == STATIC {
                let records = file.relas_for(index)?;
                match records {
                    bald_reloc_records::Relocations::Full(rows) => {
                        visit_memberships(rows.iter().copied(), file.symbols.len(), &mut visit)?;
                    }
                    bald_reloc_records::Relocations::Compact(rows) => {
                        visit_memberships(rows.iter().map(|row| row.decode()), file.symbols.len(), &mut visit)?;
                    }
                }
            }
        }
    }
    Ok(())
}

#[inline(always)]
fn visit_memberships(
    records: impl Iterator<Item = bald_elf_abi::Rela>,
    symbols: usize,
    mut visit: impl FnMut(usize),
) -> Result<()> {
    for relocation in records {
        let symbol = membership_symbol(relocation, symbols)?;
        visit(symbol);
    }
    Ok(())
}

#[inline(always)]
fn membership_symbol(relocation: bald_elf_abi::Rela, symbols: usize) -> Result<usize> {
    ensure!(relocation.rtype() == 0 && relocation.r_addend == 0, "invalid AArch64 memtag membership relocation");
    let symbol = relocation.sym() as usize;
    ensure!(symbol < symbols, "invalid AArch64 memtag symbol index");
    Ok(symbol)
}

/// Collect once, retaining only winning definitions in live allocated sections.
pub fn configure(
    files: &[FileRef<'_>],
    resolution: &Resolution<'_>,
    placements: &[&mut [Placement]],
    outsecs: &mut OutSecs,
) -> Result<Option<Box<State>>> {
    let tagged = relocations::Tags::filtered::<true>(files, resolution, true, placements)?;
    if tagged.is_empty() {
        return Ok(None);
    }
    let section = outsecs.get_sec(NAME, 2, DYNAMIC);
    let output = &mut outsecs.secs[section];
    // Two 64-bit ULEBs per symbol are a strict bound. Finalization shrinks
    // the section header and DT size; the reserved gap is ordinary padding.
    output.size = tagged.symbols().len() as u64 * 20;
    output.set_generated_alignment(1);
    Ok(Some(Box::new(State { section, tags: tagged })))
}

pub fn finish(
    state: &State,
    files: &[FileRef<'_>],
    values: &[&[SymbolValue]],
    outsecs: &mut [OutputSection],
    writes: &mut Vec<ScriptWrite>,
) -> Result<()> {
    let entries = state.tags.symbols().iter().map(|id| {
        let symbol = &files[id.file.index()].symbols[id.sym.index()];
        (values[id.file.index()][id.sym.index()].resolved_value(), symbol.st_size)
    });
    let bytes = encode_descriptors(entries, state.tags.symbols().len())?;
    ensure!(bytes.len() as u64 <= outsecs[state.section].size, "memtag descriptor reservation exceeded");
    outsecs[state.section].size = bytes.len() as u64;
    writes.push(ScriptWrite { out_sec: state.section, offset: 0, len: bytes.len() as u64, pattern: bytes });
    Ok(())
}
/// Metadata normally arrives in output order; stream it without an address
/// table. Reordered scripts and aliases retain sorted/deduplicated semantics.
fn encode_descriptors(entries: impl Iterator<Item = (u64, u64)> + Clone, count: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(count.saturating_mul(2));
    let mut last = 0;
    let mut previous_size = u64::MAX;
    for (address, size) in entries.clone() {
        if address < last {
            let mut sorted: Vec<_> = entries.collect();
            sorted.sort_unstable();
            sorted.dedup();
            bytes.clear();
            last = 0;
            for (address, size) in sorted {
                encode_descriptor(address, size, &mut last, &mut bytes)?;
            }
            return Ok(bytes);
        }
        // A contiguous equal-size run inherits the previous validated geometry.
        // Small sizes have exactly one descriptor byte when the gap is zero.
        if address == last && size == previous_size && size < 128 {
            last = address.checked_add(size).ok_or_else(|| anyhow::anyhow!("tagged global range overflows"))?;
            bytes.push((size / 16) as u8);
        } else {
            encode_descriptor(address, size, &mut last, &mut bytes)?;
            previous_size = size;
        }
    }
    Ok(bytes)
}
#[inline(always)]
fn encode_descriptor(address: u64, size: u64, last: &mut u64, bytes: &mut Vec<u8>) -> Result<()> {
    ensure!(
        address > 16 && address.is_multiple_of(16),
        "tagged global address must be outside headers and 16-byte aligned"
    );
    ensure!(size != 0 && size.is_multiple_of(16), "tagged global size must be positive and 16-byte aligned");
    ensure!(address >= *last, "overlapping tagged globals");
    let step = ((address - *last) / 16) << 3;
    let granules = size / 16;
    if granules < 8 {
        uleb(step | granules, bytes);
    } else {
        uleb(step, bytes);
        uleb(granules - 1, bytes);
    }
    *last = address.checked_add(size).ok_or_else(|| anyhow::anyhow!("tagged global range overflows"))?;
    Ok(())
}
#[inline(always)]
fn uleb(mut value: u64, bytes: &mut Vec<u8>) {
    while value >= 128 {
        bytes.push((value as u8) | 128);
        value >>= 7;
    }
    bytes.push(value as u8);
}

#[cfg(test)]
mod tests {
    use super::encode_descriptors;
    #[test]
    fn ordered_reordered_and_alias_descriptors_keep_the_same_abi_bytes() {
        let expected = [0x81, 0x10, 7, 0, 7];
        let ordered = [(0x1000, 16), (0x1010, 112), (0x1080, 128)];
        assert_eq!(encode_descriptors(ordered.into_iter(), 3).unwrap(), expected);
        assert_eq!(encode_descriptors(ordered.into_iter().rev(), 3).unwrap(), expected);
        let aliased = [(0x1000, 16), (0x1080, 128), (0x1010, 112), (0x1000, 16)];
        assert_eq!(encode_descriptors(aliased.into_iter(), 4).unwrap(), expected);
    }
    #[test]
    fn equal_size_runs_break_cleanly_and_match_independent_abi_bytes() {
        // 64-byte globals encode size/granule=4. A 16-byte gap encodes
        // (gap/granule)<<3 | 4 = 12. A 128-byte global uses [0,7].
        let records =
            [(0x1000, 64), (0x1040, 64), (0x1080, 64), (0x10d0, 64), (0x1110, 128), (0x1190, 64), (0x11d0, 64)];
        let expected = [0x84, 0x10, 4, 4, 12, 0, 7, 4, 4];
        assert_eq!(encode_descriptors(records.into_iter(), records.len()).unwrap(), expected);
        // Reordered input and aliases take the sorting fallback; bytes match
        // the independently specified stream including the contiguous run.
        let mut reordered = records.to_vec();
        reordered.reverse();
        reordered.push(records[1]);
        assert_eq!(encode_descriptors(reordered.into_iter(), 8).unwrap(), expected);
    }
    #[test]
    fn short_run_validation_rejects_initial_zero_overlap_and_overflow() {
        for records in [
            vec![(0, 0)],
            vec![(0x1000, 64), (0x1020, 64)],
            vec![(0x1000, 64), (0x1040, 0)],
            vec![(0x1000, 64), (0x1040, 63)],
            vec![(!15u64 - 16, 16), (!15u64, 16)],
        ] {
            assert!(encode_descriptors(records.iter().copied(), records.len()).is_err());
        }
    }
    #[test]
    fn reordered_overlap_and_invalid_ranges_still_report_errors() {
        let overlap = [(0x2000, 16), (0x1010, 16), (0x1000, 32)];
        assert!(
            encode_descriptors(overlap.into_iter(), 3).unwrap_err().to_string().contains("overlapping tagged globals")
        );
        for (address, size) in [(0x1000, 0), (0x1001, 16), (!15u64, 32)] {
            assert!(encode_descriptors([(address, size)].into_iter(), 1).is_err());
        }
    }
}
