//! Checked unwind records shared by ICF hashing, equality and reuse proofs.
use bald_eh_frame_read::{Entry, Format, records_in};
use bald_elf_abi::Rela;
use bald_icf_types::FdeRef;
use bald_input_types::{ObjectFile, SectionId};
use bald_reloc_records::Relocations;
use rustc_hash::FxHashMap;

/// A file's FDEs grouped by the section they describe, in record order.
/// Dense section offsets locate ranges without searching per candidate.
pub struct FdeIndex {
    offsets: Vec<u32>,
    fdes: Vec<FdeRef>,
    normalized: Vec<(SectionId, Vec<Rela>)>,
}
impl FdeIndex {
    fn new(
        section_count: usize,
        mut map: Vec<(u32, FdeRef)>,
        normalized: Vec<(SectionId, Vec<Rela>)>,
    ) -> Option<Self> {
        // Stable: each section keeps its original FDE record order.
        map.sort_by_key(|&(section, _)| section);
        let total = u32::try_from(map.len()).ok()?;
        let mut offsets = Vec::new();
        if !map.is_empty() {
            offsets.reserve_exact(section_count.checked_add(1)?);
            for (index, &(section, _)) in map.iter().enumerate() {
                let section = section as usize;
                if section >= section_count {
                    return None;
                }
                if offsets.len() <= section {
                    offsets.resize(section + 1, index as u32);
                }
            }
            offsets.resize(section_count + 1, total);
        }
        let fdes = map.into_iter().map(|(_, record)| record).collect();
        Some(Self {
            offsets,
            fdes,
            normalized,
        })
    }

    /// The same stable relocation order used when recording FDE/CIE ranges.
    /// Already sorted sections keep their original borrowed representation.
    #[inline]
    pub fn relocations<'a>(
        &'a self,
        object: &ObjectFile<'a>,
        section: SectionId,
    ) -> Option<Relocations<'a>> {
        match self.normalized.iter().find(|(index, _)| *index == section) {
            Some((_, records)) => Some(Relocations::Full(records)),
            None => object.relas_for(section.index()).ok().copied(),
        }
    }

    #[inline]
    pub fn get(&self, section: SectionId) -> &[FdeRef] {
        self.records(&self.span(section))
    }
    /// Record range for a section, retaining the table's stable FDE order.
    #[inline]
    pub fn span(&self, section: SectionId) -> std::ops::Range<u32> {
        match self
            .offsets
            .get(section.index()..)
            .and_then(|tail| tail.get(..2))
        {
            Some(pair) => pair[0]..pair[1],
            None => {
                let end = self.fdes.len() as u32;
                end..end
            }
        }
    }
    /// Resolve a range obtained from this index.
    #[inline]
    pub fn records(&self, span: &std::ops::Range<u32>) -> &[FdeRef] {
        &self.fdes[span.start as usize..span.end as usize]
    }
}

/// Per-section FDE attribution for one file: each FDE's pc_begin relocation
/// resolved to its target section. None when .eh_frame does not parse
/// cleanly — an FDE we cannot attribute could belong to any section, so the
/// whole file is then ineligible.
pub fn fde_index(
    obj: &ObjectFile,
    eh_frames: &[SectionId],
    candidate_count: usize,
    keep: impl Fn(SectionId) -> bool,
) -> Option<FdeIndex> {
    let mut map: Vec<(u32, FdeRef)> = Vec::new();
    let mut normalized = Vec::new();
    for &section in eh_frames {
        let ei = section.index();
        let bytes = obj.section_bytes(ei).ok()?;
        let relas = obj.relas_for(ei).ok()?;
        let mut owned = None;
        let relas = if relas.is_sorted_by_key(|row| row.r_offset) {
            *relas
        } else {
            let mut records = relas.to_vec();
            // Equal offsets may describe a sequence of relocation operations.
            records.sort_by_key(|record| record.r_offset);
            owned = Some(records);
            Relocations::Full(owned.as_ref()?)
        };
        u32::try_from(relas.len()).ok()?;
        // off -> (len, relocation range)
        let mut cies: FxHashMap<u32, (u32, (u32, u32))> = FxHashMap::default();
        // Records come in offset order, so in a sorted table each one's
        // relocations start where the previous record's search stopped.
        let mut cursor = 0usize;
        let mut range = |offset: u32, len: u32| {
            let (start, end) = (u64::from(offset), u64::from(offset) + u64::from(len));
            while relas.get(cursor).is_some_and(|rela| rela.r_offset < start) {
                cursor += 1;
            }
            let first = cursor;
            while relas.get(cursor).is_some_and(|rela| rela.r_offset < end) {
                cursor += 1;
            }
            (first as u32, (cursor - first) as u32)
        };
        for entry in records_in(bytes, obj.big_endian) {
            let record = match entry.ok()? {
                Entry::Terminator { .. } => break,
                Entry::Record(record) => record,
            };
            if record.format() != Format::Dwarf32 {
                return None; // 64-bit DWARF records: out of scope
            }
            let pos = record.offset();
            let pos_u32 = u32::try_from(pos).ok()?;
            let record_len = u32::try_from(record.total_len()).ok()?;
            if record.is_cie() {
                cies.insert(pos_u32, (record_len, range(pos_u32, record_len)));
            } else {
                let cie_off = u32::try_from(record.id_offset())
                    .ok()?
                    .checked_sub(record.id().try_into().ok()?)?;
                let (cie_len, cie_relas) = *cies.get(&cie_off)?;
                let fde_relas = range(pos_u32, record_len);
                // pc_begin follows the record's CIE-pointer field.
                let want = (record.id_offset() + 4) as u64;
                let (first, count) = fde_relas;
                let r = relas
                    .slice(first as usize..(first + count) as usize)
                    .iter()
                    .find(|r| r.r_offset == want)?;
                let si = r.sym() as usize;
                if si >= obj.symbols.len() {
                    return None;
                }
                let target = obj.sym_real_section(si)?;
                // Validate every record above, including non-candidates: an
                // unattributable FDE still makes the whole file ineligible.
                if !keep(target) {
                    continue;
                }
                if map.is_empty() {
                    map.reserve(candidate_count.min(4096));
                }
                map.push((
                    target.index() as u32,
                    FdeRef {
                        eh_shndx: SectionId::from_usize_unchecked(ei),
                        off: pos_u32,
                        len: record_len,
                        cie_off,
                        cie_len,
                        relocations_sorted: true,
                        fde_relas,
                        cie_relas,
                    },
                ));
            }
        }
        if let Some(records) = owned {
            normalized.push((section, records));
        }
    }
    FdeIndex::new(obj.sections.len(), map, normalized)
}

#[cfg(test)]
mod tests;
