//! Reuse byte-identical ordinary fingerprints while refreshing output geometry.
use bald_binary_read::read_u32_le as u32_at;
use bald_input_cache_format::Loaded;
use bald_input_cache_notes::retained::RetainedNotes;
use bald_input_cache_state::Record;
use bald_input_cache_types::{SectionCopyRecord, SymbolSlot};
use bald_input_name::NoteTime;
use bald_input_types::{SymbolId, SymbolTableId};

pub struct Refresh<'a> {
    loaded: &'a Loaded<'a>,
    notes: RetainedNotes<'a>,
    symtab_off: u64,
}
impl<'a> Refresh<'a> {
    pub fn new(loaded: &'a Loaded<'a>, args: u64, symtab_off: u64) -> Option<Self> {
        if args == 0 || args != loaded.args_hash || loaded.incremental || loaded.size_relocations {
            return None;
        }
        Some(Self {
            loaded,
            notes: RetainedNotes::decode(loaded.notes, loaded.notes_off)?,
            symtab_off,
        })
    }
    /// `hash` must cover this run's complete raw source view. The caller still
    /// checks the initial identity after this and all other fingerprint reads.
    pub fn record(&self, r: &Record<'_>, hash: Option<u64>) -> Option<Vec<u8>> {
        if r.data.len() > 64 << 10
            || r.data.get(..6) != Some(b"\x7fELF\x02\x01")
            || u32_at(r.data, 16) != Some(0x003e_0001)
            || !r.opaque.is_empty()
            || !r.deletions.is_empty()
            || !r.dynsym_slots.is_empty()
            || !r.fde_slots.is_empty()
        {
            return None;
        }
        let hash = hash.filter(|&h| h != 0)?;
        let entry = self.loaded.index.get(r.path.as_bytes())?;
        if entry.size != r.size
            || self.notes.content_hash(
                r.path,
                entry.size,
                NoteTime {
                    mtime_ns: entry.mtime_ns,
                    stamp: entry.stamp,
                },
            ) != Some(hash)
            || !entry.patch_intact()
        {
            return None;
        }
        geometry(entry.patch, &r.jobs, &r.sym_slots, self.symtab_off)
    }
}

fn geometry(
    bytes: &[u8],
    jobs: &[SectionCopyRecord],
    slots: &[SymbolSlot<SymbolTableId>],
    symtab_off: u64,
) -> Option<Vec<u8>> {
    let old = bald_input_cache_fingerprint::geometry::Ordinary::decode(bytes)?;
    if old.jobs.len() != jobs.len() || old.slots.len() != slots.len() {
        return None;
    }
    let mut result = bytes.to_vec();
    result
        .get_mut(36..44)?
        .copy_from_slice(&symtab_off.to_le_bytes());
    for (i, row) in old.slots.iter().enumerate() {
        let input = SymbolId::from_u32(u32_at(row, 0)?);
        if old.slots[..i]
            .iter()
            .any(|r| u32_at(r, 0) == Some(input.get()))
        {
            return None;
        }
        let new = slots.iter().find(|s| s.input == input)?;
        let at = old.slots_offset + i * 8 + 4;
        result
            .get_mut(at..at + 4)?
            .copy_from_slice(&new.output.get().to_le_bytes());
    }
    let mut seen = [false; 64];
    for (i, row) in old.jobs.iter().enumerate() {
        let section = bald_input_types::SectionId::from_u32(u32_at(row, 0)?);
        let size = u32_at(row, 4)?;
        let prior = seen.get_mut(section.index())?;
        if *prior || old.section_size(section.get())? != size {
            return None;
        }
        *prior = true;
        let new = jobs
            .iter()
            .find(|j| j.section == section && j.size == u64::from(size))?;
        let at = old.jobs_offset + i * 16 + 8;
        result
            .get_mut(at..at + 8)?
            .copy_from_slice(&new.output_offset.to_le_bytes());
    }
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::geometry;
    use bald_input_cache_fingerprint::decode_patch_blob;
    use bald_input_cache_types::{SectionCopyRecord, SymbolSlot};
    use bald_input_types::{SectionId, SymbolId, SymbolTableId};
    #[test]
    fn refreshes_only_placements_and_refuses_changed_or_duplicate_geometry() {
        let mut bytes = vec![0u8; 136];
        for (at, value) in [
            (0, 2u32),
            (4, 1),
            (28, 0),
            (32, 1),
            (64, u32::MAX),
            (104, 8),
            (112, 1),
            (116, 3),
            (120, 1),
            (124, 8),
        ] {
            bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        bytes[24] = 2; // required empty/NOLOAD placement proof
        bytes[25] = 2; // x86-64, ordinary, no dynsym
        bytes[26..28].copy_from_slice(&u16::MAX.to_le_bytes());
        bytes[96..98].copy_from_slice(&[16, 8]);
        bytes[36..44].copy_from_slice(&100u64.to_le_bytes());
        bytes[128..136].copy_from_slice(&200u64.to_le_bytes());
        let section = SectionId::from_u32(1);
        let input = SymbolId::from_u32(1);
        let jobs = [SectionCopyRecord::new(section, 400, 8)];
        let slots = [SymbolSlot::new(input, SymbolTableId::from_u32(5))];
        let fresh = geometry(&bytes, &jobs, &slots, 300).unwrap();
        let decoded = decode_patch_blob(&fresh).unwrap();
        assert_eq!(decoded.out_symtab_off, 300);
        assert_eq!(decoded.jobs[&section], (400, 8));
        assert_eq!(decoded.sym_slots[&input].get(), 5);
        for i in 0..bytes.len() {
            if !(36..44).contains(&i) && !(116..120).contains(&i) && !(128..136).contains(&i) {
                assert_eq!(bytes[i], fresh[i]);
            }
        }
        assert!(
            geometry(
                &bytes,
                &[SectionCopyRecord::new(section, 400, 16)],
                &slots,
                300
            )
            .is_none()
        );
        assert!(
            geometry(
                &bytes,
                &jobs,
                &[SymbolSlot::new(
                    SymbolId::from_u32(0),
                    SymbolTableId::from_u32(5)
                )],
                300
            )
            .is_none()
        );
        assert!(geometry(&bytes, &[jobs[0], jobs[0]], &slots, 300).is_none());
        for at in [24, 25, 44, 64, 68, 96, 97] {
            let mut invalid = bytes.clone();
            invalid[at] ^= 64;
            assert!(
                geometry(&invalid, &jobs, &slots, 300).is_none(),
                "byte {at}"
            );
        }
        for end in 0..bytes.len() {
            assert!(geometry(&bytes[..end], &jobs, &slots, 300).is_none());
        }
    }
}

#[cfg(test)]
mod hashed_geometry_tests {
    use super::geometry;
    use bald_input_cache_fingerprint::decode_patch_blob;
    use bald_input_cache_types::patch_header::{PATCH_BLOB_HEADER_LEN, PatchBlobHeader};
    use bald_input_cache_types::{SectionCopyRecord, SymbolSlot};
    use bald_input_types::{SectionId, SymbolId, SymbolTableId};
    #[test]
    fn borrowed_refresh_preserves_section_and_relocation_hash_tables() {
        // Two sections: aggregate metadata and one hashed, relocated body.
        let h = PatchBlobHeader {
            section_count: 2,
            job_count: 1,
            shdr_hash: 1,
            strtab_hash: 2,
            incremental: false,
            has_window_proofs: false,
            has_dynsym: false,
            arch: bald_elf_types::Arch::X86_64,
            symtab_idx: None,
            symbol_size_count: 0,
            symtab_slot_count: 1,
            out_symtab_off: 100,
            dynsym_slot_count: 0,
            masked_symtab_hash: 3,
            eh_struct_hash: 0,
            eh_shndx: None,
            fde_count: 0,
            out_dynsym_off: 0,
            aggregate_hash: 4,
            branch_hash: 5,
        };
        let mut bytes = h.encode().to_vec();
        assert_eq!(bytes.len(), PATCH_BLOB_HEADER_LEN);
        bytes.extend_from_slice(&[32, 5, 0, 0, 0, 0, 0, 0]);
        bytes.extend_from_slice(&8u64.to_le_bytes()); // compact size plus padding
        bytes.extend_from_slice(&17u64.to_le_bytes()); // section hash
        bytes.extend_from_slice(&29u64.to_le_bytes()); // relocation-window hash
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&3u32.to_le_bytes());
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&8u32.to_le_bytes());
        bytes.extend_from_slice(&200u64.to_le_bytes());
        let jobs = [SectionCopyRecord::new(SectionId::from_u32(1), 400, 8)];
        let slots = [SymbolSlot::new(
            SymbolId::from_u32(1),
            SymbolTableId::from_u32(7),
        )];
        let fresh = geometry(&bytes, &jobs, &slots, 300).unwrap();
        let old = decode_patch_blob(&bytes).unwrap();
        let new = decode_patch_blob(&fresh).unwrap();
        assert_eq!(old.sechash, new.sechash);
        assert_eq!(old.winhash, new.winhash);
        assert_eq!(new.sechash[1], 17);
        assert_eq!(new.winhash[1], 29);
        assert_eq!(new.jobs[&jobs[0].section], (400, 8));
        assert_eq!(new.sym_slots[&slots[0].input].get(), 7);
    }
}
