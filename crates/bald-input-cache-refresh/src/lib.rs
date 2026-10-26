//! Reuse byte-identical ordinary fingerprints while refreshing output geometry.
use bald_binary_read::{read_u32_le as u32_at, read_u64_le as u64_at};
use bald_elf_types::Arch;
use bald_input_cache_fingerprint::decode_patch_blob;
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
    let old = decode_patch_blob(bytes)?;
    if old.arch != Arch::X86_64
        || old.incremental
        || old.has_dynsym
        || old.eh_shndx.is_some()
        || !old.fdes.is_empty()
        || !old.deletions.is_empty()
        || old.flags.iter().any(|f| f & 64 != 0)
        || old.jobs.len() != jobs.len()
        || old.sym_slots.len() != slots.len()
        || u32_at(bytes, 4)? as usize != jobs.len()
        || u32_at(bytes, 32)? as usize != slots.len()
        || u32_at(bytes, 44)? != 0
        || u32_at(bytes, 68)? != 0
        || u64_at(bytes, 36)? != old.out_symtab_off
    {
        return None;
    }
    let mut at = old.symbol_slots_offset();
    let mut result = bytes.to_vec();
    result
        .get_mut(36..44)?
        .copy_from_slice(&symtab_off.to_le_bytes());
    let mut seen = std::collections::BTreeSet::new();
    for _ in slots {
        let input = SymbolId::from_u32(u32_at(bytes, at)?);
        if !seen.insert(input.get()) || old.sym_slots.get(&input)?.get() != u32_at(bytes, at + 4)? {
            return None;
        }
        let new = slots.iter().find(|s| s.input == input)?;
        result
            .get_mut(at + 4..at + 8)?
            .copy_from_slice(&new.output.get().to_le_bytes());
        at = at.checked_add(8)?;
    }
    seen.clear();
    for _ in jobs {
        let section = bald_input_types::SectionId::from_u32(u32_at(bytes, at)?);
        let size = u32_at(bytes, at + 4)? as u64;
        let offset = u64_at(bytes, at + 8)?;
        if !seen.insert(section.get()) || old.jobs.get(&section)? != &(offset, size) {
            return None;
        }
        if old.sizes.get(section.index()).copied().map(u64::from) != Some(size) {
            return None;
        }
        let new = jobs
            .iter()
            .find(|j| j.section == section && j.size == size)?;
        result
            .get_mut(at + 8..at + 16)?
            .copy_from_slice(&new.output_offset.to_le_bytes());
        at = at.checked_add(16)?;
    }
    (at == bytes.len()).then_some(result)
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
