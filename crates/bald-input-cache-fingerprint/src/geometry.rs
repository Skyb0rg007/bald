//! Bounded borrowed geometry for refreshing byte-identical ordinary inputs.
use super::CHECK_BITS;
use bald_binary_read::read_u32_le;
use bald_elf_types::Arch;
use bald_input_cache_types::patch_header::{PATCH_BLOB_HEADER_LEN, PatchBlobHeader};

pub struct Ordinary<'a> {
    pub slots_offset: usize,
    pub jobs_offset: usize,
    pub slots: &'a [[u8; 8]],
    pub jobs: &'a [[u8; 16]],
    flags: &'a [u8],
    sizes: &'a [u8],
}
impl<'a> Ordinary<'a> {
    pub fn decode(bytes: &'a [u8]) -> Option<Self> {
        let h = PatchBlobHeader::decode(bytes)?;
        let (bytes, _) = super::legacy_payload(bytes, h.section_count)?;
        if h.arch != Arch::X86_64
            || h.incremental
            || h.has_dynsym
            || h.eh_shndx.is_some()
            || h.fde_count != 0
            || h.dynsym_slot_count != 0
            || h.symbol_size_count != 0
            || h.section_count > 64
            || h.job_count > 64
            || h.symtab_slot_count > 64
        {
            return None;
        }
        let flags = bytes.get(PATCH_BLOB_HEADER_LEN..PATCH_BLOB_HEADER_LEN + h.section_count)?;
        if flags
            .iter()
            .any(|f| f & !63 != 0 || !matches!(f & CHECK_BITS, 0 | 8 | 16 | 32))
        {
            return None;
        }
        let sized = flags
            .iter()
            .filter(|&&f| matches!(f & CHECK_BITS, 0 | 8))
            .count();
        let hashed = flags.iter().filter(|&&f| f & CHECK_BITS == 0).count();
        let windows = flags.iter().filter(|&&f| f & 4 != 0).count();
        let mut at = (PATCH_BLOB_HEADER_LEN + h.section_count).checked_next_multiple_of(8)?;
        let sizes = bytes.get(at..at.checked_add(sized * 4)?)?;
        at = at.checked_add(sized * 4)?.checked_next_multiple_of(8)?;
        at = at.checked_add((hashed + windows) * 8)?;
        let slots_offset = at;
        let slots = rows::<8>(bytes, &mut at, h.symtab_slot_count)?;
        let jobs_offset = at;
        let jobs = rows::<16>(bytes, &mut at, h.job_count)?;
        (at == bytes.len()).then_some(Self {
            slots_offset,
            jobs_offset,
            slots,
            jobs,
            flags,
            sizes,
        })
    }
    pub fn section_size(&self, section: u32) -> Option<u32> {
        let i = section as usize;
        if !matches!(*self.flags.get(i)? & CHECK_BITS, 0 | 8) {
            return None;
        }
        let slot = self.flags[..i]
            .iter()
            .filter(|&&f| matches!(f & CHECK_BITS, 0 | 8))
            .count();
        read_u32_le(self.sizes, slot * 4)
    }
}
fn rows<'a, const N: usize>(
    bytes: &'a [u8],
    at: &mut usize,
    count: usize,
) -> Option<&'a [[u8; N]]> {
    let end = at.checked_add(count.checked_mul(N)?)?;
    let data = bytes.get(*at..end)?.as_chunks::<N>().0;
    *at = end;
    Some(data)
}
