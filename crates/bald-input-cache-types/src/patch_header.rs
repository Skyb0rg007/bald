//! Shared header for owned and borrowed ELF patch-blob readers.
use bald_elf_types::Arch;
use bald_input_types::SectionId;
/// Patch blob: header, section flags, sizes and hashes, incremental relocation
/// snapshots, symbol/FDE placements, copy jobs and RISC-V deletions. All tables
/// are 8-aligned; sizes are mutable and track the last committed input bodies.
pub const PATCH_BLOB_HEADER_LEN: usize = 112;
/// Optional immutable window-proof suffix, after all legacy tables/snapshots.
pub const PATCH_WINDOW_PROOFS: u8 = 4;
pub const PATCH_MODE_OFFSET: usize = 24;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PatchBlobHeader {
    pub section_count: usize,
    pub job_count: usize,
    pub shdr_hash: u64,
    pub strtab_hash: u64,
    pub incremental: bool,
    pub has_window_proofs: bool,
    pub has_dynsym: bool,
    pub arch: Arch,
    pub symtab_idx: Option<SectionId>,
    pub symbol_size_count: usize,
    pub symtab_slot_count: usize,
    pub out_symtab_off: u64,
    pub dynsym_slot_count: usize,
    pub masked_symtab_hash: u64,
    pub eh_struct_hash: u64,
    pub eh_shndx: Option<SectionId>,
    pub fde_count: usize,
    pub out_dynsym_off: u64,
    pub aggregate_hash: u64,
    pub branch_hash: u64,
    /// The object's thread-local sections' types, sizes and alignments.
    pub tls_shape: u64,
    /// A hash of the object's loaded note sections.
    pub notes: u64,
}

impl PatchBlobHeader {
    pub fn decode(blob: &[u8]) -> Option<Self> {
        let mut cursor = bald_binary_read::Cursor::new(blob.get(..PATCH_BLOB_HEADER_LEN)?);
        let section_count = cursor.read_u32_le()? as usize;
        let job_count = cursor.read_u32_le()? as usize;
        let shdr_hash = cursor.read_u64_le()?;
        let strtab_hash = cursor.read_u64_le()?;
        let mode = cursor.read_u8()?;
        // Bit 1 proves that empty and NOLOAD placements were recorded.
        if mode & 2 == 0 || mode & !(1 | 2 | PATCH_WINDOW_PROOFS) != 0 {
            return None;
        }
        let incremental = mode & 1 != 0;
        let has_window_proofs = mode & PATCH_WINDOW_PROOFS != 0;
        let flags = cursor.read_u8()?;
        let arch = match flags >> 1 {
            1 => Arch::X86_64,
            2 => Arch::Aarch64,
            3 => Arch::Riscv64,
            4 => Arch::X86,
            5 => Arch::Ppc64,
            6 => Arch::S390x,
            _ => return None,
        };
        let symtab_idx = match cursor.read_u16_le()? {
            u16::MAX => None,
            index => Some(SectionId::from_u32(index as u32)),
        };
        let symbol_size_count = cursor.read_u32_le()? as usize;
        let symtab_slot_count = cursor.read_u32_le()? as usize;
        let out_symtab_off = cursor.read_u64_le()?;
        let dynsym_slot_count = cursor.read_u32_le()? as usize;
        let masked_symtab_hash = cursor.read_u64_le()?;
        let eh_struct_hash = cursor.read_u64_le()?;
        let eh_shndx = match cursor.read_u32_le()? {
            u32::MAX => None,
            index => Some(SectionId::from_u32(index)),
        };
        let fde_count = cursor.read_u32_le()? as usize;
        let out_dynsym_off = cursor.read_u64_le()?;
        let aggregate_hash = cursor.read_u64_le()?;
        let branch_hash = cursor.read_u64_le()?;
        let tls_shape = cursor.read_u64_le()?;
        let notes = cursor.read_u64_le()?;
        cursor.is_done().then_some(Self {
            tls_shape,
            notes,
            section_count,
            job_count,
            shdr_hash,
            strtab_hash,
            incremental,
            has_window_proofs,
            has_dynsym: flags & 1 != 0,
            arch,
            symtab_idx,
            symbol_size_count,
            symtab_slot_count,
            out_symtab_off,
            dynsym_slot_count,
            masked_symtab_hash,
            eh_struct_hash,
            eh_shndx,
            fde_count,
            out_dynsym_off,
            aggregate_hash,
            branch_hash,
        })
    }

    #[expect(clippy::wildcard_enum_match_arm)]
    pub fn encode(self) -> [u8; PATCH_BLOB_HEADER_LEN] {
        let mut bytes = [0u8; PATCH_BLOB_HEADER_LEN];
        let mut offset = 0usize;
        macro_rules! put {
            ($value:expr) => {{
                let encoded = $value.to_le_bytes();
                let end = offset + encoded.len();
                bytes[offset..end].copy_from_slice(&encoded);
                offset = end;
            }};
        }
        put!(self.section_count as u32);
        put!(self.job_count as u32);
        put!(self.shdr_hash);
        put!(self.strtab_hash);
        bytes[offset] = self.incremental as u8 | 2 | if self.has_window_proofs { PATCH_WINDOW_PROOFS } else { 0 };
        offset += 1;
        let arch_tag = match self.arch {
            Arch::X86_64 => 1,
            Arch::Aarch64 => 2,
            Arch::Riscv64 => 3,
            Arch::X86 => 4,
            Arch::Ppc64 => 5,
            Arch::S390x => 6,
            _ => unreachable!("only supported ELF fingerprints are written"),
        };
        bytes[offset] = self.has_dynsym as u8 | arch_tag << 1;
        offset += 1;
        let symtab_idx = self.symtab_idx.and_then(|section| u16::try_from(section.get()).ok()).unwrap_or(u16::MAX);
        put!(symtab_idx);
        put!(self.symbol_size_count as u32);
        put!(self.symtab_slot_count as u32);
        put!(self.out_symtab_off);
        put!(self.dynsym_slot_count as u32);
        put!(self.masked_symtab_hash);
        put!(self.eh_struct_hash);
        put!(self.eh_shndx.map_or(u32::MAX, SectionId::get));
        put!(self.fde_count as u32);
        put!(self.out_dynsym_off);
        put!(self.aggregate_hash);
        put!(self.branch_hash);
        put!(self.tls_shape);
        put!(self.notes);
        debug_assert_eq!(offset, PATCH_BLOB_HEADER_LEN);
        bytes
    }
}
