use bald_elf_types::Arch;

use bald_binary_read::{read_u32_le as rd_u32, read_u64_le as rd_u64};
use bald_input_cache_types::{FdeOutputSlot, SectionCopyRecord, SectionDeletion, SymbolSlot};
use bald_input_types::{DynamicSymbolId, SectionId, SymbolId, SymbolTableId};
use rustc_hash::FxHashMap;

use bald_input_fingerprint::{Fingerprint, SectionCheck};

/// Patch blob: the header (`PatchBlobHeader`, ending with the aggregate hash
/// of the `Aggregate` sections), then flags u8[nsec] (bit0 eligible, bit1
/// pad, bit2 relocated, bits 3-5 the `SectionCheck`: output, ignored,
/// aggregate) pad8, sizes u32 for each hashed or output-checked section pad8,
/// sechash u64 for each hashed section, winhash u64 for each relocated
/// section (absent values read as zero), then under --incremental only
/// rela_off u32[nsec] pad8 (blob-relative, 0 = no snapshot) and rela_len
/// u32[nsec] pad8, symbol sizes u32[nsyms] pad8, symtab and dynsym slots (u32
/// input, u32 output), FDEs (u32 in_off, u32 len, u64 out_off), jobs (u32
/// shndx, u32 size, u64 out_off), for riscv64 only the relaxation deletions
/// (u32 count pad8, then u32 shndx, u32 start, u32 len each, pad8), then
/// 8-aligned rela snapshots. Snapshots
/// are recorded only for eligible sections under --incremental: the
/// size-drift patcher needs the OLD relocation records (offsets, infos,
/// addends) to transplant values, and the old object is gone by then.
const PATCH_BLOB_HEADER_LEN: usize = 88;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PatchBlobHeader {
    section_count: usize,
    job_count: usize,
    shdr_hash: u64,
    strtab_hash: u64,
    incremental: bool,
    has_dynsym: bool,
    arch: Arch,
    symtab_idx: Option<SectionId>,
    symbol_size_count: usize,
    symtab_slot_count: usize,
    out_symtab_off: u64,
    dynsym_slot_count: usize,
    masked_symtab_hash: u64,
    eh_struct_hash: u64,
    eh_shndx: Option<SectionId>,
    fde_count: usize,
    out_dynsym_off: u64,
    aggregate_hash: u64,
}

impl PatchBlobHeader {
    fn decode(blob: &[u8]) -> Option<Self> {
        let mut cursor = bald_binary_read::Cursor::new(blob.get(..PATCH_BLOB_HEADER_LEN)?);
        let section_count = cursor.read_u32_le()? as usize;
        let job_count = cursor.read_u32_le()? as usize;
        let shdr_hash = cursor.read_u64_le()?;
        let strtab_hash = cursor.read_u64_le()?;
        let incremental = cursor.read_u8()? != 0;
        let flags = cursor.read_u8()?;
        let arch = match flags >> 1 {
            1 => Arch::X86_64,
            2 => Arch::Aarch64,
            3 => Arch::Riscv64,
            4 => Arch::X86,
            5 => Arch::Ppc64,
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
        cursor.is_done().then_some(Self {
            section_count,
            job_count,
            shdr_hash,
            strtab_hash,
            incremental,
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
        })
    }

    fn encode(self) -> [u8; PATCH_BLOB_HEADER_LEN] {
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
        bytes[offset] = self.incremental as u8;
        offset += 1;
        let arch_tag = match self.arch {
            Arch::X86_64 => 1,
            Arch::Aarch64 => 2,
            Arch::Riscv64 => 3,
            Arch::X86 => 4,
            Arch::Ppc64 => 5,
            _ => unreachable!("only supported ELF fingerprints are written"),
        };
        bytes[offset] = self.has_dynsym as u8 | arch_tag << 1;
        offset += 1;
        let symtab_idx = self
            .symtab_idx
            .and_then(|section| u16::try_from(section.get()).ok())
            .unwrap_or(u16::MAX);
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
        debug_assert_eq!(offset, PATCH_BLOB_HEADER_LEN);
        bytes
    }
}

#[derive(Clone, Copy)]
pub struct PatchBlobInputs<'a> {
    pub fingerprint: &'a Fingerprint,
    pub jobs: &'a [SectionCopyRecord],
    /// Relaxation deletions in the jobs' sections, sorted per section.
    pub deletions: &'a [SectionDeletion],
    pub symtab_slots: &'a [SymbolSlot<SymbolTableId>],
    pub dynsym_slots: &'a [SymbolSlot<DynamicSymbolId>],
    pub fde_slots: &'a [FdeOutputSlot],
    pub incremental: bool,
    pub data: &'a [u8],
    pub has_dynsym: bool,
    pub symtab_off: u64,
    pub dynsym_off: u64,
}

#[derive(Clone, Copy)]
struct PatchBlobLayout {
    flags: usize,
    sizes: usize,
    section_hashes: usize,
    window_hashes: usize,
    relocation_offsets: usize,
    relocation_lengths: usize,
    symbol_sizes: usize,
    symtab_slots: usize,
    dynsym_slots: usize,
    fdes: usize,
    jobs: usize,
    deletions: usize,
    snapshots: usize,
    encoded_len: usize,
}

/// A patch-blob writer coupled to the exact validated wire layout it sized.
/// The input slices, wire-width checks, snapshot bounds, and region offsets
/// cannot diverge between a separate sizing pass and emission.
#[derive(Clone, Copy)]
pub struct PatchBlobPlan<'a> {
    input: PatchBlobInputs<'a>,
    header: PatchBlobHeader,
    layout: PatchBlobLayout,
}

impl<'a> PatchBlobPlan<'a> {
    pub fn new(input: PatchBlobInputs<'a>) -> Option<Self> {
        let PatchBlobInputs {
            fingerprint: fp,
            jobs,
            deletions,
            symtab_slots,
            dynsym_slots,
            incremental,
            data,
            has_dynsym,
            symtab_off,
            dynsym_off,
            ..
        } = input;
        let nsec = fp.secs.len();
        let nsyms = if incremental { fp.sym_sizes.len() } else { 0 };
        let eh = fp.eh.as_ref().filter(|_| incremental);
        let nfdes = eh.map_or(0, |value| value.fdes.len());
        for count in [
            nsec,
            nsyms,
            symtab_slots.len(),
            dynsym_slots.len(),
            nfdes,
            jobs.len(),
        ] {
            u32::try_from(count).ok()?;
        }
        let relocated = fp.secs.iter().filter(|section| section.relocated).count();
        // Only riscv64 blobs carry deletions; elsewhere a section that lost
        // bytes keeps its smaller job size, which no patch accepts.
        let deletions = if fp.arch == Arch::Riscv64 {
            deletions
        } else {
            &[]
        };
        // No patch blob for other targets, so they always relink in full.
        // 32-bit ARM depends on that: its erratum stubs (the Cortex-A8 fix
        // is on by default for ARMv7-A) and CMSE veneers follow the code,
        // which a patch would rewrite without them.
        if !matches!(
            fp.arch,
            Arch::X86_64 | Arch::Aarch64 | Arch::Riscv64 | Arch::X86 | Arch::Ppc64
        ) || u32::try_from(deletions.len()).is_err()
            || jobs.iter().any(|job| u32::try_from(job.size).is_err())
            || fp
                .symtab_idx
                .is_some_and(|section| section.get() >= u32::from(u16::MAX))
            || fp
                .secs
                .iter()
                .any(|section| u32::try_from(section.body.len).is_err())
        {
            return None;
        }

        let mut snapshot_len = 0usize;
        if incremental {
            for rela in fp
                .secs
                .iter()
                .filter(|section| section.eligible)
                .filter_map(|section| section.rela.as_ref())
            {
                let len = rela.bytes(data)?.len();
                u32::try_from(len).ok()?;
                snapshot_len = snapshot_len.checked_add(len.checked_next_multiple_of(8)?)?;
            }
        }

        fn take(cursor: &mut usize, len: usize) -> Option<usize> {
            let start = *cursor;
            *cursor = start.checked_add(len)?;
            Some(start)
        }
        let mut cursor = PATCH_BLOB_HEADER_LEN;
        let flags = take(&mut cursor, nsec.checked_next_multiple_of(8)?)?;
        let u32_sections = nsec.checked_mul(4)?.checked_next_multiple_of(8)?;
        let sized = fp
            .secs
            .iter()
            .filter(|section| stores_size(section.check))
            .count();
        let sizes = take(
            &mut cursor,
            sized.checked_mul(4)?.checked_next_multiple_of(8)?,
        )?;
        let hashed = fp
            .secs
            .iter()
            .filter(|section| section.check == SectionCheck::Hashed)
            .count();
        let section_hashes = take(&mut cursor, hashed.checked_mul(8)?)?;
        let window_hashes = take(&mut cursor, relocated.checked_mul(8)?)?;
        // Snapshot locations exist only under --incremental; without it they
        // were all zero, an eighth of a big link's cache.
        let snapshot_table = if incremental { u32_sections } else { 0 };
        let relocation_offsets = take(&mut cursor, snapshot_table)?;
        let relocation_lengths = take(&mut cursor, snapshot_table)?;
        let symbol_sizes = take(
            &mut cursor,
            nsyms.checked_mul(4)?.checked_next_multiple_of(8)?,
        )?;
        let symtab_slots_offset = take(&mut cursor, symtab_slots.len().checked_mul(8)?)?;
        let dynsym_slots_offset = take(&mut cursor, dynsym_slots.len().checked_mul(8)?)?;
        let fdes = take(&mut cursor, nfdes.checked_mul(16)?)?;
        let jobs_offset = take(&mut cursor, jobs.len().checked_mul(16)?)?;
        let deletion_table = if fp.arch == Arch::Riscv64 {
            deletions.len().checked_mul(12)?.checked_add(8)?
        } else {
            0
        };
        let deletions_offset = take(&mut cursor, deletion_table)?;
        cursor = cursor.checked_next_multiple_of(8)?;
        let snapshots = take(&mut cursor, snapshot_len)?;
        if cursor > u32::MAX as usize {
            return None;
        }
        let header = PatchBlobHeader {
            section_count: nsec,
            job_count: jobs.len(),
            shdr_hash: fp.shdr_hash,
            strtab_hash: fp.strtab_hash,
            incremental,
            has_dynsym,
            arch: fp.arch,
            symtab_idx: fp.symtab_idx,
            symbol_size_count: nsyms,
            symtab_slot_count: symtab_slots.len(),
            out_symtab_off: symtab_off,
            dynsym_slot_count: dynsym_slots.len(),
            masked_symtab_hash: fp.masked_symtab_hash,
            eh_struct_hash: eh.map_or(0, |value| value.struct_hash),
            eh_shndx: eh.map(|value| value.shndx),
            fde_count: nfdes,
            out_dynsym_off: dynsym_off,
            aggregate_hash: fp.aggregate_hash,
        };
        Some(Self {
            input,
            header,
            layout: PatchBlobLayout {
                flags,
                sizes,
                section_hashes,
                window_hashes,
                relocation_offsets,
                relocation_lengths,
                symbol_sizes,
                symtab_slots: symtab_slots_offset,
                dynsym_slots: dynsym_slots_offset,
                fdes,
                jobs: jobs_offset,
                deletions: deletions_offset,
                snapshots,
                encoded_len: cursor,
            },
        })
    }

    pub fn encoded_len(self) -> usize {
        self.layout.encoded_len
    }

    pub fn encode_into(self, buf: &mut [u8]) -> Option<()> {
        if buf.len() != self.layout.encoded_len {
            return None;
        }
        let write = |buf: &mut [u8], offset: usize, bytes: &[u8]| -> Option<()> {
            let end = offset.checked_add(bytes.len())?;
            buf.get_mut(offset..end)?.copy_from_slice(bytes);
            Some(())
        };
        let PatchBlobInputs {
            fingerprint: fp,
            jobs,
            deletions,
            symtab_slots,
            dynsym_slots,
            fde_slots,
            incremental,
            data,
            ..
        } = self.input;
        let nsyms = if incremental { fp.sym_sizes.len() } else { 0 };
        write(buf, 0, &self.header.encode())?;
        let (mut size_slot, mut hash_slot, mut window_slot) = (0usize, 0usize, 0usize);
        for (i, section) in fp.secs.iter().enumerate() {
            *buf.get_mut(self.layout.flags.checked_add(i)?)? = section.eligible as u8
                | (section.pad as u8) << 1
                | (section.relocated as u8) << 2
                | check_bits(section.check);
            if stores_size(section.check) {
                write(
                    buf,
                    self.layout.sizes.checked_add(size_slot.checked_mul(4)?)?,
                    &(section.body.len as u32).to_le_bytes(),
                )?;
                size_slot += 1;
            }
            if section.check == SectionCheck::Hashed {
                write(
                    buf,
                    self.layout
                        .section_hashes
                        .checked_add(hash_slot.checked_mul(8)?)?,
                    &section.sechash.to_le_bytes(),
                )?;
                hash_slot += 1;
            }
            if section.relocated {
                write(
                    buf,
                    self.layout
                        .window_hashes
                        .checked_add(window_slot.checked_mul(8)?)?,
                    &section.winhash.to_le_bytes(),
                )?;
                window_slot += 1;
            }
        }
        for (i, &sz) in fp.sym_sizes.iter().take(nsyms).enumerate() {
            write(
                buf,
                self.layout.symbol_sizes.checked_add(i.checked_mul(4)?)?,
                &sz.to_le_bytes(),
            )?;
        }
        for (i, &slot) in symtab_slots.iter().enumerate() {
            let offset = self.layout.symtab_slots.checked_add(i.checked_mul(8)?)?;
            write(buf, offset, &slot.input.get().to_le_bytes())?;
            write(
                buf,
                offset.checked_add(4)?,
                &slot.output.get().to_le_bytes(),
            )?;
        }
        for (i, &slot) in dynsym_slots.iter().enumerate() {
            let offset = self.layout.dynsym_slots.checked_add(i.checked_mul(8)?)?;
            write(buf, offset, &slot.input.get().to_le_bytes())?;
            write(
                buf,
                offset.checked_add(4)?,
                &slot.output.get().to_le_bytes(),
            )?;
        }
        if let Some(eh) = fp.eh.as_ref().filter(|_| incremental) {
            for (i, f) in eh.fdes.iter().enumerate() {
                // Where this FDE landed in the output, when its function survived.
                let out_off = fde_slots
                    .iter()
                    .find(|slot| slot.input_offset == f.in_off)
                    .map_or(u64::MAX, |slot| slot.output_offset);
                let offset = self.layout.fdes.checked_add(i.checked_mul(16)?)?;
                write(buf, offset, &f.in_off.to_le_bytes())?;
                write(buf, offset.checked_add(4)?, &f.len.to_le_bytes())?;
                write(buf, offset.checked_add(8)?, &out_off.to_le_bytes())?;
            }
        }
        for (i, job) in jobs.iter().enumerate() {
            let offset = self.layout.jobs.checked_add(i.checked_mul(16)?)?;
            write(buf, offset, &job.section.get().to_le_bytes())?;
            write(
                buf,
                offset.checked_add(4)?,
                &u32::try_from(job.size).ok()?.to_le_bytes(),
            )?;
            write(
                buf,
                offset.checked_add(8)?,
                &job.output_offset.to_le_bytes(),
            )?;
        }
        if fp.arch == Arch::Riscv64 {
            let at = self.layout.deletions;
            write(buf, at, &u32::try_from(deletions.len()).ok()?.to_le_bytes())?;
            for (i, deletion) in deletions.iter().enumerate() {
                let offset = at.checked_add(8)?.checked_add(i.checked_mul(12)?)?;
                write(buf, offset, &deletion.section.get().to_le_bytes())?;
                write(buf, offset.checked_add(4)?, &deletion.start.to_le_bytes())?;
                write(buf, offset.checked_add(8)?, &deletion.len.to_le_bytes())?;
            }
        }
        let mut snapshot_offset = self.layout.snapshots;
        for (i, s) in fp.secs.iter().enumerate() {
            let (ro, rl) = match (incremental && s.eligible, &s.rela) {
                (true, Some(rela)) => {
                    let records = rela.bytes(data)?;
                    write(buf, snapshot_offset, records)?;
                    let here = snapshot_offset;
                    snapshot_offset =
                        snapshot_offset.checked_add(records.len().checked_next_multiple_of(8)?)?;
                    (here as u32, records.len() as u32)
                }
                _ => (0, 0),
            };
            if !incremental {
                continue;
            }
            write(
                buf,
                self.layout
                    .relocation_offsets
                    .checked_add(i.checked_mul(4)?)?,
                &ro.to_le_bytes(),
            )?;
            write(
                buf,
                self.layout
                    .relocation_lengths
                    .checked_add(i.checked_mul(4)?)?,
                &rl.to_le_bytes(),
            )?;
        }
        (snapshot_offset == self.layout.encoded_len).then_some(())
    }
}

/// A stored FDE record: input boundaries plus where it landed in the output.
pub struct FdeBlobRec {
    pub in_off: u32,
    pub len: u32,
    /// Output file offset of the FDE record, or `None` when it was not emitted.
    pub out_off: Option<u64>,
}

pub struct PatchBlobView<'a> {
    /// `aggregate_hash` of the sections whose check is `Aggregate`.
    pub aggregate_hash: u64,
    pub arch: Arch,
    pub shdr_hash: u64,
    pub strtab_hash: u64,
    pub incremental: bool,
    pub has_dynsym: bool,
    pub symtab_idx: Option<SectionId>,
    pub masked_symtab_hash: u64,
    pub out_symtab_off: u64,
    /// Output file offset of the dynsym (0 = none recorded).
    pub out_dynsym_off: u64,
    /// input symbol index -> output dynsym entry index (exported syms only)
    pub dynsym_slots: FxHashMap<SymbolId, DynamicSymbolId>,
    pub eh_struct_hash: u64,
    pub eh_shndx: Option<SectionId>,
    pub fdes: Vec<FdeBlobRec>,
    pub sym_sizes: Vec<u32>,
    /// Blob-relative offset of sym_sizes[0], for commit repairs.
    sym_size_off: usize,
    /// input symbol index -> output symtab entry index
    pub sym_slots: FxHashMap<SymbolId, SymbolTableId>,
    pub flags: &'a [u8],
    pub sizes: Vec<u32>,
    /// Blob-relative offsets of the stored sechash and winhash tables.
    sechash_off: usize,
    winhash_off: usize,
    /// Zero for sections compared with the output, which store none.
    pub sechash: Vec<u64>,
    /// Each section's index among the stored section hashes.
    sechash_slot: Vec<Option<u32>>,
    /// Zero for sections without a relocation table, which store none.
    pub winhash: Vec<u64>,
    /// Each section's index among the stored window hashes.
    window_slot: Vec<Option<u32>>,
    /// blob-relative (offset, len) of each section's rela snapshot; (0,0)
    /// when absent.
    rela_snap: Vec<(u32, u32)>,
    /// shndx -> (out_off, size)
    pub jobs: FxHashMap<SectionId, (u64, u64)>,
    /// shndx -> the (start, len) ranges relaxation deleted, sorted and
    /// disjoint. Absent for sections that lost nothing.
    pub deletions: FxHashMap<SectionId, Vec<(u32, u32)>>,
    blob: &'a [u8],
}

pub struct PatchBlobSpan<'a> {
    pub offset: usize,
    pub bytes: &'a [u8],
}

pub struct PatchHashFieldOffsets {
    /// `None` for a section compared with the output, which stores no hash.
    pub section: Option<usize>,
    /// `None` for a section without a relocation table: its window hash is
    /// zero in every version the section headers allow.
    pub relocation_window: Option<usize>,
}

impl PatchBlobView<'_> {
    #[inline]
    pub fn symbol_size_field_offset(&self, symbol: SymbolId) -> Option<usize> {
        (symbol.index() < self.sym_sizes.len())
            .then(|| self.sym_size_off + symbol.index() * std::mem::size_of::<u32>())
    }

    #[inline]
    pub fn hash_field_offsets(&self, section: SectionId) -> Option<PatchHashFieldOffsets> {
        let index = section.index();
        let word = std::mem::size_of::<u64>();
        Some(PatchHashFieldOffsets {
            section: (*self.sechash_slot.get(index)?)
                .map(|slot| self.sechash_off + slot as usize * word),
            relocation_window: (*self.window_slot.get(index)?)
                .map(|slot| self.winhash_off + slot as usize * word),
        })
    }

    /// How a patch detects a change to the section.
    #[inline]
    pub fn check(&self, section: SectionId) -> SectionCheck {
        match self
            .flags
            .get(section.index())
            .map(|flag| flag & CHECK_BITS)
        {
            Some(8) => SectionCheck::Output,
            Some(16) => SectionCheck::Ignored,
            Some(32) => SectionCheck::Aggregate,
            _ => SectionCheck::Hashed,
        }
    }

    #[inline]
    pub fn relocation_snapshot(&self, section: SectionId) -> Option<PatchBlobSpan<'_>> {
        let &(offset, len) = self.rela_snap.get(section.index())?;
        let offset = offset as usize;
        let bytes = bald_binary_read::slice(self.blob, offset, len as usize)?;
        Some(PatchBlobSpan { offset, bytes })
    }
}

/// Flag bits 3-5: the section's `SectionCheck`, all clear for `Hashed`.
const CHECK_BITS: u8 = 8 | 16 | 32;

fn check_bits(check: SectionCheck) -> u8 {
    match check {
        SectionCheck::Hashed => 0,
        SectionCheck::Output => 8,
        SectionCheck::Ignored => 16,
        SectionCheck::Aggregate => 32,
    }
}

/// Whether a section's size is stored: ignored and aggregated sections need
/// none of their own.
fn stores_size(check: SectionCheck) -> bool {
    matches!(check, SectionCheck::Hashed | SectionCheck::Output)
}

/// Each section's index among the u64s stored for sections whose flag
/// satisfies `stores`, and how many there are.
fn stored_slots(flags: &[u8], stores: impl Fn(u8) -> bool) -> Option<(Vec<Option<u32>>, usize)> {
    let mut stored = 0usize;
    let mut slots = Vec::with_capacity(flags.len());
    for &flag in flags {
        slots.push(if stores(flag) {
            stored += 1;
            Some(u32::try_from(stored - 1).ok()?)
        } else {
            None
        });
    }
    Some((slots, stored))
}

/// A per-section u64 table stored only at `slots`, zero elsewhere.
fn read_stored(blob: &[u8], off: usize, slots: &[Option<u32>], stored: usize) -> Option<Vec<u64>> {
    bald_binary_read::range_end(blob, off, stored.checked_mul(8)?)?;
    slots
        .iter()
        .map(|slot| slot.map_or(Some(0), |slot| rd_u64(blob, off + slot as usize * 8)))
        .collect()
}

pub fn decode_patch_blob(blob: &[u8]) -> Option<PatchBlobView<'_>> {
    let header = PatchBlobHeader::decode(blob)?;
    let nsec = header.section_count;
    let flags = bald_binary_read::slice(blob, PATCH_BLOB_HEADER_LEN, nsec)?;
    // Every read below must be inside the blob before it happens: this
    // decoder runs on an on-disk file where torn writes are a fact of
    // life, and a bad length field must read as "no cache", never panic.
    let fits = |o: usize, n: usize| bald_binary_read::range_end(blob, o, n).map(|_| ());
    let mut off = PATCH_BLOB_HEADER_LEN.checked_add(nsec.checked_next_multiple_of(8)?)?;
    let u32_table_len = nsec.checked_mul(4)?;
    // Sizes are stored for hashed and output-compared sections, section
    // hashes for hashed ones, and window hashes for relocated ones.
    let (size_slot, sized) = stored_slots(flags, |flag| matches!(flag & CHECK_BITS, 0 | 8))?;
    let sized_len = sized.checked_mul(4)?;
    fits(off, sized_len)?;
    let sizes: Vec<u32> = size_slot
        .iter()
        .map(|slot| slot.map_or(Some(0), |slot| rd_u32(blob, off + slot as usize * 4)))
        .collect::<Option<_>>()?;
    off = off.checked_add(sized_len)?.checked_next_multiple_of(8)?;
    let sechash_off = off;
    let (sechash_slot, hashed) = stored_slots(flags, |flag| flag & CHECK_BITS == 0)?;
    let sechash = read_stored(blob, off, &sechash_slot, hashed)?;
    off = off.checked_add(hashed.checked_mul(8)?)?;
    let winhash_off = off;
    let (window_slot, windows) = stored_slots(flags, |flag| flag & 4 != 0)?;
    let winhash = read_stored(blob, off, &window_slot, windows)?;
    off = off.checked_add(windows.checked_mul(8)?)?;
    let snapshot_table_len = if header.incremental { u32_table_len } else { 0 };
    let rela_off_pos = off;
    fits(rela_off_pos, snapshot_table_len)?;
    off = off
        .checked_add(snapshot_table_len)?
        .checked_next_multiple_of(8)?;
    let rela_len_pos = off;
    fits(rela_len_pos, snapshot_table_len)?;
    off = off
        .checked_add(snapshot_table_len)?
        .checked_next_multiple_of(8)?;
    let nsyms = header.symbol_size_count;
    let sym_size_off = off;
    let sym_sizes_len = nsyms.checked_mul(4)?;
    fits(off, sym_sizes_len)?;
    let sym_sizes: Vec<u32> = (0..nsyms)
        .map(|i| rd_u32(blob, off + i * 4))
        .collect::<Option<_>>()?;
    off = off
        .checked_add(sym_sizes_len)?
        .checked_next_multiple_of(8)?;
    let nslots = header.symtab_slot_count;
    fits(off, nslots.checked_mul(8)?)?;
    let mut sym_slots = FxHashMap::default();
    for _ in 0..nslots {
        sym_slots.insert(
            SymbolId::from_u32(rd_u32(blob, off)?),
            SymbolTableId::from_u32(rd_u32(blob, off + 4)?),
        );
        off += 8;
    }
    let ndynslots = header.dynsym_slot_count;
    fits(off, ndynslots.checked_mul(8)?)?;
    let mut dynsym_slots = FxHashMap::default();
    for _ in 0..ndynslots {
        dynsym_slots.insert(
            SymbolId::from_u32(rd_u32(blob, off)?),
            DynamicSymbolId::from_u32(rd_u32(blob, off + 4)?),
        );
        off += 8;
    }
    let nfdes = header.fde_count;
    fits(off, nfdes.checked_mul(16)?)?;
    let mut fdes = Vec::with_capacity(nfdes);
    for _ in 0..nfdes {
        let out_off = rd_u64(blob, off + 8)?;
        fdes.push(FdeBlobRec {
            in_off: rd_u32(blob, off)?,
            len: rd_u32(blob, off + 4)?,
            out_off: (out_off != u64::MAX).then_some(out_off),
        });
        off += 16;
    }
    let njobs = header.job_count;
    let mut jobs = FxHashMap::default();
    for _ in 0..njobs {
        fits(off, 16)?;
        // A job names one of this object's sections: the patch indexes the
        // per-section tables with it.
        let section = SectionId::from_u32(rd_u32(blob, off)?);
        if section.index() >= nsec {
            return None;
        }
        jobs.insert(
            section,
            (rd_u64(blob, off + 8)?, u64::from(rd_u32(blob, off + 4)?)),
        );
        off += 16;
    }
    let mut deletions: FxHashMap<SectionId, Vec<(u32, u32)>> = FxHashMap::default();
    if header.arch == Arch::Riscv64 {
        let count = rd_u32(blob, off)? as usize;
        off = off.checked_add(8)?;
        fits(off, count.checked_mul(12)?)?;
        for _ in 0..count {
            let section = SectionId::from_u32(rd_u32(blob, off)?);
            let (start, len) = (rd_u32(blob, off + 4)?, rd_u32(blob, off + 8)?);
            let ranges = deletions.entry(section).or_default();
            // Sorted and disjoint, or the input-to-output map is not one.
            if len == 0
                || ranges
                    .last()
                    .is_some_and(|&(prev, plen)| u64::from(prev) + u64::from(plen) > start.into())
            {
                return None;
            }
            ranges.push((start, len));
            off += 12;
        }
    }
    let snapshots = if header.incremental { nsec } else { 0 };
    let rela_snap: Vec<(u32, u32)> = (0..snapshots)
        .map(|i| {
            Some((
                rd_u32(blob, rela_off_pos + i * 4)?,
                rd_u32(blob, rela_len_pos + i * 4)?,
            ))
        })
        .collect::<Option<_>>()?;
    for &(ro, rl) in &rela_snap {
        if (ro as usize)
            .checked_add(rl as usize)
            .is_none_or(|e| e > blob.len())
        {
            return None;
        }
    }
    Some(PatchBlobView {
        aggregate_hash: header.aggregate_hash,
        arch: header.arch,
        shdr_hash: header.shdr_hash,
        strtab_hash: header.strtab_hash,
        incremental: header.incremental,
        has_dynsym: header.has_dynsym,
        symtab_idx: header.symtab_idx,
        masked_symtab_hash: header.masked_symtab_hash,
        out_symtab_off: header.out_symtab_off,
        out_dynsym_off: header.out_dynsym_off,
        dynsym_slots,
        eh_struct_hash: header.eh_struct_hash,
        eh_shndx: header.eh_shndx,
        fdes,
        sym_sizes,
        sym_size_off,
        sym_slots,
        flags,
        sizes,
        sechash_off,
        winhash_off,
        sechash,
        sechash_slot,
        winhash,
        window_slot,
        rela_snap,
        jobs,
        deletions,
        blob,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_input_fingerprint::{FileSpan, RelaRecords, SecFp, fingerprint};

    fn minimal_elf64(shentsize: u16) -> Vec<u8> {
        let mut data = vec![0; 64 + 2 * 64 + 1];
        data[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        data[20..24].copy_from_slice(&1u32.to_le_bytes());
        data[52..54].copy_from_slice(&64u16.to_le_bytes());
        data[16..18].copy_from_slice(&(1u16).to_le_bytes());
        data[18..20].copy_from_slice(&(62u16).to_le_bytes());
        data[0x28..0x30].copy_from_slice(&(64u64).to_le_bytes());
        data[0x3a..0x3c].copy_from_slice(&shentsize.to_le_bytes());
        data[0x3c..0x3e].copy_from_slice(&(2u16).to_le_bytes());
        data[0x3e..0x40].copy_from_slice(&(1u16).to_le_bytes());
        let shstr = 64 + 64;
        data[shstr + 4..shstr + 8].copy_from_slice(&3u32.to_le_bytes());
        data[shstr + 24..shstr + 32].copy_from_slice(&(192u64).to_le_bytes());
        data[shstr + 32..shstr + 40].copy_from_slice(&(1u64).to_le_bytes());
        data
    }

    #[test]
    fn accepts_fixed_width_elf64_section_headers() {
        assert!(fingerprint(&minimal_elf64(64)).is_some());
    }

    #[test]
    fn rejects_wrong_elf64_section_header_size() {
        assert!(fingerprint(&minimal_elf64(32)).is_none());
    }

    #[test]
    fn patch_blob_header_round_trips_typed_fields() {
        let header = PatchBlobHeader {
            section_count: 7,
            job_count: 3,
            shdr_hash: 11,
            strtab_hash: 13,
            incremental: true,
            has_dynsym: true,
            arch: Arch::Aarch64,
            symtab_idx: Some(SectionId::from_u32(2)),
            symbol_size_count: 17,
            symtab_slot_count: 19,
            out_symtab_off: 23,
            dynsym_slot_count: 29,
            masked_symtab_hash: 31,
            eh_struct_hash: 37,
            eh_shndx: Some(SectionId::from_u32(5)),
            fde_count: 41,
            out_dynsym_off: 43,
            aggregate_hash: 47,
        };
        let bytes = header.encode();
        assert_eq!(bytes.len(), PATCH_BLOB_HEADER_LEN);
        assert_eq!(PatchBlobHeader::decode(&bytes), Some(header));

        let mut corrupt = bytes;
        corrupt[25] = 0;
        assert_eq!(PatchBlobHeader::decode(&corrupt), None);
    }

    #[test]
    fn patch_blob_decoder_rejects_overflowing_table_counts() {
        let mut blob = vec![0u8; 80];
        blob[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(decode_patch_blob(&blob).is_none());
    }

    #[test]
    fn patch_blob_plan_couples_validation_size_and_encoding() {
        let make = |arch| Fingerprint {
            size_relocations: false,
            aggregate_hash: 53,
            arch,
            shdr_hash: 11,
            strtab_hash: 13,
            masked_symtab_hash: 17,
            symtab_idx: Some(SectionId::from_u32(1)),
            sym_sizes: vec![19],
            eh: None,
            secs: vec![SecFp {
                sechash: 23,
                winhash: 29,
                eligible: true,
                pad: false,
                body: FileSpan { offset: 0, len: 3 },
                rela: Some(RelaRecords::File(FileSpan { offset: 1, len: 3 })),
                alloc: true,
                relocated: true,
                check: SectionCheck::Hashed,
            }],
            rela_target: vec![None],
        };
        let (fingerprint, riscv) = (make(Arch::X86_64), make(Arch::Riscv64));
        let data = [0, 1, 2, 3, 4];
        let jobs = [SectionCopyRecord::new(SectionId::from_u32(0), 31, 37)];
        let symtab_slots = [SymbolSlot::new(
            SymbolId::from_u32(0),
            SymbolTableId::from_u32(1),
        )];
        let input = PatchBlobInputs {
            fingerprint: &fingerprint,
            jobs: &jobs,
            deletions: &[],
            symtab_slots: &symtab_slots,
            dynsym_slots: &[],
            fde_slots: &[],
            incremental: true,
            data: &data,
            has_dynsym: false,
            symtab_off: 41,
            dynsym_off: 0,
        };
        let plan = PatchBlobPlan::new(input).unwrap();
        let mut short = vec![0; plan.encoded_len() - 1];
        assert!(plan.encode_into(&mut short).is_none());
        let mut exact = vec![0; plan.encoded_len()];
        plan.encode_into(&mut exact).unwrap();
        let decoded = decode_patch_blob(&exact).unwrap();
        assert_eq!(decoded.shdr_hash, fingerprint.shdr_hash);
        // A corrupt job naming a section the object lacks is no cache.
        let job = plan.layout.jobs;
        let mut corrupt = exact.clone();
        corrupt[job..job + 4].copy_from_slice(&1u32.to_le_bytes());
        assert!(decode_patch_blob(&corrupt).is_none());
        assert_eq!(
            decoded
                .relocation_snapshot(SectionId::from_u32(0))
                .unwrap()
                .bytes,
            &data[1..4]
        );

        let out_of_bounds = PatchBlobInputs {
            data: &data[..2],
            ..input
        };
        assert!(PatchBlobPlan::new(out_of_bounds).is_none());

        // riscv64 blobs carry the section's relaxation deletions.
        let section = SectionId::from_u32(0);
        let deletions = [(4, 4), (9, 2)].map(|(at, n)| SectionDeletion::new(section, at, n));
        let plan = PatchBlobPlan::new(PatchBlobInputs {
            fingerprint: &riscv,
            deletions: &deletions,
            ..input
        })
        .unwrap();
        let mut blob = vec![0; plan.encoded_len()];
        plan.encode_into(&mut blob).unwrap();
        let decoded = decode_patch_blob(&blob).unwrap();
        assert_eq!(decoded.deletions[&section], [(4, 4), (9, 2)]);
        assert_eq!(
            decoded.relocation_snapshot(section).unwrap().bytes,
            &data[1..4]
        );
    }
}
