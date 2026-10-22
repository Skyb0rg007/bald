//! Relocation transplants and fixed instruction-window restoration for resizes.
#![forbid(unsafe_code)]
use bald_binary_read::{read_u32_le as rd_u32, read_u64_le as rd_u64};
use bald_elf_types::{
    Arch, R_AARCH64_ABS16, R_AARCH64_ABS32, R_AARCH64_ABS64, R_AARCH64_CALL26, R_AARCH64_JUMP26,
    R_AARCH64_NONE, R_AARCH64_PREL16, R_AARCH64_PREL32, R_AARCH64_PREL64, R_RISCV_32,
    R_RISCV_32_PCREL, R_RISCV_64, R_RISCV_NONE, R_X86_64_32, R_X86_64_32S, R_X86_64_64,
    R_X86_64_NONE, R_X86_64_PC32, R_X86_64_PC64, R_X86_64_PLT32,
};
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RelocTransplant {
    pub old_offset: u32,
    pub new_offset: u32,
    pub reloc: PatchReloc,
}

const _: [(); std::mem::size_of::<(u32, u32, PatchReloc)>()] =
    [(); std::mem::size_of::<RelocTransplant>()];

/// Scalar relocation meaning, or unchanged bytes at a fixed coordinate.
/// Fixed windows need identical records and original relocation-window bytes.
#[derive(Clone, Copy)]
pub enum PatchReloc {
    Abs(u8),
    Pc(u8),
    /// Restore unchanged bytes at their original coordinate.
    Fixed(u8),
    /// A fixed-coordinate B/BL, independently checked against the new opcode.
    Branch26(bool),
}

impl PatchReloc {
    pub fn width(self) -> u64 {
        match self {
            PatchReloc::Branch26(_) => 4,
            PatchReloc::Abs(width) | PatchReloc::Pc(width) | PatchReloc::Fixed(width) => {
                width as u64
            }
        }
    }
}

pub struct Section {
    pub arch: Arch,
    pub index: u32,
    pub blob_offset: usize,
    pub old_size: u64,
    pub size: u64,
    pub capacity: u64,
    pub unchanged_windows: bool,
    pub alloc: bool,
}
pub struct Plan {
    pub transplants: Vec<RelocTransplant>,
    pub route_changes: Vec<bald_elf_incr_route::Change>,
}
pub fn prepare(section: Section, old_rela: &[u8], new_rela: &[u8]) -> Option<Plan> {
    prepare_inner(section, old_rela, new_rela, None)
}
/// Admit unchanged AArch64 branch records even when a conservative relaxation
/// window was clipped by the previous body size. Unknown instruction contexts
/// still require the complete original window proof.
pub fn prepare_with_body(
    section: Section,
    old_rela: &[u8],
    new_rela: &[u8],
    body: &[u8],
) -> Option<Plan> {
    prepare_inner(section, old_rela, new_rela, Some(body))
}
fn prepare_inner(
    section: Section,
    old_rela: &[u8],
    new_rela: &[u8],
    body: Option<&[u8]>,
) -> Option<Plan> {
    if old_rela.len() != new_rela.len() || !old_rela.len().is_multiple_of(24) {
        return None;
    }
    let mut route_changes = Vec::new();
    let mut transplants = Vec::with_capacity(old_rela.len() / 24);
    for (ordinal, (o, n)) in old_rela
        .as_chunks::<24>()
        .0
        .iter()
        .zip(new_rela.as_chunks::<24>().0)
        .enumerate()
    {
        // r_info and r_addend must match pairwise; r_offset may move.
        if o[8..24] != n[8..24] {
            if !bald_elf_incr_route::equivalent(section.arch, o, n) {
                return None;
            }
            route_changes.push(bald_elf_incr_route::Change {
                blob_offset: section.blob_offset,
                section: section.index,
                ordinal: u32::try_from(ordinal).ok()?,
            });
        }
        let rtype = rd_u32(o, 8)?;
        // riscv64 admits no R_RISCV_RELAX or R_RISCV_ALIGN here: moved,
        // they could relax where the old content did not.
        let kind = match (section.arch, rtype) {
            (Arch::X86_64, R_X86_64_NONE)
            | (Arch::Aarch64, R_AARCH64_NONE)
            | (Arch::Riscv64, R_RISCV_NONE) => continue,
            (Arch::Riscv64, R_RISCV_64) => PatchReloc::Abs(8),
            (Arch::Riscv64, R_RISCV_32) => PatchReloc::Abs(4),
            (Arch::Riscv64, R_RISCV_32_PCREL) => PatchReloc::Pc(4),
            (Arch::X86_64, R_X86_64_64) => PatchReloc::Abs(8),
            (Arch::X86_64, R_X86_64_32 | R_X86_64_32S) => PatchReloc::Abs(4),
            (Arch::X86_64, R_X86_64_PC32 | R_X86_64_PLT32) => PatchReloc::Pc(4),
            (Arch::X86_64, R_X86_64_PC64) => PatchReloc::Pc(8),
            (Arch::Aarch64, R_AARCH64_ABS64) => PatchReloc::Abs(8),
            (Arch::Aarch64, R_AARCH64_ABS32) => PatchReloc::Abs(4),
            (Arch::Aarch64, R_AARCH64_ABS16) => PatchReloc::Abs(2),
            (Arch::Aarch64, R_AARCH64_PREL64) => PatchReloc::Pc(8),
            (Arch::Aarch64, R_AARCH64_PREL32) => PatchReloc::Pc(4),
            (Arch::Aarch64, R_AARCH64_PREL16) => PatchReloc::Pc(2),
            (arch, R_AARCH64_CALL26 | R_AARCH64_JUMP26) if arch.is_aarch64() => {
                let Some(kind) = branch(&section, o, n, body) else {
                    return fixed_windows(&section, old_rela, new_rela);
                };
                kind
            }
            _ => return fixed_windows(&section, old_rela, new_rela),
        };
        let old_off = rd_u64(o, 0)?;
        let new_off = rd_u64(n, 0)?;
        let width = kind.width();
        if old_off.checked_add(width)? > section.capacity
            || new_off.checked_add(width)? > section.size
        {
            return None;
        }
        transplants.push(RelocTransplant {
            old_offset: u32::try_from(old_off).ok()?,
            new_offset: u32::try_from(new_off).ok()?,
            reloc: kind,
        });
    }
    if !bald_input_cache_fingerprint::fields::independent(
        transplants
            .iter()
            .map(|t| (u64::from(t.old_offset), t.reloc.width())),
    ) || !bald_input_cache_fingerprint::fields::independent(
        transplants
            .iter()
            .map(|t| (u64::from(t.new_offset), t.reloc.width())),
    ) {
        return None;
    }

    Some(Plan {
        transplants,
        route_changes,
    })
}
fn branch(section: &Section, old: &[u8], new: &[u8], body: Option<&[u8]>) -> Option<PatchReloc> {
    if !section.alloc || old != new {
        return None;
    }
    let offset = usize::try_from(rd_u64(new, 0)?).ok()?;
    let end = offset.checked_add(4)?;
    if end as u64 > section.old_size || end as u64 > section.size {
        return None;
    }
    let call = rd_u32(new, 8)? == R_AARCH64_CALL26;
    let opcode = if call { 0x9400_0000 } else { 0x1400_0000 };
    let instruction = rd_u32(body?.get(offset..end)?, 0)?;
    (instruction & 0xfc00_0000 == opcode).then_some(PatchReloc::Branch26(call))
}
fn fixed_windows(section: &Section, old_rela: &[u8], new_rela: &[u8]) -> Option<Plan> {
    if !section.arch.is_aarch64() || !section.unchanged_windows || old_rela != new_rela {
        return None;
    }
    let windows =
        bald_input_patch_spans::merged_windows(bald_input_fingerprint::relocation_windows(
            section.arch,
            new_rela,
            usize::try_from(section.size).ok()?,
            section.alloc,
        )?);
    let mut transplants = Vec::new();
    for window in windows {
        if window.end as u64 > section.old_size || window.end as u64 > section.capacity {
            return None;
        }
        let mut at = window.start;
        while at < window.end {
            let left = window.end - at;
            let width = if left >= 8 {
                8
            } else if left >= 4 {
                4
            } else if left >= 2 {
                2
            } else {
                1
            };
            transplants.push(RelocTransplant {
                old_offset: u32::try_from(at).ok()?,
                new_offset: u32::try_from(at).ok()?,
                reloc: PatchReloc::Fixed(width),
            });
            at += usize::from(width);
        }
    }
    Some(Plan {
        transplants,
        route_changes: Vec::new(),
    })
}
