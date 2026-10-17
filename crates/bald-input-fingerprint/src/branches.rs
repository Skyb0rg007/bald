//! The unconditional jump edges that can redirect another section's calls.
use bald_elf_abi::Rela;
use bald_elf_types::{
    Arch, R_AARCH64_JUMP26, R_X86_64_PC32, R_X86_64_PLT32, SHF_EXECINSTR, SHF_WRITE,
};

pub fn extend(
    mut hash: u64,
    arch: Arch,
    section: usize,
    flags: u64,
    bytes: &[u8],
    relocations: impl Iterator<Item = Rela>,
) -> u64 {
    if !matches!(arch, Arch::X86_64 | Arch::Aarch64)
        || flags & (SHF_EXECINSTR | SHF_WRITE) != SHF_EXECINSTR
    {
        return hash;
    }
    for relocation in relocations {
        let at = usize::try_from(relocation.r_offset).ok();
        let jump = match (arch, relocation.rtype()) {
            (Arch::X86_64, R_X86_64_PC32 | R_X86_64_PLT32) => at
                .and_then(|at| at.checked_sub(1))
                .is_some_and(|at| opcode(arch, bytes, at)),
            (Arch::Aarch64, R_AARCH64_JUMP26) => at.is_some_and(|at| opcode(arch, bytes, at)),
            _ => false,
        };
        if jump {
            hash = super::mix_bytes(
                hash,
                bytemuck::cast_slice(&[
                    section as u64,
                    relocation.r_offset,
                    relocation.r_info,
                    relocation.r_addend as u64,
                ]),
            );
        }
    }
    hash
}

/// Mirror has_jump_target's small-entry gate, including unrelocated jumps.
/// Symbol sizes and section sizes can change this gate while the edges remain
/// identical. Stop scanning symbols after the first qualifying entry.
pub fn target(
    view: bald_elf64_view::Elf64View<'_>,
    data: &[u8],
    arch: Arch,
    section: usize,
    symbol_type: u8,
    value: u64,
) -> Option<bool> {
    if section == 0 {
        return Some(false);
    }
    let Some(header) = view.section(section) else {
        return Some(false);
    };
    if header.flags() & (SHF_EXECINSTR | SHF_WRITE) != SHF_EXECINSTR
        || symbol_type == bald_elf_types::STT_SECTION && header.size() > 8
        || header.section_type() == bald_elf_types::SHT_NOBITS
    {
        return Some(false);
    }
    let bytes = data.get(header.file_range(data.len())?)?;
    let at = usize::try_from(value).ok()?;
    Some(opcode(arch, bytes, at))
}

// AArch64 instructions are little endian even for big-endian data targets.
fn opcode(arch: Arch, bytes: &[u8], at: usize) -> bool {
    match arch {
        Arch::X86_64 => bytes.get(at) == Some(&0xe9) && bytes.len().saturating_sub(at) >= 5,
        Arch::Aarch64 => bytes.get(at..at.saturating_add(4)).is_some_and(|b| {
            u32::from_le_bytes(b.try_into().unwrap()) & 0xfc00_0000 == 0x1400_0000
        }),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::{Arch, opcode};
    #[test]
    fn gate_reads_complete_instructions_in_the_targets_instruction_order() {
        assert!(!opcode(Arch::X86_64, &[0xe9], 0));
        assert!(opcode(Arch::X86_64, &[0xe9, 0, 0, 0, 0], 0));
        assert!(opcode(Arch::Aarch64, &[0, 0, 0, 0x14], 0));
        assert!(!opcode(Arch::Aarch64, &[0x14, 0, 0, 0], 0));
    }
}
