use bald_elf_abi::Rela;
use bald_elf_types::{
    Arch, R_X86_64_CODE_4_GOTPCRELX, R_X86_64_CODE_5_GOTPCRELX, R_X86_64_CODE_6_GOTPCRELX,
    R_X86_64_GOT32, R_X86_64_GOT64, R_X86_64_GOTPCREL, R_X86_64_GOTPCREL64, R_X86_64_GOTPCRELX,
    R_X86_64_GOTPLT64, R_X86_64_REX_GOTPCRELX, SHF_EXECINSTR,
};
use bald_input_types::{ObjectFile, SectionId};
use bald_x86_got_relax::{GotUse, classify_gotpcrel};

pub fn slot_identity(arch: Arch, object: &ObjectFile, section: SectionId, rela: &Rela) -> bool {
    if arch != Arch::X86_64 {
        return false;
    }
    match rela.rtype() {
        R_X86_64_GOT32 | R_X86_64_GOT64 | R_X86_64_GOTPLT64 | R_X86_64_GOTPCREL64 => true,
        R_X86_64_GOTPCREL
        | R_X86_64_GOTPCRELX
        | R_X86_64_REX_GOTPCRELX
        | R_X86_64_CODE_4_GOTPCRELX
        | R_X86_64_CODE_5_GOTPCRELX
        | R_X86_64_CODE_6_GOTPCRELX => {
            // Standard loads, calls and tail jumps use the pointee's identity.
            // LEA observes the slot address; a nonstandard addend selects
            // bytes relative to the slot rather than relative to the symbol.
            let index = section.index();
            object.section_bytes(index).map_or(true, |bytes| {
                let off = rela.r_offset as usize;
                if rela.r_addend == -4 && off >= 2 && bytes.get(off - 2..off) == Some(&[0xff, 0x25])
                {
                    return false; // jmp *symbol@GOTPCREL(%rip) reads the slot.
                }
                classify_gotpcrel(
                    rela.rtype(),
                    bytes,
                    rela.r_offset,
                    rela.r_addend,
                    object.sections[index].sh_flags & SHF_EXECINSTR != 0,
                ) == GotUse::Slot
            })
        }
        _ => false,
    }
}
