//! GNU ld's executable-stack aggregate (`bfd_elf_size_dynamic_sections`).
//!
//! Contributors are the link's regular inputs that have sections: objects,
//! archive members and `-b binary` blobs, but not shared libraries,
//! `--just-symbols` files, COMMON storage or objects the linker made. An
//! input's `.note.GNU-stack` with SHF_EXECINSTR makes the stack executable;
//! an input without the note does too on targets whose BFD backend keeps
//! `elf_backend_default_execstack` (all but the few listed below). Only a
//! link where some input has the note, or `-z stack-size` was given, has a
//! stack header at all: PT_GNU_STACK in an image, `.note.GNU-stack` in a
//! relocatable output, so a partial link keeps "no input said" for the next.
//! (An allocated `.note.GNU-stack`, which no assembler writes, is not read
//! as the note here.)
#![forbid(unsafe_code)]

use bald_elf_types::{
    EM_AARCH64, EM_LOONGARCH, EM_PPC64, EM_RISCV, SHF_ALLOC, SHF_EXECINSTR, SHT_NOBITS, SHT_NOTE,
    SHT_NULL, SHT_PROGBITS, SHT_REL, SHT_RELA, SHT_STRTAB, SHT_SYMTAB, SHT_SYMTAB_SHNDX,
};
use bald_input_types::FileRef;

/// BFD backends defining `elf_backend_default_execstack` as 0 in 2.44:
/// AArch64, RISC-V, LoongArch, PowerPC64, ARC (both), IA-64, TILEPro,
/// TILE-Gx, Nios II, CRIS, PRU and KVX.
const NO_DEFAULT_EXECSTACK: [u16; 13] = [
    EM_AARCH64,
    EM_RISCV,
    EM_LOONGARCH,
    EM_PPC64,
    93,  // EM_ARC_COMPACT
    195, // EM_ARC_COMPACT2
    50,  // EM_IA_64
    188, // EM_TILEPRO
    191, // EM_TILEGX
    113, // EM_ALTERA_NIOS2
    76,  // EM_CRIS
    144, // EM_TI_PRU
    256, // EM_KVX
];

/// Whether an input without `.note.GNU-stack` asks for an executable stack
/// when linking for `machine`.
pub fn default_execstack(machine: u16) -> bool {
    !NO_DEFAULT_EXECSTACK.contains(&machine)
}

/// What GNU ld decides for a link without `-z execstack`/`-z noexecstack`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GnuStack<'link> {
    /// Some contributor has a `.note.GNU-stack`, or a stack size was given:
    /// the output has a stack header.
    pub header: bool,
    /// The stack header says executable.
    pub exec: bool,
    /// The last contributor without the note, when that alone made the
    /// stack executable (GNU ld names it in its warning).
    pub missing: Option<&'link str>,
}

/// Whether `file` takes part: a regular input with a section BFD would
/// create, not COMMON storage or a linker-made IR COMDAT holder.
pub fn contributes(file: FileRef<'_>) -> bool {
    let holder = file.e_machine == 0 && !file.comdat_groups.is_empty();
    file.common_storage.is_none()
        && !holder
        && file.sections.iter().any(|section| {
            !matches!(
                section.sh_type,
                SHT_NULL | SHT_SYMTAB | SHT_STRTAB | SHT_REL | SHT_RELA | SHT_SYMTAB_SHNDX
            )
        })
}

/// GNU ld's decision for `files` linked for `machine`. `stack_size` is
/// `-z stack-size`'s value (0 when absent); `notes_only` (mold's
/// `-z execstack-if-needed`) lets only an executable note decide.
pub fn gnu<'link>(
    files: &[FileRef<'link>],
    machine: u16,
    stack_size: u64,
    notes_only: bool,
) -> GnuStack<'link> {
    let implied = default_execstack(machine) && !notes_only;
    let (mut note, mut missing) = (false, None);
    for &file in files.iter().filter(|&&file| contributes(file)) {
        // Only an unallocated data section can be the note; the header test
        // keeps relocation, symbol and code sections' names unread.
        // Assemblers emit it after the code sections, so search from the
        // end (GNU ld reads the first of several, which no tool writes).
        let stack = (file.sections.iter().rev()).find(|section| {
            section.sh_flags & SHF_ALLOC == 0
                && matches!(section.sh_type, SHT_PROGBITS | SHT_NOTE | SHT_NOBITS)
                && file.section_name(section) == b".note.GNU-stack"
        });
        match stack {
            Some(section) if section.sh_flags & SHF_EXECINSTR != 0 => {
                return GnuStack {
                    header: true,
                    exec: true,
                    missing: None,
                };
            }
            Some(_) => note = true,
            None if implied => missing = Some(file.name),
            None => {}
        }
    }
    let header = note || stack_size > 0;
    GnuStack {
        header,
        exec: header && missing.is_some(),
        missing: missing.filter(|_| header),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_listed_backends_lack_the_default() {
        assert!(default_execstack(bald_elf_types::EM_X86_64));
        assert!(default_execstack(3)); // EM_386
        assert!(default_execstack(40)); // EM_ARM
        assert!(!default_execstack(EM_AARCH64));
        assert!(!default_execstack(EM_RISCV));
        assert!(!default_execstack(EM_PPC64));
    }
}
