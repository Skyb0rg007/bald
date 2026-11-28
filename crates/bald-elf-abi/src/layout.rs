//! Where each ELF record field sits in one file class, taken from the
//! record types themselves so the 32- and 64-bit offsets have one source.

use crate::{Dyn, Dyn32, Ehdr, Ehdr32, Phdr, Phdr32, Rel32, Rela, Rela32, Shdr, Shdr32, Sym, Sym32};
use core::mem::{offset_of, size_of};

/// Byte offsets (`e_*`, `p_*`, `sh_*`, `st_*`) and record sizes of one ELF
/// class.
#[derive(Debug, Eq, PartialEq)]
pub struct Layout {
    /// An address or file offset: `ElfN_Addr` / `ElfN_Off`.
    pub word: usize,
    pub ehdr_size: usize,
    pub e_entry: usize,
    pub e_phoff: usize,
    pub e_shoff: usize,
    pub e_flags: usize,
    pub e_ehsize: usize,
    pub e_phentsize: usize,
    pub e_phnum: usize,
    pub e_shentsize: usize,
    pub e_shnum: usize,
    pub e_shstrndx: usize,
    pub phdr_size: usize,
    pub p_offset: usize,
    pub p_vaddr: usize,
    pub p_filesz: usize,
    pub p_memsz: usize,
    pub shdr_size: usize,
    pub sh_flags: usize,
    pub sh_addr: usize,
    pub sh_offset: usize,
    pub sh_size: usize,
    pub sh_link: usize,
    pub sh_info: usize,
    pub sh_addralign: usize,
    pub sh_entsize: usize,
    pub sym_size: usize,
    pub st_value: usize,
    pub st_size: usize,
    pub st_info: usize,
    pub st_other: usize,
    pub st_shndx: usize,
    pub dyn_size: usize,
    pub rel_size: usize,
    pub rela_size: usize,
}

macro_rules! layout {
    ($word:expr, $ehdr:ty, $phdr:ty, $shdr:ty, $sym:ty, $dyn:ty, $rel:expr, $rela:ty) => {
        Layout {
            word: $word,
            ehdr_size: size_of::<$ehdr>(),
            e_entry: offset_of!($ehdr, e_entry),
            e_phoff: offset_of!($ehdr, e_phoff),
            e_shoff: offset_of!($ehdr, e_shoff),
            e_flags: offset_of!($ehdr, e_flags),
            e_ehsize: offset_of!($ehdr, e_ehsize),
            e_phentsize: offset_of!($ehdr, e_phentsize),
            e_phnum: offset_of!($ehdr, e_phnum),
            e_shentsize: offset_of!($ehdr, e_shentsize),
            e_shnum: offset_of!($ehdr, e_shnum),
            e_shstrndx: offset_of!($ehdr, e_shstrndx),
            phdr_size: size_of::<$phdr>(),
            p_offset: offset_of!($phdr, p_offset),
            p_vaddr: offset_of!($phdr, p_vaddr),
            p_filesz: offset_of!($phdr, p_filesz),
            p_memsz: offset_of!($phdr, p_memsz),
            shdr_size: size_of::<$shdr>(),
            sh_flags: offset_of!($shdr, sh_flags),
            sh_addr: offset_of!($shdr, sh_addr),
            sh_offset: offset_of!($shdr, sh_offset),
            sh_size: offset_of!($shdr, sh_size),
            sh_link: offset_of!($shdr, sh_link),
            sh_info: offset_of!($shdr, sh_info),
            sh_addralign: offset_of!($shdr, sh_addralign),
            sh_entsize: offset_of!($shdr, sh_entsize),
            sym_size: size_of::<$sym>(),
            st_value: offset_of!($sym, st_value),
            st_size: offset_of!($sym, st_size),
            st_info: offset_of!($sym, st_info),
            st_other: offset_of!($sym, st_other),
            st_shndx: offset_of!($sym, st_shndx),
            dyn_size: size_of::<$dyn>(),
            rel_size: $rel,
            rela_size: size_of::<$rela>(),
        }
    };
}

pub const ELF32: Layout = layout!(4, Ehdr32, Phdr32, Shdr32, Sym32, Dyn32, size_of::<Rel32>(), Rela32);
// ELF64's REL is RELA without the addend.
pub const ELF64: Layout = layout!(8, Ehdr, Phdr, Shdr, Sym, Dyn, offset_of!(Rela, r_addend), Rela);

impl Layout {
    #[inline(always)]
    pub const fn of(wide: bool) -> &'static Layout {
        if wide { &ELF64 } else { &ELF32 }
    }
}

#[cfg(test)]
mod tests {
    use super::{ELF32, ELF64};

    #[test]
    fn layouts_match_the_elf_specification() {
        assert_eq!(
            (ELF64.ehdr_size, ELF64.e_shoff, ELF64.e_shentsize, ELF64.e_shnum, ELF64.e_shstrndx),
            (64, 40, 58, 60, 62)
        );
        assert_eq!((ELF64.e_ehsize, ELF32.e_ehsize, ELF64.e_phentsize, ELF32.e_phentsize), (52, 40, 54, 42));
        assert_eq!(
            (ELF32.ehdr_size, ELF32.e_shoff, ELF32.e_shentsize, ELF32.e_shnum, ELF32.e_shstrndx),
            (52, 32, 46, 48, 50)
        );
        assert_eq!(
            (ELF64.shdr_size, ELF64.sh_addr, ELF64.sh_size, ELF64.sh_link, ELF64.sh_entsize),
            (64, 16, 32, 40, 56)
        );
        assert_eq!(
            (ELF32.shdr_size, ELF32.sh_addr, ELF32.sh_size, ELF32.sh_link, ELF32.sh_entsize),
            (40, 12, 20, 24, 36)
        );
        assert_eq!((ELF64.phdr_size, ELF64.p_filesz, ELF32.phdr_size, ELF32.p_filesz), (56, 32, 32, 16));
        assert_eq!((ELF64.sym_size, ELF64.st_info, ELF64.st_other), (24, 4, 5));
        assert_eq!((ELF32.sym_size, ELF32.st_info, ELF32.st_other), (16, 12, 13));
        assert_eq!((ELF64.dyn_size, ELF32.dyn_size, ELF64.rel_size, ELF32.rel_size), (16, 8, 16, 8));
    }
}
