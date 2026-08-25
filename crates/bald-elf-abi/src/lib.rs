//! Fixed-layout ELF records shared by readers and writers.

use bytemuck::{Pod, Zeroable};

const ELFCLASS32: u8 = 1;
const SHN_UNDEF: u16 = 0;
const SHN_ABS: u16 = 0xfff1;
const SHN_COMMON: u16 = 0xfff2;

#[derive(Clone, Copy, Debug, Pod, Zeroable)]
#[repr(C, packed)]
pub struct Ehdr {
    pub e_ident: [u8; 16],
    pub e_type: u16,
    pub e_machine: u16,
    pub e_version: u32,
    pub e_entry: u64,
    pub e_phoff: u64,
    pub e_shoff: u64,
    pub e_flags: u32,
    pub e_ehsize: u16,
    pub e_phentsize: u16,
    pub e_phnum: u16,
    pub e_shentsize: u16,
    pub e_shnum: u16,
    pub e_shstrndx: u16,
}

#[derive(Clone, Copy, Debug, Pod, Zeroable)]
#[repr(C, packed)]
pub struct Ehdr32 {
    pub e_ident: [u8; 16],
    pub e_type: u16,
    pub e_machine: u16,
    pub e_version: u32,
    pub e_entry: u32,
    pub e_phoff: u32,
    pub e_shoff: u32,
    pub e_flags: u32,
    pub e_ehsize: u16,
    pub e_phentsize: u16,
    pub e_phnum: u16,
    pub e_shentsize: u16,
    pub e_shnum: u16,
    pub e_shstrndx: u16,
}

#[derive(Clone, Copy, Debug, Pod, Zeroable)]
#[repr(C, packed)]
pub struct Shdr32 {
    pub sh_name: u32,
    pub sh_type: u32,
    pub sh_flags: u32,
    pub sh_addr: u32,
    pub sh_offset: u32,
    pub sh_size: u32,
    pub sh_link: u32,
    pub sh_info: u32,
    pub sh_addralign: u32,
    pub sh_entsize: u32,
}

#[derive(Clone, Copy, Debug, Pod, Zeroable)]
#[repr(C, packed)]
pub struct Phdr32 {
    pub p_type: u32,
    pub p_offset: u32,
    pub p_vaddr: u32,
    pub p_paddr: u32,
    pub p_filesz: u32,
    pub p_memsz: u32,
    pub p_flags: u32,
    pub p_align: u32,
}

#[derive(Clone, Copy, Debug, Pod, Zeroable)]
#[repr(C, packed)]
pub struct Sym32 {
    pub st_name: u32,
    pub st_value: u32,
    pub st_size: u32,
    pub st_info: u8,
    pub st_other: u8,
    pub st_shndx: u16,
}

#[derive(Clone, Copy, Debug, Pod, Zeroable)]
#[repr(C, packed)]
pub struct Rel32 {
    pub r_offset: u32,
    pub r_info: u32,
}

#[derive(Clone, Copy, Debug, Pod, Zeroable)]
#[repr(C, packed)]
pub struct Rela32 {
    pub r_offset: u32,
    pub r_info: u32,
    pub r_addend: i32,
}

#[derive(Clone, Copy, Debug, Pod, Zeroable)]
#[repr(C, packed)]
pub struct Dyn32 {
    pub d_tag: i32,
    pub d_val: u32,
}

pub const EHDR32_SIZE: u64 = 52;
pub const PHDR32_SIZE: u64 = 32;
pub const SHDR32_SIZE: u64 = 40;
pub const SYM32_SIZE: u64 = 16;
pub const REL32_SIZE: u64 = 8;
pub const RELA32_SIZE: u64 = 12;
pub const DYN32_SIZE: u64 = 8;

#[derive(Clone, Copy, Debug, Pod, Zeroable)]
#[repr(C, packed)]
pub struct Shdr {
    pub sh_name: u32,
    pub sh_type: u32,
    pub sh_flags: u64,
    pub sh_addr: u64,
    pub sh_offset: u64,
    pub sh_size: u64,
    pub sh_link: u32,
    pub sh_info: u32,
    pub sh_addralign: u64,
    pub sh_entsize: u64,
}

#[inline]
pub fn valid_section_header_entsize(shoff: u64, shentsize: u16) -> bool {
    (shoff == 0) | (shentsize as usize == std::mem::size_of::<Shdr>())
}

#[derive(Clone, Copy, Debug, Pod, Zeroable)]
#[repr(C)]
pub struct Chdr {
    pub ch_type: u32,
    pub ch_reserved: u32,
    pub ch_size: u64,
    pub ch_addralign: u64,
}

#[derive(Clone, Copy, Debug, Pod, Zeroable)]
#[repr(C, packed)]
pub struct Sym {
    pub st_name: u32,
    pub st_info: u8,
    pub st_other: u8,
    pub st_shndx: u16,
    pub st_value: u64,
    pub st_size: u64,
}

impl Sym {
    #[inline]
    pub fn binding(&self) -> u8 {
        self.st_info >> 4
    }

    #[inline]
    pub fn sym_type(&self) -> u8 {
        self.st_info & 0xf
    }

    #[inline]
    pub fn is_undef(&self) -> bool {
        self.st_shndx == SHN_UNDEF
    }

    #[inline]
    pub fn is_common(&self) -> bool {
        self.st_shndx == SHN_COMMON
    }

    #[inline]
    pub fn is_abs(&self) -> bool {
        self.st_shndx == SHN_ABS
    }
}

#[derive(Clone, Copy, Debug, Pod, Zeroable)]
#[repr(C, packed)]
pub struct Rela {
    pub r_offset: u64,
    pub r_info: u64,
    pub r_addend: i64,
}

impl Rela {
    #[inline]
    pub fn sym(&self) -> u32 {
        (self.r_info >> 32) as u32
    }

    #[inline]
    pub fn rtype(&self) -> u32 {
        self.r_info as u32
    }
}

#[derive(Clone, Copy, Debug, Pod, Zeroable)]
#[repr(C)]
pub struct Phdr {
    pub p_type: u32,
    pub p_flags: u32,
    pub p_offset: u64,
    pub p_vaddr: u64,
    pub p_paddr: u64,
    pub p_filesz: u64,
    pub p_memsz: u64,
    pub p_align: u64,
}

#[derive(Clone, Copy, Debug, Pod, Zeroable)]
#[repr(C)]
pub struct Dyn {
    pub d_tag: i64,
    pub d_val: u64,
}

impl From<&Ehdr> for Ehdr32 {
    fn from(e: &Ehdr) -> Ehdr32 {
        let mut ident = e.e_ident;
        ident[4] = ELFCLASS32;
        Ehdr32 {
            e_ident: ident,
            e_type: e.e_type,
            e_machine: e.e_machine,
            e_version: e.e_version,
            e_entry: e.e_entry as u32,
            e_phoff: e.e_phoff as u32,
            e_shoff: e.e_shoff as u32,
            e_flags: e.e_flags,
            e_ehsize: EHDR32_SIZE as u16,
            e_phentsize: if e.e_phnum == 0 {
                0
            } else {
                PHDR32_SIZE as u16
            },
            e_phnum: e.e_phnum,
            e_shentsize: if e.e_shentsize == 0 {
                0
            } else {
                SHDR32_SIZE as u16
            },
            e_shnum: e.e_shnum,
            e_shstrndx: e.e_shstrndx,
        }
    }
}

impl From<&Shdr> for Shdr32 {
    fn from(s: &Shdr) -> Shdr32 {
        Shdr32 {
            sh_name: s.sh_name,
            sh_type: s.sh_type,
            sh_flags: s.sh_flags as u32,
            sh_addr: s.sh_addr as u32,
            sh_offset: s.sh_offset as u32,
            sh_size: s.sh_size as u32,
            sh_link: s.sh_link,
            sh_info: s.sh_info,
            sh_addralign: s.sh_addralign as u32,
            sh_entsize: s.sh_entsize as u32,
        }
    }
}

impl From<&Phdr> for Phdr32 {
    fn from(p: &Phdr) -> Phdr32 {
        Phdr32 {
            p_type: p.p_type,
            p_offset: p.p_offset as u32,
            p_vaddr: p.p_vaddr as u32,
            p_paddr: p.p_paddr as u32,
            p_filesz: p.p_filesz as u32,
            p_memsz: p.p_memsz as u32,
            p_flags: p.p_flags,
            p_align: p.p_align as u32,
        }
    }
}

impl From<&Sym> for Sym32 {
    fn from(s: &Sym) -> Sym32 {
        Sym32 {
            st_name: s.st_name,
            st_value: s.st_value as u32,
            st_size: s.st_size as u32,
            st_info: s.st_info,
            st_other: s.st_other,
            st_shndx: s.st_shndx,
        }
    }
}

impl From<&Dyn> for Dyn32 {
    fn from(d: &Dyn) -> Dyn32 {
        Dyn32 {
            d_tag: d.d_tag as i32,
            d_val: d.d_val as u32,
        }
    }
}

impl From<&Rela> for Rel32 {
    fn from(r: &Rela) -> Rel32 {
        Rel32 {
            r_offset: r.r_offset as u32,
            r_info: (r.sym() << 8) | (r.rtype() & 0xff),
        }
    }
}

impl Rel32 {
    pub fn new(offset: u64, sym: u32, ty: u32) -> Rel32 {
        Rel32 {
            r_offset: offset as u32,
            r_info: (sym << 8) | (ty & 0xff),
        }
    }

    pub fn sym(&self) -> u32 {
        self.r_info >> 8
    }

    pub fn rel_type(&self) -> u32 {
        self.r_info & 0xff
    }
}
