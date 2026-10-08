//! A relocatable object that only defines absolute symbols: what an implicit
//! linker script's `name = value;` lines amount to. GNU ld adds such a
//! script's assignments to the link (glibc's tests give a shared library an
//! absolute symbol this way); an object carrying them lets everything
//! downstream treat the definitions like any other input's.

use bald_elf::{ET_REL, EV_CURRENT, SHN_ABS, SHT_STRTAB, SHT_SYMTAB, STB_GLOBAL, STT_NOTYPE};
use bald_elf_abi::{Ehdr, Shdr, Sym};

/// One definition: its name, value and whether it is hidden.
pub struct Absolute<'a> {
    pub name: &'a str,
    pub value: u64,
    pub hidden: bool,
}

/// The bytes of an ELF64 little-endian relocatable object defining
/// `symbols` as global absolute symbols. `e_machine` is 0, as for a
/// `-b binary` wrapper: the values have no architecture.
pub fn object(symbols: &[Absolute<'_>]) -> Vec<u8> {
    let mut strtab = vec![0u8];
    let mut syms = vec![Sym {
        st_name: 0,
        st_info: 0,
        st_other: 0,
        st_shndx: 0,
        st_value: 0,
        st_size: 0,
    }];
    for symbol in symbols {
        syms.push(Sym {
            st_name: strtab.len() as u32,
            st_info: (STB_GLOBAL << 4) | STT_NOTYPE,
            // STV_HIDDEN.
            st_other: if symbol.hidden { 2 } else { 0 },
            st_shndx: SHN_ABS,
            st_value: symbol.value,
            st_size: 0,
        });
        strtab.extend_from_slice(symbol.name.as_bytes());
        strtab.push(0);
    }
    let shstrtab = b"\0.symtab\0.strtab\0.shstrtab\0";
    let ehdr_size = std::mem::size_of::<Ehdr>();
    let symtab_size = syms.len() * std::mem::size_of::<Sym>();
    let strtab_off = ehdr_size + symtab_size;
    let shstrtab_off = strtab_off + strtab.len();
    let shoff = (shstrtab_off + shstrtab.len()).next_multiple_of(8);
    let shdr = |sh_name, sh_type, sh_offset: usize, sh_size: usize, sh_link, sh_info| Shdr {
        sh_name,
        sh_type,
        sh_flags: 0,
        sh_addr: 0,
        sh_offset: sh_offset as u64,
        sh_size: sh_size as u64,
        sh_link,
        sh_info,
        sh_addralign: if sh_type == SHT_SYMTAB { 8 } else { 1 },
        sh_entsize: if sh_type == SHT_SYMTAB {
            std::mem::size_of::<Sym>() as u64
        } else {
            0
        },
    };
    let shdrs = [
        shdr(0, 0, 0, 0, 0, 0),
        // Every symbol but the null one is global: sh_info is 1.
        shdr(1, SHT_SYMTAB, ehdr_size, symtab_size, 2, 1),
        shdr(9, SHT_STRTAB, strtab_off, strtab.len(), 0, 0),
        shdr(17, SHT_STRTAB, shstrtab_off, shstrtab.len(), 0, 0),
    ];
    let mut ident = [0u8; 16];
    ident[..4].copy_from_slice(b"\x7fELF");
    ident[4] = 2; // ELFCLASS64
    ident[5] = 1; // ELFDATA2LSB
    ident[6] = EV_CURRENT;
    let ehdr = Ehdr {
        e_ident: ident,
        e_type: ET_REL,
        e_machine: 0,
        e_version: 1,
        e_entry: 0,
        e_phoff: 0,
        e_shoff: shoff as u64,
        e_flags: 0,
        e_ehsize: ehdr_size as u16,
        e_phentsize: 0,
        e_phnum: 0,
        e_shentsize: std::mem::size_of::<Shdr>() as u16,
        e_shnum: shdrs.len() as u16,
        e_shstrndx: 3,
    };
    let mut out = vec![0u8; shoff + std::mem::size_of_val(&shdrs)];
    out[..ehdr_size].copy_from_slice(bytemuck::bytes_of(&ehdr));
    out[ehdr_size..strtab_off].copy_from_slice(bytemuck::cast_slice(&syms));
    out[strtab_off..shstrtab_off].copy_from_slice(&strtab);
    out[shstrtab_off..][..shstrtab.len()].copy_from_slice(shstrtab);
    out[shoff..].copy_from_slice(bytemuck::cast_slice(&shdrs));
    out
}
