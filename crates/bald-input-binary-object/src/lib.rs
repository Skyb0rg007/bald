//! The relocatable object synthesized for `-b binary` input bytes.
use bald_elf_abi::{Ehdr, Shdr, Sym};
use bald_elf_types::{
    ET_REL, EV_CURRENT, SHF_ALLOC, SHF_WRITE, SHN_ABS, SHT_PROGBITS, SHT_STRTAB, SHT_SYMTAB,
    STB_GLOBAL, STT_NOTYPE,
};
use bald_input_storage::LinkStorage;
pub fn binary_object<'link>(
    storage: &'link LinkStorage,
    path: &std::path::Path,
    data: &[u8],
    lld: bool,
) -> &'link [u8] {
    // ld's name mangling: the path as written, with everything that is not
    // alphanumeric turned into an underscore.
    let stem: String = path
        .as_os_str()
        .as_encoded_bytes()
        .iter()
        .copied()
        .map(|b| {
            if b.is_ascii_alphanumeric() {
                b as char
            } else {
                '_'
            }
        })
        .collect();
    let names = [
        format!("_binary_{stem}_start"),
        format!("_binary_{stem}_end"),
        format!("_binary_{stem}_size"),
    ];

    let mut strtab = vec![0u8];
    let mut name_offs = Vec::new();
    for n in &names {
        name_offs.push(strtab.len() as u32);
        strtab.extend_from_slice(n.as_bytes());
        strtab.push(0);
    }
    let mut shstrtab = vec![0u8];
    let mut sh_name = |text: &str| -> u32 {
        let off = shstrtab.len() as u32;
        shstrtab.extend_from_slice(text.as_bytes());
        shstrtab.push(0);
        off
    };
    let (n_data, n_symtab, n_strtab, n_shstrtab) = (
        sh_name(".data"),
        sh_name(".symtab"),
        sh_name(".strtab"),
        sh_name(".shstrtab"),
    );

    let size = data.len() as u64;
    // start and end bracket the content; size is the length itself, an
    // absolute symbol — which is why reading it takes the ADDRESS of
    // `_binary_..._size`, not its contents.
    let syms = [
        Sym {
            st_name: 0,
            st_info: 0,
            st_other: 0,
            st_shndx: 0,
            st_value: 0,
            st_size: 0,
        },
        Sym {
            st_name: name_offs[0],
            st_info: (STB_GLOBAL << 4) | STT_NOTYPE,
            st_other: 0,
            st_shndx: 1,
            st_value: 0,
            st_size: 0,
        },
        Sym {
            st_name: name_offs[1],
            st_info: (STB_GLOBAL << 4) | STT_NOTYPE,
            st_other: 0,
            st_shndx: 1,
            st_value: size,
            st_size: 0,
        },
        Sym {
            st_name: name_offs[2],
            st_info: (STB_GLOBAL << 4) | STT_NOTYPE,
            st_other: 0,
            st_shndx: SHN_ABS,
            st_value: size,
            st_size: 0,
        },
    ];

    let ehdr_size = std::mem::size_of::<Ehdr>() as u64;
    let shdr_size = std::mem::size_of::<Shdr>() as u64;
    let align8 = |v: u64| (v + 7) & !7;
    let data_off = ehdr_size;
    let symtab_off = align8(data_off + size);
    let symtab_size = (syms.len() * std::mem::size_of::<Sym>()) as u64;
    let strtab_off = symtab_off + symtab_size;
    let shstrtab_off = strtab_off + strtab.len() as u64;
    let shoff = align8(shstrtab_off + shstrtab.len() as u64);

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
        e_shoff: shoff,
        e_flags: 0,
        e_ehsize: ehdr_size as u16,
        e_phentsize: 0,
        e_phnum: 0,
        e_shentsize: shdr_size as u16,
        e_shnum: 5,
        e_shstrndx: 4,
    };
    let empty = Shdr {
        sh_name: 0,
        sh_type: 0,
        sh_flags: 0,
        sh_addr: 0,
        sh_offset: 0,
        sh_size: 0,
        sh_link: 0,
        sh_info: 0,
        sh_addralign: 0,
        sh_entsize: 0,
    };
    let shdrs = [
        empty,
        Shdr {
            sh_name: n_data,
            sh_type: SHT_PROGBITS,
            sh_flags: SHF_ALLOC | SHF_WRITE,
            sh_offset: data_off,
            sh_size: size,
            sh_addralign: if lld { 8 } else { 1 },
            ..empty
        },
        Shdr {
            sh_name: n_symtab,
            sh_type: SHT_SYMTAB,
            sh_offset: symtab_off,
            sh_size: symtab_size,
            sh_link: 3,
            sh_info: 1, // one local (the null entry)
            sh_addralign: 8,
            sh_entsize: std::mem::size_of::<Sym>() as u64,
            ..empty
        },
        Shdr {
            sh_name: n_strtab,
            sh_type: SHT_STRTAB,
            sh_offset: strtab_off,
            sh_size: strtab.len() as u64,
            sh_addralign: 1,
            ..empty
        },
        Shdr {
            sh_name: n_shstrtab,
            sh_type: SHT_STRTAB,
            sh_offset: shstrtab_off,
            sh_size: shstrtab.len() as u64,
            sh_addralign: 1,
            ..empty
        },
    ];

    let mut out = vec![0u8; (shoff + shdrs.len() as u64 * shdr_size) as usize];
    out[..ehdr_size as usize].copy_from_slice(bytemuck::bytes_of(&ehdr));
    out[data_off as usize..][..data.len()].copy_from_slice(data);
    out[symtab_off as usize..][..symtab_size as usize].copy_from_slice(bytemuck::cast_slice(&syms));
    out[strtab_off as usize..][..strtab.len()].copy_from_slice(&strtab);
    out[shstrtab_off as usize..][..shstrtab.len()].copy_from_slice(&shstrtab);
    out[shoff as usize..].copy_from_slice(bytemuck::cast_slice(&shdrs));
    storage.retain(out).as_slice()
}
