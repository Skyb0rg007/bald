//! Symbol-free ownership anchors for groups whose IR members disappeared.
use anyhow::{Context, Result, ensure};
use bald_elf_abi::{Ehdr, Shdr, Sym};
use bald_elf_types::{SHN_LORESERVE, SHN_UNDEF, SHN_XINDEX, SHT_GROUP, SHT_PROGBITS, SHT_STRTAB, SHT_SYMTAB};
use bald_error::implementation::integer_context as int_context;
use bald_input_parse::parse_object;
use bald_input_storage::LinkStorage;
use bald_input_types::FileRef;
use bytemuck::Zeroable;

pub fn bytes(keys: &[&[u8]]) -> Result<Vec<u8>> {
    let count = keys.len().checked_add(5).context("LTO group-owner section count overflow")?;
    let count32 = u32::try_from(count).map_err(|e| int_context(e, "LTO group-owner section count exceeds u32"))?;
    let (strings_index, symbols_index, names_index) = (count32 - 3, count32 - 2, count32 - 1);
    let mut data = vec![0; 64];
    for _ in keys {
        data.extend_from_slice(&1u32.to_le_bytes());
    }
    let strings_at = data.len();
    data.push(0);
    let mut symbols = vec![Sym::zeroed()];
    for key in keys {
        ensure!(!key.contains(&0), "LTO COMDAT key contains NUL");
        let name = u32::try_from(data.len() - strings_at).map_err(|e| int_context(e, "LTO group names exceed u32"))?;
        data.extend_from_slice(key);
        data.push(0);
        // Local undefined signatures create no references or final symbol records.
        symbols.push(Sym {
            st_name: name.to_le(),
            st_info: 0,
            st_other: 0,
            st_shndx: SHN_UNDEF.to_le(),
            st_value: 0,
            st_size: 0,
        });
    }
    let strings_len = data.len() - strings_at;
    data.resize(data.len().next_multiple_of(8), 0);
    let symbols_at = data.len();
    data.extend_from_slice(bytemuck::cast_slice(&symbols));
    let names = b"\0.group\0.note.GNU-stack\0.strtab\0.symtab\0.shstrtab\0";
    let names_at = data.len();
    data.extend_from_slice(names);
    data.resize(data.len().next_multiple_of(8), 0);
    let headers_at = data.len();
    let name = |needle: &[u8]| names.windows(needle.len()).position(|part| part == needle).unwrap() as u32;
    let section = |label: &[u8], kind: u32, offset: usize, size: usize| Shdr {
        sh_name: name(label).to_le(),
        sh_type: kind.to_le(),
        sh_flags: 0,
        sh_addr: 0,
        sh_offset: (offset as u64).to_le(),
        sh_size: (size as u64).to_le(),
        sh_link: 0,
        sh_info: 0,
        sh_addralign: 1u64.to_le(),
        sh_entsize: 0,
    };
    let mut headers = Vec::with_capacity(count);
    let mut zero = Shdr::zeroed();
    if count >= SHN_LORESERVE as usize {
        zero.sh_size = (count as u64).to_le();
    }
    if names_index >= u32::from(SHN_LORESERVE) {
        zero.sh_link = names_index.to_le();
    }
    headers.push(zero);
    for (index, _) in keys.iter().enumerate() {
        headers.push(Shdr {
            sh_link: symbols_index.to_le(),
            sh_info: ((index + 1) as u32).to_le(),
            sh_addralign: 4u64.to_le(),
            sh_entsize: 4u64.to_le(),
            ..section(b".group\0", SHT_GROUP, 64 + index * 4, 4)
        });
    }
    headers.push(section(b".note.GNU-stack\0", SHT_PROGBITS, strings_at, 0));
    headers.push(section(b".strtab\0", SHT_STRTAB, strings_at, strings_len));
    headers.push(Shdr {
        sh_link: strings_index.to_le(),
        sh_info: ((keys.len() + 1) as u32).to_le(),
        sh_addralign: 8u64.to_le(),
        sh_entsize: 24u64.to_le(),
        ..section(b".symtab\0", SHT_SYMTAB, symbols_at, symbols.len() * 24)
    });
    headers.push(section(b".shstrtab\0", SHT_STRTAB, names_at, names.len()));
    data.extend_from_slice(bytemuck::cast_slice(&headers));
    let mut ident = [0; 16];
    ident[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    let header = Ehdr {
        e_ident: ident,
        e_type: 1u16.to_le(),
        e_machine: 0,
        e_version: 1u32.to_le(),
        e_entry: 0,
        e_phoff: 0,
        e_shoff: (headers_at as u64).to_le(),
        e_flags: 0,
        e_ehsize: 64u16.to_le(),
        e_phentsize: 0,
        e_phnum: 0,
        e_shentsize: 64u16.to_le(),
        e_shnum: if count >= SHN_LORESERVE as usize { 0 } else { (count as u16).to_le() },
        e_shstrndx: if names_index >= u32::from(SHN_LORESERVE) {
            SHN_XINDEX.to_le()
        } else {
            (names_index as u16).to_le()
        },
    };
    data[..64].copy_from_slice(bytemuck::bytes_of(&header));
    Ok(data)
}

pub fn holder<'link>(storage: &'link LinkStorage, keys: &[&[u8]]) -> Result<FileRef<'link>> {
    let data = storage.retain(bytes(keys)?);
    Ok(parse_object(storage, "<bald IR COMDAT owners>", data.as_slice())?)
}

/// Weak undefined records retain visibility when codegen removes the only IR
/// symbol carrying it. They supply no definition or strong extraction demand.
pub fn visibility_holder<'link>(storage: &'link LinkStorage, symbols: &[(&[u8], u8)]) -> Result<FileRef<'link>> {
    let names: Vec<_> = symbols.iter().map(|&(name, _)| name).collect();
    let mut data = bytes(&names)?;
    let headers = u64::from_le_bytes(data[40..48].try_into().unwrap()) as usize;
    let symtab = headers + (names.len() + 3) * 64;
    let table = u64::from_le_bytes(data[symtab + 24..symtab + 32].try_into().unwrap()) as usize;
    // The null record is the only local symbol.
    data[symtab + 44..symtab + 48].copy_from_slice(&1u32.to_le_bytes());
    for (index, &(_, visibility)) in symbols.iter().enumerate() {
        let symbol = table + (index + 1) * 24;
        data[symbol + 4] = 2 << 4; // STB_WEAK, STT_NOTYPE
        data[symbol + 5] = visibility;
        // This holder carries constraints, not COMDAT ownership.
        let group = headers + (index + 1) * 64;
        data[group + 4..group + 8].copy_from_slice(&0u32.to_le_bytes());
    }
    let data = storage.retain(data);
    Ok(parse_object(storage, "<bald IR visibility>", data.as_slice())?)
}
