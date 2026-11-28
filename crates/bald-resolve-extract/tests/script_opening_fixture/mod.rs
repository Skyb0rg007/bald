use bald_binary_read::endian::{ByteOrder, Le};
use bald_input_types::LazySym;

/// Real ELF64 native symbols: these fixtures exercise native backward fallback,
/// independently of the plugin's pre-codegen archive selection chronology.
pub fn image(symbols: &[LazySym<'_>]) -> Vec<u8> {
    let section_names = b"\0.shstrtab\0.strtab\0.symtab\0.data\0";
    let mut strings = vec![0u8];
    let mut entries = vec![[0u8; 24]];
    for symbol in symbols {
        let (name, binding, section) = match symbol {
            LazySym::StrongUndef(name) => (*name, 1u8, 0u16),
            LazySym::WeakUndef(name) => (*name, 2, 0),
            LazySym::StrongDef(name) => (*name, 1, 4),
            LazySym::Def(name) => (*name, 2, 4),
            LazySym::Common(name) => (*name, 1, 0xfff2),
        };
        let mut row = [0u8; 24];
        Le::put_at(&mut row, 0, strings.len() as u32);
        strings.extend_from_slice(name);
        strings.push(0);
        row[4] = binding << 4 | u8::from(section != 0);
        Le::put_at::<u16>(&mut row, 6, section);
        if section == 0xfff2 {
            Le::put_at(&mut row, 8, 8u64);
        }
        Le::put_at(&mut row, 16, u64::from(section != 0));
        entries.push(row);
    }
    let names_at = 64 + 5 * 64;
    let strings_at = names_at + section_names.len();
    let symbols_at = (strings_at + strings.len()).next_multiple_of(8);
    let data_at = symbols_at + entries.len() * 24;
    let mut bytes = vec![0; data_at + 8];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    Le::put_at(&mut bytes, 16, 1u16);
    Le::put_at(&mut bytes, 18, 62u16);
    Le::put_at(&mut bytes, 20, 1u32);
    Le::put_at(&mut bytes, 40, 64u64);
    Le::put_at(&mut bytes, 52, 64u16);
    Le::put_at(&mut bytes, 58, 64u16);
    Le::put_at(&mut bytes, 60, 5u16);
    Le::put_at(&mut bytes, 62, 1u16);
    bytes[names_at..names_at + section_names.len()].copy_from_slice(section_names);
    bytes[strings_at..strings_at + strings.len()].copy_from_slice(&strings);
    for (index, row) in entries.iter().enumerate() {
        bytes[symbols_at + index * 24..symbols_at + (index + 1) * 24].copy_from_slice(row);
    }
    for (index, name, kind, flags, offset, size, link, info, align, entry) in [
        (1, 1u32, 3u32, 0u64, names_at, section_names.len(), 0u32, 0u32, 1u64, 0u64),
        (2, 11, 3, 0, strings_at, strings.len(), 0, 0, 1, 0),
        (3, 19, 2, 0, symbols_at, entries.len() * 24, 2, 1, 8, 24),
        (4, 27, 1, 3, data_at, 8, 0, 0, 8, 0),
    ] {
        let at = 64 + index * 64;
        Le::put_at::<u32>(&mut bytes, at, name);
        Le::put_at::<u32>(&mut bytes, at + 4, kind);
        Le::put_at::<u64>(&mut bytes, at + 8, flags);
        Le::put_at(&mut bytes, at + 24, offset as u64);
        Le::put_at(&mut bytes, at + 32, size as u64);
        Le::put_at::<u32>(&mut bytes, at + 40, link);
        Le::put_at::<u32>(&mut bytes, at + 44, info);
        Le::put_at::<u64>(&mut bytes, at + 48, align);
        Le::put_at::<u64>(&mut bytes, at + 56, entry);
    }
    bytes
}
