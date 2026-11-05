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
        row[..4].copy_from_slice(&(strings.len() as u32).to_le_bytes());
        strings.extend_from_slice(name);
        strings.push(0);
        row[4] = binding << 4 | u8::from(section != 0);
        row[6..8].copy_from_slice(&section.to_le_bytes());
        if section == 0xfff2 {
            row[8..16].copy_from_slice(&8u64.to_le_bytes());
        }
        row[16..24].copy_from_slice(&u64::from(section != 0).to_le_bytes());
        entries.push(row);
    }
    let names_at = 64 + 5 * 64;
    let strings_at = names_at + section_names.len();
    let symbols_at = (strings_at + strings.len()).next_multiple_of(8);
    let data_at = symbols_at + entries.len() * 24;
    let mut bytes = vec![0; data_at + 8];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    bytes[16..18].copy_from_slice(&1u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[40..48].copy_from_slice(&64u64.to_le_bytes());
    bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
    bytes[58..60].copy_from_slice(&64u16.to_le_bytes());
    bytes[60..62].copy_from_slice(&5u16.to_le_bytes());
    bytes[62..64].copy_from_slice(&1u16.to_le_bytes());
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
        bytes[at..at + 4].copy_from_slice(&name.to_le_bytes());
        bytes[at + 4..at + 8].copy_from_slice(&kind.to_le_bytes());
        bytes[at + 8..at + 16].copy_from_slice(&flags.to_le_bytes());
        bytes[at + 24..at + 32].copy_from_slice(&(offset as u64).to_le_bytes());
        bytes[at + 32..at + 40].copy_from_slice(&(size as u64).to_le_bytes());
        bytes[at + 40..at + 44].copy_from_slice(&link.to_le_bytes());
        bytes[at + 44..at + 48].copy_from_slice(&info.to_le_bytes());
        bytes[at + 48..at + 56].copy_from_slice(&align.to_le_bytes());
        bytes[at + 56..at + 64].copy_from_slice(&entry.to_le_bytes());
    }
    bytes
}
