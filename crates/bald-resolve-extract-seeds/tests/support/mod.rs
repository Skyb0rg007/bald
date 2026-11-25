//! Shared-object images for extraction-seed tests.

/// An x86-64 DSO defining `hook`, optionally with a `missing` reference
/// before or after the definition in its dynamic symbol table.
pub fn library_image(reference_first: Option<bool>) -> Vec<u8> {
    let strings = b"\0hook\0missing\0";
    let count = if reference_first.is_some() { 3 } else { 2 };
    let symtab = 336;
    let text = symtab + count * 24;
    let mut data = vec![0; text + 1];
    data[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    data[16..18].copy_from_slice(&3u16.to_le_bytes());
    data[18..20].copy_from_slice(&62u16.to_le_bytes());
    data[20..24].copy_from_slice(&1u32.to_le_bytes());
    data[40..48].copy_from_slice(&64u64.to_le_bytes());
    data[52..54].copy_from_slice(&64u16.to_le_bytes());
    data[58..60].copy_from_slice(&64u16.to_le_bytes());
    data[60..62].copy_from_slice(&4u16.to_le_bytes());
    data[320..320 + strings.len()].copy_from_slice(strings);
    data[text] = 0xc3;
    for (section, kind, flags, offset, size, link, entry) in [
        (1, 3u32, 0u64, 320, strings.len(), 0u32, 0u64),
        (2, 11, 2, symtab, count * 24, 1, 24),
        (3, 1, 6, text, 1, 0, 0),
    ] {
        let at = 64 + section * 64;
        data[at + 4..at + 8].copy_from_slice(&kind.to_le_bytes());
        data[at + 8..at + 16].copy_from_slice(&flags.to_le_bytes());
        data[at + 24..at + 32].copy_from_slice(&(offset as u64).to_le_bytes());
        data[at + 32..at + 40].copy_from_slice(&(size as u64).to_le_bytes());
        data[at + 40..at + 44].copy_from_slice(&link.to_le_bytes());
        data[at + 48..at + 56].copy_from_slice(&1u64.to_le_bytes());
        data[at + 56..at + 64].copy_from_slice(&entry.to_le_bytes());
    }
    let definition = if reference_first == Some(true) { 2 } else { 1 };
    let at = symtab + definition * 24;
    data[at..at + 4].copy_from_slice(&1u32.to_le_bytes());
    data[at + 4] = 0x12;
    data[at + 6..at + 8].copy_from_slice(&3u16.to_le_bytes());
    data[at + 16..at + 24].copy_from_slice(&1u64.to_le_bytes());
    if reference_first.is_some() {
        let at = symtab + (3 - definition) * 24;
        data[at..at + 4].copy_from_slice(&6u32.to_le_bytes());
        data[at + 4] = 0x10;
    }
    data
}
