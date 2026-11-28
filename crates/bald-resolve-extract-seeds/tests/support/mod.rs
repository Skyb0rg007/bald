//! Shared-object images for extraction-seed tests.

use bald_binary_read::endian::{ByteOrder, Le};
/// An x86-64 DSO defining `hook`, optionally with a `missing` reference
/// before or after the definition in its dynamic symbol table.
pub fn library_image(reference_first: Option<bool>) -> Vec<u8> {
    let strings = b"\0hook\0missing\0";
    let count = if reference_first.is_some() { 3 } else { 2 };
    let symtab = 336;
    let text = symtab + count * 24;
    let mut data = vec![0; text + 1];
    data[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    Le::put_at(&mut data, 16, 3u16);
    Le::put_at(&mut data, 18, 62u16);
    Le::put_at(&mut data, 20, 1u32);
    Le::put_at(&mut data, 40, 64u64);
    Le::put_at(&mut data, 52, 64u16);
    Le::put_at(&mut data, 58, 64u16);
    Le::put_at(&mut data, 60, 4u16);
    data[320..320 + strings.len()].copy_from_slice(strings);
    data[text] = 0xc3;
    for (section, kind, flags, offset, size, link, entry) in [
        (1, 3u32, 0u64, 320, strings.len(), 0u32, 0u64),
        (2, 11, 2, symtab, count * 24, 1, 24),
        (3, 1, 6, text, 1, 0, 0),
    ] {
        let at = 64 + section * 64;
        Le::put_at::<u32>(&mut data, at + 4, kind);
        Le::put_at::<u64>(&mut data, at + 8, flags);
        Le::put_at(&mut data, at + 24, offset as u64);
        Le::put_at(&mut data, at + 32, size as u64);
        Le::put_at::<u32>(&mut data, at + 40, link);
        Le::put_at(&mut data, at + 48, 1u64);
        Le::put_at::<u64>(&mut data, at + 56, entry);
    }
    let definition = if reference_first == Some(true) { 2 } else { 1 };
    let at = symtab + definition * 24;
    Le::put_at(&mut data, at, 1u32);
    data[at + 4] = 0x12;
    Le::put_at(&mut data, at + 6, 3u16);
    Le::put_at(&mut data, at + 16, 1u64);
    if reference_first.is_some() {
        let at = symtab + (3 - definition) * 24;
        Le::put_at(&mut data, at, 6u32);
        data[at + 4] = 0x10;
    }
    data
}
