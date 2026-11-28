//! Hand-built x86-64 ELF64 images for crate-level tests and benchmarks.
//!
//! These are raw byte fixtures: they deliberately avoid the linker's own
//! object writers so tests parse inputs produced independently of the code
//! they check.

use bald_binary_read::endian::{ByteOrder, Le};

/// Relocatable object with `.text`, `.symtab`, `.strtab` and `.shstrtab`.
/// Each `(name, undefined)` becomes a global `NOTYPE` symbol, undefined or
/// defined in `.text` at offset 0.
pub fn object_bytes(symbols: &[(&[u8], bool)]) -> Vec<u8> {
    let sections = b"\0.text\0.symtab\0.strtab\0.shstrtab\0";
    let mut strings = vec![0];
    let offsets: Vec<_> = symbols
        .iter()
        .map(|(name, _)| {
            let offset = strings.len() as u32;
            strings.extend_from_slice(name);
            strings.push(0);
            offset
        })
        .collect();
    let sym_size = (symbols.len() + 1) * 24;
    let str_at = 392 + sym_size;
    let names_at = str_at + strings.len();
    let mut bytes = vec![0; names_at + sections.len()];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    for (at, value) in [(16, 1u16), (18, 62), (52, 64), (58, 64), (60, 5), (62, 4)] {
        Le::put_at::<u16>(&mut bytes, at, value);
    }
    Le::put_at(&mut bytes, 20, 1u32);
    Le::put_at(&mut bytes, 40, 64u64);
    for (index, name, kind, offset, size, align) in [
        (1, 1u32, 1u32, 384u64, 4u64, 4u64),
        (2, 7, 2, 392, sym_size as u64, 8),
        (3, 15, 3, str_at as u64, strings.len() as u64, 1),
        (4, 23, 3, names_at as u64, sections.len() as u64, 1),
    ] {
        let at = 64 + index * 64;
        Le::put_at::<u32>(&mut bytes, at, name);
        Le::put_at::<u32>(&mut bytes, at + 4, kind);
        Le::put_at::<u64>(&mut bytes, at + 24, offset);
        Le::put_at::<u64>(&mut bytes, at + 32, size);
        Le::put_at::<u64>(&mut bytes, at + 48, align);
    }
    Le::put_at(&mut bytes, 136, 6u64);
    Le::put_at(&mut bytes, 232, 3u32);
    Le::put_at(&mut bytes, 236, 1u32);
    Le::put_at(&mut bytes, 248, 24u64);
    for (i, ((_, undefined), offset)) in symbols.iter().zip(offsets).enumerate() {
        let at = 392 + (i + 1) * 24;
        Le::put_at::<u32>(&mut bytes, at, offset);
        bytes[at + 4] = 0x10;
        Le::put_at(&mut bytes, at + 6, u16::from(!undefined));
    }
    bytes[str_at..names_at].copy_from_slice(&strings);
    bytes[names_at..].copy_from_slice(sections);
    bytes
}

/// Shared object whose dynamic symbol table defines `f3` and then `f1` in
/// `.text`, both global with symbol type and binding `st_info` (for example
/// `0x11` for objects or `0x12` for functions).
pub fn shared_image(st_info: u8) -> Vec<u8> {
    let strings = b"\0f3\0f1\0";
    let symbols = 320 + strings.len();
    let text = symbols + 72;
    let mut image = vec![0; text + 2];
    image[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    Le::put_at(&mut image, 16, 3u16);
    Le::put_at(&mut image, 18, 62u16);
    Le::put_at(&mut image, 20, 1u32);
    Le::put_at(&mut image, 40, 64u64);
    Le::put_at(&mut image, 52, 64u16);
    Le::put_at(&mut image, 58, 64u16);
    Le::put_at(&mut image, 60, 4u16);
    image[320..symbols].copy_from_slice(strings);
    for (section, kind, flags, offset, size, link, entry) in
        [(1, 3u32, 0u64, 320, strings.len(), 0u32, 0u64), (2, 11, 2, symbols, 72, 1, 24), (3, 1, 6, text, 2, 0, 0)]
    {
        let at = 64 + section * 64;
        Le::put_at::<u32>(&mut image, at + 4, kind);
        Le::put_at::<u64>(&mut image, at + 8, flags);
        Le::put_at(&mut image, at + 24, offset as u64);
        Le::put_at(&mut image, at + 32, size as u64);
        Le::put_at::<u32>(&mut image, at + 40, link);
        Le::put_at(&mut image, at + 48, 1u64);
        Le::put_at::<u64>(&mut image, at + 56, entry);
    }
    for (symbol, name) in [(1, 1u32), (2, 4u32)] {
        let at = symbols + symbol * 24;
        Le::put_at::<u32>(&mut image, at, name);
        image[at + 4] = st_info;
        Le::put_at(&mut image, at + 6, 3u16);
        Le::put_at(&mut image, at + 16, 1u64);
    }
    image[text..].copy_from_slice(&[0xc3, 0xc3]);
    image
}

/// Relocatable object with one absolute global symbol: `entry`, or, when
/// `slim`, `__gnu_lto_slim` beside an empty `.gnu.lto_.opts` section.
pub fn lto_opts_object(slim: bool) -> Vec<u8> {
    let names = b"\0.shstrtab\0.strtab\0.symtab\0.gnu.lto_.opts\0";
    let strings: &[u8] = if slim { b"\0__gnu_lto_slim\0" } else { b"\0entry\0" };
    let mut bytes = vec![0; 384];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    Le::put_at::<u16>(&mut bytes, 16, 1);
    Le::put_at::<u16>(&mut bytes, 18, 62);
    Le::put_at::<u32>(&mut bytes, 20, 1);
    Le::put_at::<u64>(&mut bytes, 40, 64);
    Le::put_at::<u16>(&mut bytes, 52, 64);
    Le::put_at::<u16>(&mut bytes, 58, 64);
    Le::put_at::<u16>(&mut bytes, 60, 5);
    Le::put_at::<u16>(&mut bytes, 62, 1);
    bytes.extend_from_slice(names);
    let strings_at = bytes.len();
    bytes.extend_from_slice(strings);
    bytes.resize(bytes.len().next_multiple_of(8), 0);
    let symbols_at = bytes.len();
    bytes.resize(symbols_at + 48, 0);
    Le::put_at::<u32>(&mut bytes, symbols_at + 24, 1);
    bytes[symbols_at + 28] = 0x10;
    Le::put_at::<u16>(&mut bytes, symbols_at + 30, 0xfff1);
    for (index, name, kind, offset, size) in [
        (1, 1, 3, 384, names.len()),
        (2, 11, 3, strings_at, strings.len()),
        (3, 19, 2, symbols_at, 48),
        (4, if slim { 27 } else { 0 }, 1, symbols_at + 48, 0),
    ] {
        let at = 64 + index * 64;
        Le::put_at::<u32>(&mut bytes, at, name);
        Le::put_at::<u32>(&mut bytes, at + 4, kind);
        Le::put_at::<u64>(&mut bytes, at + 24, offset as u64);
        Le::put_at::<u64>(&mut bytes, at + 32, size as u64);
        Le::put_at::<u64>(&mut bytes, at + 48, 1);
    }
    Le::put_at::<u32>(&mut bytes, 64 + 3 * 64 + 40, 2);
    Le::put_at::<u32>(&mut bytes, 64 + 3 * 64 + 44, 1);
    Le::put_at::<u64>(&mut bytes, 64 + 3 * 64 + 56, 24);
    bytes
}
