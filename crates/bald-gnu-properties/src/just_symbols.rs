//! The program properties of `--just-symbols` files, which take part in the
//! merge although none of their sections is linked.
use crate::metadata;

/// Each `--just-symbols` file's name and 4-byte properties. GNU ld reads
/// the file's `.note.gnu.property` as an object's; ld.lld parses no
/// sections of such a file, so it contributes none.
pub fn read<'a>(
    paths: &'a [String],
    lld: bool,
    four_byte: impl Fn(u32) -> bool + Copy,
    diagnostics: &bald_args_diagnostics::Diagnostics,
) -> Vec<(&'a str, Vec<(u32, u32)>)> {
    paths
        .iter()
        .map(|path| {
            let properties = if lld {
                Vec::new()
            } else {
                std::fs::read(path)
                    .ok()
                    .and_then(|data| {
                        let (note, align, big, elf32) = property_note(&data)?;
                        let read = metadata::read(note, big, elf32, align, false, four_byte, false);
                        Some(read.map(|(words, _)| words).unwrap_or_else(|corrupt| {
                            diagnostics.warn(format_args!("{path}: {corrupt}"));
                            Vec::new()
                        }))
                    })
                    .unwrap_or_default()
            };
            (path.as_str(), properties)
        })
        .collect()
}

/// The `.note.gnu.property` bytes of an ELF file, with the section's
/// alignment, byte order and class; `None` for a file without one or one
/// whose headers do not hold together (the symbol reader reports those).
fn property_note(data: &[u8]) -> Option<(&[u8], u64, bool, bool)> {
    if data.get(..4)? != b"\x7fELF" {
        return None;
    }
    let (elf32, big) = (*data.get(4)? == 1, *data.get(5)? == 2);
    let bytes = |at: usize, len: usize| -> Option<u64> {
        let field = data.get(at..at.checked_add(len)?)?;
        let mut value = 0u64;
        for index in 0..len {
            let byte = field[if big { index } else { len - 1 - index }];
            value = value << 8 | u64::from(byte);
        }
        Some(value)
    };
    let word = if elf32 { 4 } else { 8 };
    let (shoff, sizes) = if elf32 { (0x20, 0x2e) } else { (0x28, 0x3a) };
    let shoff = usize::try_from(bytes(shoff, word)?).ok()?;
    let entsize = usize::try_from(bytes(sizes, 2)?).ok()?;
    let count = usize::try_from(bytes(sizes + 2, 2)?).ok()?;
    let names = usize::try_from(bytes(sizes + 4, 2)?).ok()?;
    // (name, offset, size, alignment) of header `index`.
    let header = |index: usize| -> Option<(u64, u64, u64, u64)> {
        let at = shoff.checked_add(index.checked_mul(entsize)?)?;
        let field = |offset32: usize, offset64: usize, len: usize| {
            bytes(at + if elf32 { offset32 } else { offset64 }, len)
        };
        Some((
            field(0, 0, 4)?,
            field(0x10, 0x18, word)?,
            field(0x14, 0x20, word)?,
            field(0x20, 0x30, word)?,
        ))
    };
    let (_, table, table_size, _) = header(names)?;
    let table = data.get(usize::try_from(table).ok()?..)?;
    let table = table.get(..usize::try_from(table_size).ok()?)?;
    (1..count).find_map(|index| {
        let (name, offset, size, align) = header(index)?;
        let name = table.get(usize::try_from(name).ok()?..)?;
        if !name.starts_with(b".note.gnu.property\0") {
            return None;
        }
        let start = usize::try_from(offset).ok()?;
        let end = start.checked_add(usize::try_from(size).ok()?)?;
        Some((data.get(start..end)?, align, big, elf32))
    })
}
