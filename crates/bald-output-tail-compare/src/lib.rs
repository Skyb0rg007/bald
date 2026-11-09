//! Exact little-endian table-unit checks before the canonical tail writer.
use bald_elf_abi::{Elf32RangeError, Sym, Sym32};
use bald_elf_types::SHN_XINDEX;

/// Pure check of a fully planned unit. False leaves the ordinary writer
/// responsible for the whole unit. Every successful comparison encodes and
/// validates each record; cached output never supplies symbol values.
pub fn unchanged(
    entries: &[(Sym, &[u8])],
    symbols: &[u8],
    names: &[u8],
    extended: Option<&[u8]>,
    string_offset: usize,
    class32: bool,
) -> Result<bool, Elf32RangeError> {
    compare::<false>(entries, symbols, names, extended, string_offset, class32)
}
/// Generated unnamed section-symbol units refer to the table's leading NUL.
pub fn unnamed(
    entries: &[(Sym, &[u8])],
    symbols: &[u8],
    names: &[u8],
    extended: Option<&[u8]>,
    string_offset: usize,
    class32: bool,
) -> Result<bool, Elf32RangeError> {
    compare::<true>(entries, symbols, names, extended, string_offset, class32)
}
fn compare<const UNNAMED: bool>(
    entries: &[(Sym, &[u8])],
    symbols: &[u8],
    names: &[u8],
    extended: Option<&[u8]>,
    string_offset: usize,
    class32: bool,
) -> Result<bool, Elf32RangeError> {
    let stride = if class32 { 16 } else { 24 };
    if entries.len().checked_mul(stride) != Some(symbols.len()) {
        return Ok(false);
    }
    let mut position = 0usize;
    for (index, &(mut symbol, name)) in entries.iter().enumerate() {
        let section_index = symbol.st_name;
        symbol.st_name = if UNNAMED {
            0
        } else {
            string_offset
                .checked_add(position)
                .and_then(|offset| u32::try_from(offset).ok())
                .ok_or_else(|| Elf32RangeError::new("symbol-name offset"))?
        };
        let narrow = class32.then(|| Sym32::try_from(&symbol)).transpose()?;
        let bytes = narrow.as_ref().map_or_else(|| bytemuck::bytes_of(&symbol), bytemuck::bytes_of);
        if symbols.get(index * stride..(index + 1) * stride) != Some(bytes) {
            return Ok(false);
        }
        if symbol.st_shndx == SHN_XINDEX
            && let Some(indices) = extended
            && indices.get(index * 4..(index + 1) * 4) != Some(section_index.to_le_bytes().as_slice())
        {
            return Ok(false);
        }
        let Some(end) = position.checked_add(name.len()) else {
            return Ok(false);
        };
        if names.get(position..end) != Some(name) || names.get(end) != Some(&0) {
            return Ok(false);
        }
        let Some(next) = end.checked_add(1) else {
            return Ok(false);
        };
        position = next;
    }
    Ok(position == names.len())
}

#[cfg(test)]
mod tests {
    use super::{unchanged, unnamed};
    use bald_elf_abi::{Sym, Sym32};
    use bald_elf_types::SHN_XINDEX;
    use bytemuck::Zeroable;

    #[test]
    fn exact_records_names_and_nuls_are_all_required() {
        for class32 in [false, true] {
            let entries = [(Sym::zeroed(), b"x".as_slice())];
            let mut bytes = vec![0; if class32 { 16 } else { 24 }];
            bytes[0] = 1;
            assert!(unchanged(&entries, &bytes, b"x\0", None, 1, class32).unwrap());
            assert!(!unchanged(&entries, &bytes, b"y\0", None, 1, class32).unwrap());
            assert!(!unchanged(&entries, &bytes, b"x!", None, 1, class32).unwrap());
            assert!(!unchanged(&entries, &bytes, b"x\0!", None, 1, class32).unwrap());
            assert!(!unchanged(&entries, &bytes[..bytes.len() - 1], b"x\0", None, 1, class32).unwrap());
            bytes[1] = 1;
            assert!(!unchanged(&entries, &bytes, b"x\0", None, 1, class32).unwrap());
        }
    }

    #[test]
    fn matching_still_checks_narrowing_and_name_offsets() {
        let mut bytes = [0; 16];
        bytes[0] = 1;
        let mut sym = Sym::zeroed();
        sym.st_value = 1u64 << 32;
        assert!(unchanged(&[(sym, b"x")], &bytes, b"x\0", None, 1, true).is_err());
        if let Ok(too_large) = usize::try_from(u64::from(u32::MAX) + 1) {
            assert!(unchanged(&[(Sym::zeroed(), b"x")], &bytes, b"x\0", None, too_large, true).is_err());
        }
    }

    #[test]
    fn extended_section_indices_keep_the_original_section_identity() {
        let mut sym = Sym::zeroed();
        sym.st_name = 0x1234;
        sym.st_shndx = SHN_XINDEX;
        let mut bytes = [0; 24];
        bytes[0] = 1;
        bytes[6] = 0xff;
        bytes[7] = 0xff;
        let entries = [(sym, b"x".as_slice())];
        assert!(unchanged(&entries, &bytes, b"x\0", Some(&[0x34, 0x12, 0, 0]), 1, false).unwrap());
        assert!(!unchanged(&entries, &bytes, b"x\0", Some(&[0, 0, 0, 0]), 1, false).unwrap());
        assert!(!unchanged(&entries, &bytes, b"x\0", Some(&[]), 1, false).unwrap());
    }
    #[test]
    fn unnamed_section_units_keep_the_extended_section_identity() {
        for class32 in [false, true] {
            let mut symbol = Sym::zeroed();
            symbol.st_name = 0x10001;
            symbol.st_info = bald_elf_types::STT_SECTION;
            symbol.st_shndx = SHN_XINDEX;
            let entries = [(symbol, b"".as_slice())];
            symbol.st_name = 0;
            let bytes = if class32 {
                bytemuck::bytes_of(&Sym32::try_from(&symbol).unwrap()).to_vec()
            } else {
                bytemuck::bytes_of(&symbol).to_vec()
            };
            let indices = 0x10001u32.to_le_bytes();
            assert!(unnamed(&entries, &bytes, b"\0", Some(&indices), 17, class32).unwrap());
            assert!(!unchanged(&entries, &bytes, b"\0", Some(&indices), 17, class32).unwrap());
            assert!(!unnamed(&entries, &bytes, b"\0", Some(&[0; 4]), 17, class32).unwrap());
            assert!(!unnamed(&entries, &bytes, b"x", Some(&indices), 17, class32).unwrap());
        }
    }
}
