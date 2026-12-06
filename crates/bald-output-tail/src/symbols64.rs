// Native ELF64 symbol units without an extended-section-index table.
use bald_elf_abi::Sym;

/// Entries ahead of the copy whose names are fetched.
const NAME_AHEAD: usize = 16;

pub(super) fn write<const UNNAMED: bool>(
    entries: &[(Sym, &[u8])],
    symbols: &mut [u8],
    mut strings: &mut [u8],
    mut offset: usize,
) {
    // The caller checked 24 bytes per entry and the maximum absolute name
    // offset, and selected this path only without a SHN_XINDEX side table.
    let symbols: &mut [Sym] = bytemuck::cast_slice_mut(symbols);
    debug_assert_eq!(symbols.len(), entries.len());
    for (at, (&(mut symbol, name), destination)) in entries.iter().zip(symbols).enumerate() {
        // Names lie scattered through cold input string tables in output
        // order; request a later entry's name while this one copies.
        if let Some((_, ahead)) = entries.get(at + NAME_AHEAD) {
            bald_parallel_write::prefetch_read(*ahead);
        }
        let (output, rest) = strings.split_at_mut(name.len() + 1);
        strings = rest;
        symbol.st_name = if UNNAMED { 0 } else { offset as u32 };
        *destination = symbol;
        copy_name(name, &mut output[..name.len()]);
        output[name.len()] = 0;
        offset += name.len() + 1;
    }
}

/// [`write`] without the names, which `strtab_stage` writes.
pub(super) fn write_entries<const UNNAMED: bool>(entries: &[(Sym, &[u8])], symbols: &mut [u8], mut offset: usize) {
    let symbols: &mut [Sym] = bytemuck::cast_slice_mut(symbols);
    debug_assert_eq!(symbols.len(), entries.len());
    for (&(mut symbol, name), destination) in entries.iter().zip(symbols) {
        symbol.st_name = if UNNAMED { 0 } else { offset as u32 };
        *destination = symbol;
        offset += name.len() + 1;
    }
}

#[inline(always)]
fn copy_name(source: &[u8], destination: &mut [u8]) {
    let n = source.len();
    if n > 32 {
        let mut at = 0;
        while at + 16 < n {
            destination[at..at + 16].copy_from_slice(&source[at..at + 16]);
            at += 16;
        }
        destination[n - 16..].copy_from_slice(&source[n - 16..]);
    } else if n >= 16 {
        destination[..16].copy_from_slice(&source[..16]);
        destination[n - 16..].copy_from_slice(&source[n - 16..]);
    } else if n >= 8 {
        destination[..8].copy_from_slice(&source[..8]);
        destination[n - 8..].copy_from_slice(&source[n - 8..]);
    } else if n >= 4 {
        destination[..4].copy_from_slice(&source[..4]);
        destination[n - 4..].copy_from_slice(&source[n - 4..]);
    } else if n >= 2 {
        destination[..2].copy_from_slice(&source[..2]);
        destination[n - 2..].copy_from_slice(&source[n - 2..]);
    } else if n == 1 {
        destination[0] = source[0];
    }
}

#[cfg(test)]
mod tests {
    use super::write;
    use bald_elf_abi::Sym;
    use bytemuck::Zeroable;
    #[test]
    fn unnamed_units_use_zero_without_changing_the_named_writer() {
        let mut input = Sym::zeroed();
        input.st_info = bald_elf_types::STT_SECTION;
        input.st_shndx = 7;
        input.st_value = 0x1234;
        let mut symbols = [Sym::zeroed()];
        let mut strings = [0xff; 2];
        write::<true>(&[(input, b"")], bytemuck::cast_slice_mut(&mut symbols), &mut strings[..1], 17);
        assert_eq!((symbols[0].st_name, symbols[0].st_shndx, symbols[0].st_value), (0, 7, 0x1234));
        assert_eq!(strings[0], 0);
        write::<false>(&[(input, b"x")], bytemuck::cast_slice_mut(&mut symbols), &mut strings, 17);
        let name = symbols[0].st_name;
        assert_eq!(name, 17);
        assert_eq!(&strings, b"x\0");
    }
}
