//! Where an image's debug map names its objects, which a patch renaming
//! them rewrites without reading the whole symbol table again.
use crate::DebugName;
use bald_binary_read::read_u32_le;

const N_SO: u8 = 0x64;
const N_OSO: u8 = 0x66;
const LC_SYMTAB: u32 = 0x2;

/// A debug-map name's hashes, as [`DebugName`] records them: of the whole
/// name, and of its path before an archive member's `(`.
pub fn name_hashes(name: &[u8]) -> (u64, u64) {
    let path = name.iter().position(|&byte| byte == b'(').unwrap_or(name.len());
    (bald_input_fingerprint::probe_hash(name), bald_input_fingerprint::probe_hash(&name[..path]))
}

/// Each `N_OSO` and `N_SO` name among `symbols`, an `LC_SYMTAB`'s entries
/// whose string table ends at file offset `end`, read by `name_at` from a
/// file offset.
pub fn find(
    symbols: &[u8],
    stroff: usize,
    end: usize,
    mut name_at: impl FnMut(usize, usize) -> Option<Vec<u8>>,
) -> Option<Vec<DebugName>> {
    (symbols.as_chunks::<16>().0.iter())
        .filter(|symbol| matches!(symbol[4], N_OSO | N_SO))
        .map(|symbol| {
            let at = stroff + u32::from_le_bytes(symbol[..4].try_into().unwrap_or_default()) as usize;
            let (whole, path) = name_hashes(&name_at(at, end)?);
            Some(DebugName { at: (at as u64) << 1 | u64::from(symbol[4] == N_OSO), whole, path })
        })
        .collect()
}

/// [`find`] in `image`, a whole 64-bit image.
pub fn in_image(image: &[u8]) -> Option<Vec<DebugName>> {
    let header: bald_macho_types::MachHeader64 = bald_binary_read::pod(image, 0)?;
    let (at, _, _) =
        (bald_macho_read::command_iter(image, &header).ok()?).find(|(_, command, _)| command.cmd == LC_SYMTAB)?;
    let field = |offset: usize| read_u32_le(image, at + offset).map(|value| value as usize);
    let (symoff, nsyms, stroff, strsize) = (field(8)?, field(12)?, field(16)?, field(20)?);
    let symbols = image.get(symoff..symoff.checked_add(nsyms.checked_mul(16)?)?)?;
    let end = stroff.checked_add(strsize)?;
    let strings = image.get(..end)?;
    find(symbols, stroff, end, |at, end| {
        let name = strings.get(at..end)?;
        Some(name[..name.iter().position(|&byte| byte == 0).unwrap_or(name.len())].to_vec())
    })
}

#[cfg(test)]
mod tests {
    use super::{N_OSO, N_SO, in_image, name_hashes};

    #[test]
    fn finds_each_debug_map_name_where_the_string_table_holds_it() {
        let strings = b"\0/src/a.rs\0/out/lib.a(x.o)\0_main\0";
        let (symoff, stroff) = (32 + 24, 32 + 24 + 3 * 16);
        let mut image = Vec::new();
        for word in [bald_macho_types::MH_MAGIC_64, 0x0100_000c, 0, 2, 1, 24, 0, 0] {
            image.extend_from_slice(&word.to_le_bytes());
        }
        for word in [2, 24, symoff, 3, stroff, strings.len() as u32] {
            image.extend_from_slice(&word.to_le_bytes());
        }
        for (strx, kind) in [(1u32, N_SO), (11, N_OSO), (27, 0x0f)] {
            image.extend_from_slice(&strx.to_le_bytes());
            image.extend_from_slice(&[kind, 0, 0, 0]);
            image.extend_from_slice(&[0; 8]);
        }
        image.extend_from_slice(strings);
        let names = in_image(&image).unwrap();
        let found: Vec<_> = names.iter().map(|name| (name.at, (name.whole, name.path))).collect();
        let at = |strx: u64, oso: u64| (u64::from(stroff) + strx) << 1 | oso;
        assert_eq!(found, [(at(1, 0), name_hashes(b"/src/a.rs")), (at(11, 1), name_hashes(b"/out/lib.a(x.o)"))]);
        assert_eq!(name_hashes(b"/out/lib.a(x.o)").1, name_hashes(b"/out/lib.a").0);
        assert!(in_image(&image[..image.len() - 4]).is_none(), "a string table past the image's end");
    }
}
