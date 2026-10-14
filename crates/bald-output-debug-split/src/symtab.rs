//! The symbol table across a rewrite that drops sections: each symbol's
//! section index follows its section to its new index, and the symbols of a
//! dropped section go with it, as `strip --strip-debug` removes them. The
//! relocation sections that index the table follow the symbols.

use anyhow::{Context, Result};
use bald_binary_read::slice_u64;
use bald_elf_section_table::Shdr;
use bald_elf_types::{
    SHF_ALLOC, SHN_LORESERVE, SHN_XINDEX, SHT_GROUP, SHT_REL, SHT_RELA, SHT_SYMTAB,
    SHT_SYMTAB_SHNDX,
};

const SYM_SIZE: usize = 24;

/// New contents for the sections a rewrite changes, by old index, with the
/// symbol table's new `sh_info` (its first non-local symbol).
pub struct Rewritten {
    pub bytes: Vec<Option<Vec<u8>>>,
    pub info: Vec<Option<u32>>,
}

/// Rewrite every kept SHT_SYMTAB in `kept` (old indices) for `new_index`,
/// where `dropped[i]` says section `i` is gone, with its SHT_SYMTAB_SHNDX
/// and the non-allocated relocation sections that use it.
pub fn rewrite_symbols(
    data: &[u8],
    shdrs: &[Shdr],
    kept: &[usize],
    dropped: &[bool],
    new_index: &[u32],
) -> Result<Rewritten> {
    let mut out = Rewritten {
        bytes: vec![None; shdrs.len()],
        info: vec![None; shdrs.len()],
    };
    for &table in kept {
        let sh = &shdrs[table];
        if sh.sh_type != SHT_SYMTAB || sh.sh_entsize != SYM_SIZE as u64 {
            continue;
        }
        let symbols = slice_u64(data, sh.sh_offset, sh.sh_size)
            .context("ELF symbol table is outside the image")?;
        let shndx_table = kept
            .iter()
            .copied()
            .find(|&i| shdrs[i].sh_type == SHT_SYMTAB_SHNDX && shdrs[i].sh_link as usize == table);
        let extended = shndx_table
            .map(|i| {
                slice_u64(data, shdrs[i].sh_offset, shdrs[i].sh_size)
                    .context("ELF extended section-index table is outside the image")
            })
            .transpose()?;
        // A loaded relocation section keeps its bytes where they are, so
        // the symbols it indexes cannot move: the dropped sections' symbols
        // then stay, undefined.
        let pinned = kept.iter().any(|&i| {
            matches!(shdrs[i].sh_type, SHT_REL | SHT_RELA)
                && shdrs[i].sh_link as usize == table
                && shdrs[i].sh_flags & SHF_ALLOC != 0
        });
        let count = symbols.len() / SYM_SIZE;
        let mut new_symbols = Vec::with_capacity(symbols.len());
        let mut new_extended = Vec::new();
        // Old symbol index -> new; 0 for one that is gone.
        let mut renumbered = vec![0u32; count];
        let mut locals = 0u32;
        for (index, symbol) in symbols.as_chunks::<SYM_SIZE>().0.iter().enumerate() {
            let shndx = u16::from_le_bytes([symbol[6], symbol[7]]);
            let xindex = extended
                .and_then(|table| table.get(index * 4..index * 4 + 4))
                .map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
            let section = match shndx {
                SHN_XINDEX => Some(xindex as usize),
                0 => None,
                _ if shndx >= SHN_LORESERVE => None,
                _ => Some(usize::from(shndx)),
            };
            let gone =
                index > 0 && section.is_some_and(|s| dropped.get(s).copied().unwrap_or(false));
            if gone && !pinned {
                continue;
            }
            let moved = if gone {
                Some(0)
            } else {
                section.and_then(|s| new_index.get(s).copied())
            };
            renumbered[index] = u32::try_from(new_symbols.len() / SYM_SIZE)
                .context("ELF symbol count exceeds u32")?;
            if (index as u64) < u64::from(sh.sh_info) {
                locals += 1;
            }
            let start = new_symbols.len();
            new_symbols.extend_from_slice(symbol);
            let mut new_xindex = xindex;
            match (shndx, moved) {
                (SHN_XINDEX, Some(to)) => new_xindex = to,
                (_, Some(to)) => {
                    let to = u16::try_from(to).context("ELF section index exceeds u16")?;
                    new_symbols[start + 6..start + 8].copy_from_slice(&to.to_le_bytes());
                }
                _ => {}
            }
            if extended.is_some() {
                new_extended.extend_from_slice(&new_xindex.to_le_bytes());
            }
        }
        if let Some(i) = shndx_table {
            out.bytes[i] = Some(new_extended);
        }
        out.info[table] = Some(locals);
        out.bytes[table] = Some(new_symbols);
        // The groups that name their signature by symbol index and their
        // members by section index; a dropped member leaves its group.
        for &group in kept {
            let g = &shdrs[group];
            if g.sh_type != SHT_GROUP || g.sh_link as usize != table {
                continue;
            }
            let body = slice_u64(data, g.sh_offset, g.sh_size)
                .context("ELF section group is outside the image")?;
            let mut bytes = body.get(..4).unwrap_or_default().to_vec();
            for m in body.get(4..).unwrap_or_default().as_chunks::<4>().0 {
                let m = u32::from_le_bytes(*m) as usize;
                if !dropped.get(m).copied().unwrap_or(false) {
                    let to = new_index.get(m).copied().unwrap_or(0);
                    bytes.extend_from_slice(&to.to_le_bytes());
                }
            }
            out.bytes[group] = Some(bytes);
            out.info[group] = renumbered.get(g.sh_info as usize).copied();
        }
        // The relocations that name these symbols by index.
        for &rel in kept {
            let r = &shdrs[rel];
            let entry = match r.sh_type {
                SHT_RELA => 24,
                SHT_REL => 16,
                _ => continue,
            };
            if r.sh_link as usize != table || r.sh_entsize != entry || r.sh_flags & SHF_ALLOC != 0 {
                continue;
            }
            let mut bytes = slice_u64(data, r.sh_offset, r.sh_size)
                .context("ELF relocation section is outside the image")?
                .to_vec();
            for reloc in bytes.chunks_exact_mut(entry as usize) {
                let info = u64::from_le_bytes(reloc[8..16].try_into().unwrap_or_default());
                let symbol = renumbered.get((info >> 32) as usize).copied().unwrap_or(0);
                let info = (u64::from(symbol) << 32) | (info & 0xffff_ffff);
                reloc[8..16].copy_from_slice(&info.to_le_bytes());
            }
            out.bytes[rel] = Some(bytes);
        }
    }
    Ok(out)
}
