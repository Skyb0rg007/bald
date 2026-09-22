//! Normalize ELF relocation tables into the linker's checked RELA representation.
mod crel;
pub mod lazy;
use anyhow::{Context, Result, bail};
use bald_elf::{SHF_ALLOC, SHT_CREL, SHT_RELA};
use bald_elf_abi::{Rela, Shdr};
use bald_input_storage::LinkStorage;
use lazy::LazyRelocations;

/// Parsed relocation tables: per-section decoded slices, the count of those
/// targeting SHF_ALLOC sections, and non-allocated CREL tables left encoded
/// (sorted by target; their `relas` slot is empty).
pub struct Parsed<'link> {
    pub relas: &'link [&'link [Rela]],
    pub alloc_rela_count: usize,
    pub lazy: &'link [LazyRelocations<'link>],
}

pub fn parse<'link>(
    storage: &'link LinkStorage,
    name: &str,
    data: &'link [u8],
    sections: &'link [Shdr],
    symbol_count: usize,
    has_relocations: bool,
) -> Result<Parsed<'link>> {
    // Map each section to its RELA section so relocation application can
    // find relocations in O(1) per section. Symbol indices are validated
    // up front ONLY for relocations targeting SHF_ALLOC sections: those
    // feed the scan/layout fast paths that index `symbols`/`values` by
    // `rela.sym()` without bounds checks. Non-alloc targets (the DWARF
    // relocation flood — 88% of all relocations on a -g C++ link) are
    // exempt: their only consumers (`apply_relocations`, gc's
    // `target_of`, the -r rewriter) each bounds-check per relocation
    // anyway, and eagerly streaming megabytes of debug relocation
    // records here just to re-check what the consumer checks measured
    // ~1M instructions and ~65k cache misses per link.
    // SAFETY: one slice pointer pair is smaller than the corresponding Shdr
    // in the already-valid section table.
    let relas: &'link mut [&'link [Rela]] = storage.with_arena(|arena| {
        // SAFETY: one slice pointer pair is smaller than the corresponding
        // Shdr in the already-valid section table.
        unsafe { arena.slice_trusted_len(sections.len(), &[] as &[Rela]) }
    });
    let mut alloc_rela_count = 0usize;
    let mut lazy: Vec<LazyRelocations<'link>> = Vec::new();
    let nsyms = symbol_count as u32;
    if has_relocations {
        for shdr in sections {
            let secrelas: &'link [Rela] = match shdr.sh_type {
                SHT_RELA => {
                    let bytes = bald_binary_read::slice_u64(data, shdr.sh_offset, shdr.sh_size)
                        .with_context(|| format!("{name}: bad relocation section"))?;
                    if bytes.len() % size_of::<Rela>() != 0 {
                        bail!("{name}: truncated RELA record");
                    }
                    match bytemuck::try_cast_slice(bytes) {
                        Ok(relocations) => relocations,
                        Err(_) => bytemuck::cast_slice(
                            storage.with_arena(|arena| arena.aligned_copy(bytes)),
                        ),
                    }
                }
                SHT_CREL => {
                    let bytes = bald_binary_read::slice_u64(data, shdr.sh_offset, shdr.sh_size)
                        .with_context(|| format!("{name}: bad CREL section"))?;
                    let invalid = || format!("{name}: invalid CREL relocation table");
                    let count = crel::count(bytes).with_context(invalid)?;
                    let target = shdr.sh_info as usize;
                    if count > 0
                        && target < sections.len()
                        && sections[target].sh_flags & SHF_ALLOC == 0
                    {
                        // Non-allocated targets skip symbol validation (see
                        // above), so nothing needs the records before use.
                        lazy.retain(|table| table.target as usize != target);
                        relas[target] = &[];
                        lazy.push(LazyRelocations::new(target as u32, bytes, count));
                        continue;
                    }
                    let out = storage.with_arena(|arena| arena.slice_uninit::<Rela>(count));
                    let max_symbol = crel::decode_into(bytes, out).with_context(invalid)?;
                    // SAFETY: decode_into initialized every record.
                    let decoded: &'link [Rela] = unsafe { &*(out as *mut [_] as *const [Rela]) };
                    if count > 0
                        && max_symbol >= nsyms
                        && target < sections.len()
                        && sections[target].sh_flags & SHF_ALLOC != 0
                    {
                        bail!(
                            "{name}: relocation references symbol {} but the table has {}",
                            decoded
                                .iter()
                                .find(|r| r.sym() >= nsyms)
                                .map_or(max_symbol, Rela::sym),
                            nsyms
                        );
                    }
                    if target < sections.len() {
                        if sections[target].sh_flags & SHF_ALLOC != 0 {
                            alloc_rela_count -= relas[target].len();
                            alloc_rela_count += decoded.len();
                        }
                        relas[target] = decoded;
                        lazy.retain(|table| table.target as usize != target);
                    }
                    continue;
                }
                _ => continue,
            };
            let target = shdr.sh_info as usize;
            lazy.retain(|table| table.target as usize != target);
            if target < sections.len()
                && sections[target].sh_flags & SHF_ALLOC != 0
                && let Some(bad) = secrelas.iter().find(|r| r.sym() >= nsyms)
            {
                bail!(
                    "{name}: relocation references symbol {} but the table has {}",
                    bad.sym(),
                    nsyms
                );
            }
            if target < sections.len() {
                if sections[target].sh_flags & SHF_ALLOC != 0 {
                    alloc_rela_count -= relas[target].len();
                    alloc_rela_count += secrelas.len();
                }
                relas[target] = secrelas;
            }
        }
    }
    lazy.sort_unstable_by_key(|table| table.target);
    let lazy: &'link [LazyRelocations<'link>] = if lazy.is_empty() {
        &[]
    } else {
        storage.retain(lazy).as_slice()
    };
    Ok(Parsed {
        relas: &*relas,
        alloc_rela_count,
        lazy,
    })
}
