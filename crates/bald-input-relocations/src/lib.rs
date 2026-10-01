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
    pub relas: RelaTables<'link>,
    pub alloc_rela_count: usize,
    pub lazy: &'link [LazyRelocations<'link>],
}

/// Each section's decoded relocations. Most sections have none (the RELA
/// sections themselves, groups, data), so a four-byte slot per section names
/// one of the few tables instead of every section holding a 16-byte slice.
#[derive(Clone, Copy)]
pub struct RelaTables<'link> {
    /// Per section: 0 for none, else one past its index in `tables`.
    slots: &'link [u32],
    tables: &'link [&'link [Rela]],
}

impl<'link> RelaTables<'link> {
    pub const EMPTY: Self = Self {
        slots: &[],
        tables: &[],
    };

    #[inline]
    pub fn get(self, section: usize) -> &'link [Rela] {
        match self.slots.get(section) {
            Some(&slot) if slot != 0 => self.tables[slot as usize - 1],
            _ => &[],
        }
    }
}

/// Set `target`'s table, replacing one an earlier section installed.
fn install<'link>(
    slots: &mut [u32],
    tables: &mut Vec<&'link [Rela]>,
    target: usize,
    table: &'link [Rela],
) {
    match slots[target] {
        0 => {
            tables.push(table);
            slots[target] = tables.len() as u32;
        }
        slot => tables[slot as usize - 1] = table,
    }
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
    // up front only for relocations targeting SHF_ALLOC sections: those
    // feed the scan/layout fast paths that index `symbols`/`values` by
    // `rela.sym()` without bounds checks. Non-alloc targets (mostly DWARF
    // relocations on a -g link) are exempt: their consumers
    // (`apply_relocations`, gc's `target_of`, the -r rewriter) each
    // bounds-check per relocation anyway.
    let slots: &'link mut [u32] = storage.with_arena(|arena| {
        // SAFETY: one u32 is smaller than the corresponding Shdr in the
        // already-valid section table.
        unsafe { arena.slice_zeroed_trusted_len(sections.len()) }
    });
    let mut tables: Vec<&'link [Rela]> = Vec::new();
    let mut alloc_rela_count = 0usize;
    let mut lazy: Vec<LazyRelocations<'link>> = Vec::new();
    let nsyms = symbol_count as u32;
    if has_relocations {
        for shdr in sections {
            // Whether the arm already proved every symbol index in range.
            let (secrelas, symbols_checked): (&'link [Rela], bool) = match shdr.sh_type {
                SHT_RELA => {
                    let bytes = bald_binary_read::slice_u64(data, shdr.sh_offset, shdr.sh_size)
                        .with_context(|| format!("{name}: bad relocation section"))?;
                    if bytes.len() % size_of::<Rela>() != 0 {
                        bail!("{name}: truncated RELA record");
                    }
                    let relocations = match bytemuck::try_cast_slice(bytes) {
                        Ok(relocations) => relocations,
                        Err(_) => bytemuck::cast_slice(
                            storage.with_arena(|arena| arena.aligned_copy(bytes)),
                        ),
                    };
                    (relocations, false)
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
                        install(slots, &mut tables, target, &[]);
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
                    (decoded, true)
                }
                _ => continue,
            };
            let target = shdr.sh_info as usize;
            lazy.retain(|table| table.target as usize != target);
            let Some(target_header) = sections.get(target) else {
                continue;
            };
            if target_header.sh_flags & SHF_ALLOC != 0 {
                if !symbols_checked && let Some(bad) = secrelas.iter().find(|r| r.sym() >= nsyms) {
                    bail!(
                        "{name}: relocation references symbol {} but the table has {}",
                        bad.sym(),
                        nsyms
                    );
                }
                let previous = match slots[target] {
                    0 => 0,
                    slot => tables[slot as usize - 1].len(),
                };
                alloc_rela_count -= previous;
                alloc_rela_count += secrelas.len();
            }
            install(slots, &mut tables, target, secrelas);
        }
    }
    lazy.sort_unstable_by_key(|table| table.target);
    let lazy: &'link [LazyRelocations<'link>] = if lazy.is_empty() {
        &[]
    } else {
        storage.retain(lazy).as_slice()
    };
    let tables = storage.with_arena(|arena| &*arena.copy_slice(&tables));
    Ok(Parsed {
        relas: RelaTables { slots, tables },
        alloc_rela_count,
        lazy,
    })
}
