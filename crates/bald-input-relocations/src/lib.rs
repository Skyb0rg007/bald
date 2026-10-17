//! Normalize ELF relocation tables into the linker's checked RELA representation.

pub mod lazy;

use anyhow::{Context, Result, bail};
use bald_elf_abi::{Rela, Shdr};
use bald_elf_types::{SHF_ALLOC, SHT_CREL, SHT_REL, SHT_RELA};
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
    pub const fn empty() -> Self {
        Self {
            slots: &[],
            tables: &[],
        }
    }

    #[inline]
    pub fn get(self, section: usize) -> &'link [Rela] {
        match self.slots.get(section) {
            Some(&slot) if slot != 0 => self.tables[slot as usize - 1],
            _ => &[],
        }
    }
}

/// Section tables written in place: a prefix of a per-section-capacity arena
/// slice, whose unused tail is never touched.
struct TableBuilder<'link> {
    buf: &'link mut [std::mem::MaybeUninit<&'link [Rela]>],
    len: usize,
}

impl<'link> TableBuilder<'link> {
    /// Set `target`'s table, replacing one an earlier section installed.
    fn install(&mut self, slots: &mut [u32], target: usize, table: &'link [Rela]) {
        match slots[target] {
            0 => {
                self.buf[self.len].write(table);
                self.len += 1;
                slots[target] = self.len as u32;
            }
            slot => {
                self.buf[slot as usize - 1].write(table);
            }
        }
    }

    fn get(&self, slot: u32) -> &'link [Rela] {
        match slot {
            0 => &[],
            // SAFETY: a nonzero slot names an entry `install` wrote.
            slot => unsafe { self.buf[slot as usize - 1].assume_init() },
        }
    }

    fn finish(self) -> &'link [&'link [Rela]] {
        let written = &self.buf[..self.len];
        // SAFETY: `install` initialized every entry below `len`.
        unsafe {
            &*(written as *const [std::mem::MaybeUninit<&'link [Rela]>]
                as *const [&'link [Rela]])
        }
    }
}

fn is_relocation_table(sh_type: u32) -> bool {
    matches!(sh_type, SHT_RELA | SHT_CREL | SHT_REL)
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
    // Written with zeros rather than trusted to be zero: `install` reads a
    // slot before writing it, and reading a fresh page first maps the shared
    // zero page, so the write then copies it and flushes every CPU's TLB.
    let slots: &'link mut [u32] = storage.with_arena(|arena| arena.slice(sections.len(), 0u32));
    let mut tables = TableBuilder {
        buf: if has_relocations {
            storage.with_arena(|arena| arena.slice_uninit(sections.len()))
        } else {
            &mut []
        },
        len: 0,
    };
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
                    let count = bald_elf_crel::count(bytes).with_context(invalid)?;
                    let target = shdr.sh_info as usize;
                    if count > 0
                        && target < sections.len()
                        && sections[target].sh_flags & SHF_ALLOC == 0
                    {
                        // Non-allocated targets skip symbol validation (see
                        // above), so nothing needs the records before use.
                        lazy.retain(|table| table.target as usize != target);
                        tables.install(slots, target, &[]);
                        lazy.push(LazyRelocations::new(target as u32, bytes, count));
                        continue;
                    }
                    let out = storage.with_arena(|arena| arena.slice_uninit::<Rela>(count));
                    let max_symbol =
                        bald_elf_crel::decode_into(bytes, out).with_context(invalid)?;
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
            let Some(target_header) = sections.get(target).filter(|header| {
                target != 0 && !std::ptr::eq(*header, shdr) && !is_relocation_table(header.sh_type)
            }) else {
                bail!("{name}: relocation section names invalid target section {target}");
            };
            if target_header.sh_flags & SHF_ALLOC != 0 {
                // Allocated targets' offsets are proved here, once, so the
                // relocation scans and appliers can index by them unchecked.
                // A branch-free pass of maxima vectorizes; only a failure
                // searches for the culprit.
                let size = target_header.sh_size;
                let (max_symbol, max_offset) =
                    secrelas.iter().fold((0, 0), |(symbol, offset), r| {
                        (r.sym().max(symbol), offset.max(r.r_offset))
                    });
                if ((!symbols_checked && max_symbol >= nsyms) || max_offset > size)
                    && let Some(bad) = secrelas
                        .iter()
                        .find(|r| (!symbols_checked && r.sym() >= nsyms) || r.r_offset > size)
                {
                    let offset = bad.r_offset;
                    if offset > size {
                        bail!(
                            "{name}: relocation offset {offset:#x} is outside its {size}-byte section"
                        );
                    }
                    bail!(
                        "{name}: relocation references symbol {} but the table has {}",
                        bad.sym(),
                        nsyms
                    );
                }
                let previous = tables.get(slots[target]).len();
                alloc_rela_count -= previous;
                alloc_rela_count += secrelas.len();
            }
            tables.install(slots, target, secrelas);
        }
    }
    lazy.sort_unstable_by_key(|table| table.target);
    let lazy: &'link [LazyRelocations<'link>] = if lazy.is_empty() {
        &[]
    } else {
        // SAFETY: metadata teardown drops owned containers without reading borrowed input.
        unsafe { storage.retain_borrowed(lazy) }.as_slice()
    };
    let tables = tables.finish();
    Ok(Parsed {
        relas: RelaTables { slots, tables },
        alloc_rela_count,
        lazy,
    })
}
