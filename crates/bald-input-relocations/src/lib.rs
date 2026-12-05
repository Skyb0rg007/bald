use bald_binary_read::endian::{ByteOrder, Le};
mod decoded;
mod implicit;
pub mod lazy;
use anyhow::{Context, Result};
use bald_elf_abi::{Rela, Shdr};
use bald_elf_types::{SHF_ALLOC, SHT_CREL, SHT_LLVM_CALL_GRAPH_PROFILE, SHT_REL, SHT_RELA, SHT_SYMTAB};
use bald_error::implementation::message as msg;
use bald_input_storage::LinkStorage;
use bald_reloc_records::Relocations;
use lazy::LazyRelocations;
use rayon::iter::{IndexedParallelIterator, IntoParallelRefIterator};
/// Parsed relocation tables: per-section slices, allocated/note GC capacity,
/// and non-allocated CREL/profile REL tables left encoded
/// (sorted by target; their `relas` slot is empty).
pub struct Parsed<'link> {
    pub relas: RelaTables<'link>,
    pub alloc_rela_count: usize,
    pub lazy: &'link [LazyRelocations<'link>],
    pub allocated_ordered: bool,
}
/// Each section's decoded relocations. Most sections have none (the RELA
/// sections themselves, groups, data), so a four-byte slot per section names
/// one of the few tables instead of every section holding a 16-byte slice.
#[derive(Clone, Copy)]
pub struct RelaTables<'link> {
    /// Per section: 0 for none, else one past its index in `tables`.
    slots: &'link [u32],
    tables: &'link [Relocations<'link>],
    /// Allocated targets' tables are not proved in range yet: section GC's
    /// precompute reads every one of them anyway and proves them there (see
    /// [`check_deferred`]) before any scan or applier indexes by them.
    deferred: bool,
}
impl<'link> RelaTables<'link> {
    pub const fn empty() -> Self {
        Self { slots: &[], tables: &[], deferred: false }
    }
    /// A cold scanner probe with the original module and exactly one relocation.
    pub fn singleton(storage: &'link LinkStorage, count: usize, section: usize, rela: Rela) -> Self {
        Self::section(storage, count, section, &[rela])
    }
    /// An arena-owned replacement for one section in a cold, temporary module view.
    pub fn section(storage: &'link LinkStorage, count: usize, section: usize, rows: &[Rela]) -> Self {
        storage.with_arena(|arena| {
            let slots = arena.slice(count, 0u32);
            slots[section] = 1;
            let rows = arena.copy_slice(rows);
            let tables = arena.copy_slice(&[Relocations::Full(rows)]);
            Self { slots, tables, deferred: false }
        })
    }
    /// Replace a cold edited section while retaining every other table.
    pub fn replaced(self, storage: &'link LinkStorage, count: usize, section: usize, rows: &[Rela]) -> Self {
        storage.with_arena(|arena| {
            let slots = arena.slice(count, 0u32);
            slots[..self.slots.len()].copy_from_slice(self.slots);
            let mut tables = self.tables.to_vec();
            slots[section] = tables.len() as u32 + 1;
            tables.push(Relocations::Full(arena.copy_slice(rows)));
            Self { slots, tables: arena.copy_slice(&tables), deferred: self.deferred }
        })
    }
    /// Whether allocated targets' tables still need [`check_deferred`].
    #[inline]
    pub fn deferred_checks(self) -> bool {
        self.deferred
    }
    #[inline]
    pub fn get(self, section: usize) -> &'link Relocations<'link> {
        match self.slots.get(section) {
            Some(&slot) if slot != 0 => &self.tables[slot as usize - 1],
            _ => &Relocations::Full(&[]),
        }
    }
}
/// Section tables written into an arena slice bounded by the table count.
/// Its unused tail is never touched.
struct TableBuilder<'link> {
    buf: &'link mut [std::mem::MaybeUninit<Relocations<'link>>],
    len: usize,
}
impl<'link> TableBuilder<'link> {
    /// Set `target`'s table after proving no earlier section installed one.
    fn install(&mut self, slots: &mut [u32], target: usize, table: Relocations<'link>) {
        debug_assert_eq!(slots[target], 0);
        self.buf[self.len].write(table);
        self.len += 1;
        slots[target] = self.len as u32;
    }
    fn finish(self) -> &'link [Relocations<'link>] {
        let written = &self.buf[..self.len];
        // SAFETY: `install` initialized every entry below `len`.
        unsafe { &*(written as *const [std::mem::MaybeUninit<Relocations<'link>>] as *const [Relocations<'link>]) }
    }
}
fn is_relocation_table(sh_type: u32) -> bool {
    matches!(sh_type, SHT_RELA | SHT_CREL | SHT_REL)
}
/// `relocation_tables` counts REL, RELA and CREL headers in the caller's
/// validated section scan, including empty and deferred tables.
pub fn parse<'link>(
    storage: &'link LinkStorage,
    name: &str,
    data: &'link [u8],
    sections: &'link [Shdr],
    (symbol_count, symbol_table): (usize, Option<&Shdr>),
    relocation_tables: usize,
) -> Result<Parsed<'link>> {
    parse_impl::<false>(storage, name, data, sections, (symbol_count, symbol_table), relocation_tables)
}
pub fn parse_with_mode<'link>(
    storage: &'link LinkStorage,
    name: &str,
    data: &'link [u8],
    sections: &'link [Shdr],
    (symbol_count, symbol_table): (usize, Option<&Shdr>),
    relocation_tables: usize,
    lld: bool,
) -> Result<Parsed<'link>> {
    if lld {
        parse_impl::<true>(storage, name, data, sections, (symbol_count, symbol_table), relocation_tables)
    } else {
        parse_impl::<false>(storage, name, data, sections, (symbol_count, symbol_table), relocation_tables)
    }
}
fn parse_impl<'link, const LLD: bool>(
    storage: &'link LinkStorage,
    name: &str,
    data: &'link [u8],
    sections: &'link [Shdr],
    (symbol_count, symbol_table): (usize, Option<&Shdr>),
    relocation_tables: usize,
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
        buf: if relocation_tables != 0 {
            storage.with_arena(|arena| arena.slice_uninit(relocation_tables))
        } else {
            &mut []
        },
        len: 0,
    };
    let mut alloc_rela_count = 0usize;
    let mut lazy: Vec<LazyRelocations<'link>> = Vec::new();
    let nsyms = symbol_count as u32;
    // With --gc-sections, the GC precompute reads every allocated table
    // right after this and proves it in range on the way (one cold read of
    // the relocations instead of two).
    let defer_allocated = storage.gc_names_enabled();
    let mut deferred_any = false;
    // The normalized ELF header is little-endian. Only these relaxers need
    // ordered records, so other targets retain the vectorized maxima pass.
    let mut allocated_ordered = data.get(18..20).is_some_and(|machine| {
        matches!(u16::from_le_bytes([machine[0], machine[1]]), bald_elf_types::EM_RISCV | bald_elf_types::EM_LOONGARCH)
    });
    // A huge object's allocated tables (a fat-LTO crate's) are checked in
    // parallel once every header is read. A header error is reported only
    // after the earlier tables' checks pass, as a serial pass would.
    let defer = !allocated_ordered && relocation_tables >= 1024;
    let mut deferred: Vec<(Relocations<'link>, bool, u64)> = Vec::new();
    let mut header_pass = || -> Result<()> {
        for shdr in sections {
            if !is_relocation_table(shdr.sh_type) {
                continue;
            }
            // Validate before the lazy CREL path too: neither an empty nor
            // a deferred table may bypass its target/symbol-table contract.
            let target = shdr.sh_info as usize;
            let Some(target_header) = sections
                .get(target)
                .filter(|header| target != 0 && !std::ptr::eq(*header, shdr) && !is_relocation_table(header.sh_type))
            else {
                return Err(msg(format!("{name}: relocation section names invalid target section {target}")));
            };
            let graph_source = bald_section_class::gc_source_header(target_header);
            if slots[target] != 0 {
                return Err(msg(format!(
                    "{name}: multiple relocation sections for target section {target} are not supported"
                )));
            }
            let linked = sections.get(shdr.sh_link as usize);
            if !(LLD && shdr.sh_type == SHT_RELA)
                && !linked.is_some_and(|linked| {
                    linked.sh_type == SHT_SYMTAB && symbol_table.is_some_and(|table| std::ptr::eq(linked, table))
                })
            {
                return Err(msg(format!("{name}: relocation section does not link to the object's symbol table")));
            }
            if shdr.sh_type == SHT_REL {
                if storage.lld_input_validation() && target_header.sh_type != SHT_LLVM_CALL_GRAPH_PROFILE {
                    let rows =
                        decoded::implicit(storage, data, shdr, target_header, nsyms, Le::get_at::<u16>(data, 18))?;
                    if graph_source {
                        alloc_rela_count += rows.len();
                    }
                    allocated_ordered = false;
                    tables.install(slots, target, rows);
                    continue;
                }
                // LLVM profiles use raw symbol pairs, decoded by the ordering
                // reader rather than applied to section contents.
                if target_header.sh_type != SHT_LLVM_CALL_GRAPH_PROFILE || target_header.sh_flags & SHF_ALLOC != 0 {
                    return Err(msg(format!("{name}: ELF64 REL relocations are not supported (use RELA or CREL)")));
                }
                if shdr.sh_entsize != 16 {
                    return Err(msg(format!("{name}: invalid call-graph profile REL entry size (expected 16)")));
                }
                let bytes = bald_binary_read::slice_u64(data, shdr.sh_offset, shdr.sh_size)
                    .with_context(|| format!("{name}: bad call-graph profile REL section"))?;
                if !(bytes.len().is_multiple_of(16)) {
                    return Err(msg(format!("{name}: truncated profile REL record")));
                };
                tables.install(slots, target, Relocations::Full(&[]));
                if !bytes.is_empty() {
                    if !(nsyms != 0) {
                        return Err(msg(format!("{name}: profile REL has no symbol table entries")));
                    };
                    lazy.push(LazyRelocations::profile(target as u32, bytes, nsyms));
                }
                continue;
            }
            // Whether the arm already proved every symbol index in range.
            let (secrelas, symbols_checked): (Relocations<'link>, bool) = match shdr.sh_type {
                SHT_RELA => {
                    if !LLD && shdr.sh_entsize != size_of::<Rela>() as u64 {
                        let size = shdr.sh_entsize;
                        return Err(msg(format!(
                            "{name}: invalid RELA entry size {size} (expected {})",
                            size_of::<Rela>()
                        )));
                    }
                    let bytes = bald_binary_read::slice_u64(data, shdr.sh_offset, shdr.sh_size)
                        .with_context(|| format!("{name}: bad relocation section"))?;
                    if bytes.len() % size_of::<Rela>() != 0 {
                        return Err(msg(format!("{name}: truncated RELA record")));
                    }
                    let relocations = match bytemuck::try_cast_slice(bytes) {
                        Ok(relocations) => relocations,
                        Err(_) => bytemuck::cast_slice(storage.with_arena(|arena| arena.aligned_copy(bytes))),
                    };
                    (Relocations::Full(relocations), false)
                }
                SHT_CREL => {
                    let bytes = bald_binary_read::slice_u64(data, shdr.sh_offset, shdr.sh_size)
                        .with_context(|| format!("{name}: bad CREL section"))?;
                    let invalid = || format!("{name}: invalid CREL relocation table");
                    let count = bald_elf_crel::count(bytes).with_context(invalid)?;
                    let elf32 = data.get(bald_elf_types::EI_WIDENED_ELF32) == Some(&bald_elf_types::ELFCLASS32);
                    if count > 0 && !graph_source && !elf32 {
                        // Non-allocated targets skip symbol validation (see
                        // above), so nothing needs the records before use.
                        tables.install(slots, target, Relocations::Full(&[]));
                        lazy.push(LazyRelocations::new(target as u32, bytes, count));
                        continue;
                    }
                    let (decoded, max_symbol) = if elf32 {
                        decoded::retained32(storage, bytes)
                    } else {
                        decoded::retained(storage, bytes, count)
                    }
                    .with_context(invalid)?;
                    if count > 0 && max_symbol >= nsyms && target_header.sh_flags & SHF_ALLOC != 0 {
                        return Err(msg(format!(
                            "{name}: relocation references symbol {} but the table has {}",
                            decoded.iter().find(|r| r.sym() >= nsyms).map_or(max_symbol, |record| record.sym()),
                            nsyms
                        )));
                    }
                    (decoded, true)
                }
                _ => continue,
            };
            if target_header.sh_flags & SHF_ALLOC != 0 && defer_allocated && !allocated_ordered {
                deferred_any = true;
            } else if target_header.sh_flags & SHF_ALLOC != 0 {
                // Allocated targets' offsets are proved here, once, so the
                // relocation scans and appliers can index by them unchecked.
                // A branch-free pass of maxima vectorizes; only a failure
                // searches for the culprit.
                let size = target_header.sh_size;
                if defer {
                    deferred.push((secrelas, symbols_checked, size));
                } else if allocated_ordered {
                    let (symbol, offset, _, ordered) =
                        secrelas.iter().fold((0, 0, 0, true), |(symbol, offset, previous, ordered), r| {
                            (
                                r.sym().max(symbol),
                                offset.max(r.r_offset),
                                r.r_offset,
                                ordered & (previous <= r.r_offset),
                            )
                        });
                    allocated_ordered = ordered;
                    check_allocated(name, nsyms, secrelas, symbols_checked, size, (symbol, offset))?;
                } else {
                    check_allocated(name, nsyms, secrelas, symbols_checked, size, maxima(secrelas))?;
                }
            }
            if graph_source {
                alloc_rela_count += secrelas.len();
            }
            tables.install(slots, target, secrelas);
        }
        Ok(())
    };
    let pass = if relocation_tables != 0 { header_pass() } else { Ok(()) };
    let total: usize = deferred.iter().map(|(table, _, _)| table.len()).sum();
    let check = |&(table, checked, size): &(Relocations<'link>, bool, u64)| {
        check_allocated(name, nsyms, table, checked, size, maxima(table))
    };
    let first_bad = if total >= 1 << 16 && rayon::current_num_threads() > 1 {
        deferred.par_iter().with_min_len(64).position_first(|table| check(table).is_err())
    } else {
        deferred.iter().position(|table| check(table).is_err())
    };
    if let Some(index) = first_bad {
        check(&deferred[index])?;
    }
    pass?;
    lazy.sort_unstable_by_key(|table| table.target);
    let lazy: &'link [LazyRelocations<'link>] = if lazy.is_empty() {
        &[]
    } else {
        // SAFETY: metadata teardown drops owned containers without reading borrowed input.
        unsafe { storage.retain_borrowed(lazy) }.as_slice()
    };
    let tables = tables.finish();
    let relas = RelaTables { slots, tables, deferred: deferred_any };
    Ok(Parsed { relas, alloc_rela_count, lazy, allocated_ordered })
}

/// Prove a table whose check [`RelaTables::deferred_checks`] left to the
/// reader: `maxima` as that reader found them while walking it, or None to
/// find them here. The error is the parse's.
pub fn check_deferred(
    name: &str,
    nsyms: usize,
    table: Relocations<'_>,
    size: u64,
    maxima: Option<(u32, u64)>,
) -> Result<()> {
    let nsyms = u32::try_from(nsyms).unwrap_or(u32::MAX);
    check_allocated(name, nsyms, table, false, size, maxima.unwrap_or_else(|| self::maxima(table)))
}

/// Prove every deferred allocated table of an object, for readers that do
/// not walk them (a GC precompute served from the relink cache).
pub fn check_all_deferred(name: &str, nsyms: usize, sections: &[Shdr], relas: RelaTables<'_>) -> Result<()> {
    if !relas.deferred {
        return Ok(());
    }
    for (index, header) in sections.iter().enumerate() {
        let table = *relas.get(index);
        if header.sh_flags & SHF_ALLOC != 0 && !table.is_empty() {
            check_deferred(name, nsyms, table, header.sh_size, None)?;
        }
    }
    Ok(())
}

/// The largest symbol index and offset in `table`: a branch-free pass that
/// vectorizes.
fn maxima(table: Relocations<'_>) -> (u32, u64) {
    table.iter().fold((0, 0), |(symbol, offset), r| (r.sym().max(symbol), offset.max(r.r_offset)))
}

/// Prove an allocated target's offsets (and, unless already checked, its
/// symbol indices) in range, so the scans and appliers can index unchecked.
/// Only a failure searches for the culprit.
fn check_allocated(
    name: &str,
    nsyms: u32,
    table: Relocations<'_>,
    symbols_checked: bool,
    size: u64,
    (max_symbol, max_offset): (u32, u64),
) -> Result<()> {
    if ((!symbols_checked && max_symbol >= nsyms) || max_offset > size)
        && let Some(bad) = table.iter().find(|r| (!symbols_checked && r.sym() >= nsyms) || r.r_offset > size)
    {
        let offset = bad.r_offset;
        if offset > size {
            return Err(msg(format!("{name}: relocation offset {offset:#x} is outside its {size}-byte section")));
        }
        return Err(msg(format!("{name}: relocation references symbol {} but the table has {}", bad.sym(), nsyms)));
    }
    Ok(())
}
