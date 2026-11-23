//! Each input file's symbol values and its local `.symtab` records.

use bald_got_types::GotTarget;
use std::mem::MaybeUninit;

use rayon::prelude::*;
use rustc_hash::FxHashSet;

use bald_args_common::Temporaries;
use bald_elf_abi::Sym;
use bald_elf_abi::labels::assembler_local;
use bald_elf_types::{SHN_ABS, STT_FILE, STT_FUNC, STT_GNU_IFUNC, STT_SECTION, STT_TLS, plain_binding};
use bald_input_storage::LinkStorage;
use bald_input_types::symbol_flags::{DISCARDED, MERGE, SMALL_ADDRESS_LIMIT, TLS, WIDE_ADDRESS};
use bald_input_types::{FileId, FileRef, InputSectionId, InputSymbolId, SectionId, SymbolId, SymbolValue};
use bald_layout_assign_state::PreparedLayout;
use bald_layout_assign_symbols::prep::GlobalPrep;
use bald_layout_assign_symbols::section_sym_value;
use bald_layout_placement::{DROPPED, Deletions, EH_FRAME_SEC, MERGE_SEC, Placement, symbol_section};
use bald_parallel_write::{prefetch_ahead, prefetch_read};
use bald_resolve_types::Resolution;

pub struct FileSymbols<'link> {
    pub values: &'link [SymbolValue],
    pub symbol_flags: &'link [u8],
    pub local_symbols: &'link [(Sym, &'link [u8])],
    pub local_indices: &'link [u32],
}

const _: [(); std::mem::size_of::<(
    &'static [SymbolValue],
    &'static [u8],
    &'static [(Sym, &'static [u8])],
    &'static [u32],
)>()] = [(); std::mem::size_of::<FileSymbols<'static>>()];

pub struct FileSymbolContext<'a, 'link, 'retain> {
    pub storage: &'link LinkStorage,
    pub files: &'a [FileRef<'link>],
    pub resolution: &'a Resolution<'link>,
    pub layout: &'a PreparedLayout<'link>,
    pub prep: &'a GlobalPrep,
    pub discard_locals: bool,
    /// The assembler temporaries `.symtab` keeps (GNU ld's discard mode).
    pub temporaries: bald_args_common::Temporaries,
    pub gnu_unique: bool,
    pub deletions: &'a Deletions,
    pub retain: Option<&'a FxHashSet<&'retain [u8]>>,
    /// Sections ICF folded away, whose symbols `.symtab` omits.
    pub folded: Option<&'a bald_folded_sections::FoldedSections>,
    /// A thunk-planning layout values eligible locals on demand instead
    /// (`bald_layout_local_value`); debug builds still assign and compare.
    pub lazy_locals: bool,
    /// GNU: the outputs left out of the image, filled on first use.
    pub removed: std::sync::OnceLock<Vec<bool>>,
    pub stripped_debug: StrippedDebug<'a>,
}

/// LLD's `--strip-debug` leaves debug sections out of the layout without
/// discarding them, so their locals stay listed (see [`stripped_value`]).
/// Options mark it `Pending`; layout supplies the COMDAT discard masks,
/// whose sections LLD does discard.
#[derive(Clone, Copy, Debug, Default)]
pub enum StrippedDebug<'a> {
    #[default]
    Off,
    Pending,
    Masks(&'a [Option<Vec<bool>>]),
}
impl<'a> StrippedDebug<'a> {
    pub fn with_masks(self, masks: &'a [Option<Vec<bool>>]) -> Self {
        if matches!(self, Self::Off) { self } else { Self::Masks(masks) }
    }
}

impl<'a, 'link> FileSymbolContext<'a, 'link, '_> {
    /// GNU ld drops a local whose output section it removed as empty
    /// (crtbegin's `__TMC_LIST__` in `.tm_clone_table`); a global moves to a
    /// neighbour (`_bfd_nearby_section`). lld keeps both.
    fn in_removed_output(&self, placement: &Placement) -> bool {
        let Some(out) = placement.out_sec.output_section().filter(|_| !self.prep.lld) else {
            return false;
        };
        let removed = self.removed.get_or_init(|| {
            let mut removed = vec![true; self.layout.sections.outsecs.len()];
            for id in &self.layout.sections.order {
                removed[id.index()] = false;
            }
            removed
        });
        removed.get(out.index()).copied().unwrap_or(false)
    }
    fn local_layout(&self) -> bald_layout_local_value::LocalLayout<'a, 'link> {
        bald_layout_local_value::LocalLayout {
            placements: &self.layout.sections.placements,
            outsecs: &self.layout.sections.outsecs,
            merge: &self.layout.sections.merge,
            eh: &self.layout.synthetic.eh,
            eh_sec: self.layout.synthetic.eh_sec,
        }
    }
}

/// Whether `.symtab` leaves out an assembler temporary placed so: GNU ld's
/// default keeps those outside SHF_MERGE sections, except on RISC-V and
/// LoongArch, whose relaxation labels its backends never keep.
#[cold]
fn drops_temporary(temporaries: Temporaries, lld: bool, machine: u16, placed: Option<(SectionId, &Placement)>) -> bool {
    match temporaries {
        Temporaries::None => true,
        Temporaries::All => false,
        Temporaries::OutsideMerge => {
            !lld && relaxing_machine(machine) || placed.is_some_and(|(_, placement)| placement.out_sec == MERGE_SEC)
        }
    }
}

/// The machines whose links delete instruction bytes and lay out again
/// until the deletions settle (RISC-V and LoongArch), and whose objects are
/// mostly assembler temporaries.
#[inline]
fn relaxing_machine(machine: u16) -> bool {
    machine == bald_elf_types::EM_RISCV || machine == bald_elf_types::EM_LOONGARCH
}

/// Locals per range when one file's are split across workers. Firefox's
/// Rust library alone held a worker for 10 ms after every other file.
const SPLIT_LOCALS: usize = 1 << 15;

pub fn build_file_symbols<'link>(context: &FileSymbolContext<'_, 'link, '_>) -> Vec<FileSymbols<'link>> {
    let mut result =
        if context.prep.arch == bald_elf_types::Arch::X86_64 && !context.layout.synthetic.got.no_relaxable_addresses {
            build_file_symbols_with_wide::<true>(context)
        } else {
            build_file_symbols_with_wide::<false>(context)
        };
    if context.prep.merge_section_globals.load(std::sync::atomic::Ordering::Relaxed) {
        global_merge_sections(context, &mut result);
    }
    result
}

/// Global section symbols keep source identity even when their base fragment dies.
#[cold]
fn global_merge_sections<'link>(context: &FileSymbolContext<'_, 'link, '_>, result: &mut [FileSymbols<'link>]) {
    let globals: FxHashSet<_> = context
        .resolution
        .globals
        .iter()
        .enumerate()
        .filter_map(|(index, global)| {
            let bald_resolve_types::Definition::Section(reference) = global.def else {
                return None;
            };
            let object = context.files[reference.file.index()];
            let symbol = &object.symbols[reference.sym.index()];
            let section = object.sym_real_section(reference.sym.index())?;
            (symbol.sym_type() == STT_SECTION
                && context.layout.sections.placements[reference.file.index()][section.index()].out_sec == MERGE_SEC)
                .then_some(bald_input_types::GlobalId::from_usize_unchecked(index))
        })
        .collect();
    for (file, symbols) in result.iter_mut().enumerate() {
        let first = context.files[file].first_global;
        let mut flags = None;
        for (offset, global) in context.resolution.file_globals[file].iter().enumerate() {
            if globals.contains(global) {
                let bytes = flags.get_or_insert_with(|| symbols.symbol_flags.to_vec());
                bytes[first + offset] = (bytes[first + offset] & !DISCARDED) | MERGE;
            }
        }
        if let Some(flags) = flags {
            symbols.symbol_flags = context.storage.with_arena(|arena| {
                let bytes = arena.slice(flags.len(), 0u8);
                bytes.copy_from_slice(&flags);
                &*bytes
            });
        }
    }
}

fn build_file_symbols_with_wide<'link, const WIDE: bool>(
    context: &FileSymbolContext<'_, 'link, '_>,
) -> Vec<FileSymbols<'link>> {
    // RISC-V and LoongArch relaxation repeats assignment between serial
    // planning passes. Batch short file tasks so idle workers do not
    // repeatedly steal tiny jobs. Leave at least one batch per worker and
    // retain fine splitting for the other backends.
    let files_per_task = if context.files.first().is_some_and(|f| relaxing_machine(f.e_machine)) {
        (context.files.len() / rayon::current_num_threads()).clamp(1, 4)
    } else {
        1
    };
    context
        .files
        .par_iter()
        .with_min_len(files_per_task)
        .enumerate()
        .map(|(file_index, object)| {
            if relaxing_machine(object.e_machine) && !context.deletions.is_empty() {
                build_object_symbols::<true, WIDE>(context, file_index, object)
            } else {
                build_object_symbols::<false, WIDE>(context, file_index, object)
            }
        })
        .collect()
}

/// The cursor relaxing links keep over the current section's deletions.
type SectionCursor<'a> = Option<(bald_input_types::SectionId, Option<bald_layout_placement::SectionRemapper<'a>>)>;

/// The value LLD lists for a local of a section `--strip-debug` removed:
/// at SHN_ABS, its offset in the input section, or within its piece of a
/// mergeable one. None when LLD drops it: another section, a COMDAT loser,
/// or a `.L` label in a mergeable section under the default policy.
#[cold]
#[inline(never)]
fn stripped_value(
    context: &FileSymbolContext<'_, '_, '_>,
    (file_index, object): (usize, FileRef<'_>),
    section: bald_input_types::SectionId,
    symbol: &Sym,
) -> Option<u64> {
    let StrippedDebug::Masks(masks) = context.stripped_debug else { return None };
    let at = section.index();
    let shdr = object.sections.get(at)?;
    if shdr.sh_flags & (bald_elf_types::SHF_ALLOC | bald_elf_types::SHF_EXCLUDE) != 0 {
        return None;
    }
    let name = object.section_name(shdr);
    if !(name.starts_with(b".debug") || name.starts_with(b".zdebug_"))
        || masks.get(file_index).and_then(Option::as_deref).is_some_and(|mask| mask.get(at) == Some(&true))
    {
        return None;
    }
    if shdr.sh_flags & bald_elf_types::SHF_MERGE == 0 {
        return Some(symbol.st_value);
    }
    let label = assembler_local(object.sym_name(symbol), true);
    if label && context.temporaries == bald_args_common::Temporaries::OutsideMerge
        || shdr.sh_flags & bald_elf_types::SHF_COMPRESSED != 0
    {
        return None;
    }
    let (value, size) = (usize::try_from(symbol.st_value).ok()?, usize::try_from(shdr.sh_entsize).ok()?.max(1));
    if shdr.sh_flags & bald_elf_types::SHF_STRINGS == 0 {
        return Some((value % size) as u64);
    }
    // A piece starts after the last terminator before the value.
    let bytes = object.section_bytes(at).ok()?;
    let start = (0..value / size)
        .rev()
        .find(|&entry| bytes.get(entry * size..(entry + 1) * size).is_some_and(|e| e.iter().all(|&b| b == 0)))
        .map_or(0, |entry| (entry + 1) * size);
    Some((value - start) as u64)
}

/// Local symbol `index` of file `file_index`: write its value and merge
/// flag, and return its `.symtab` record when it has one. Inlined into both
/// walks: as a call it reloaded the layout's tables for every symbol, 1% of
/// a single-threaded mold link.
#[inline(always)]
fn visit_local<'a, 'link, const CURSOR: bool, const IFUNCS: bool, const WIDE: bool>(
    context: &FileSymbolContext<'a, 'link, '_>,
    file_index: usize,
    (object, value_mask): (FileRef<'link>, u64),
    index: usize,
    (value_slot, merge_slot): (&mut SymbolValue, &mut MaybeUninit<u8>),
    ordinary_section: &mut SectionCursor<'a>,
    anchors: &FxHashSet<usize>,
) -> Option<(Sym, &'link [u8])> {
    if WIDE {
        // The merge flag below reads this slot back. Undefined and dropped
        // symbols never write it, so on a fresh arena page that read would
        // map the shared zero page, and the page's next write would take a
        // copy-on-write fault and flush every CPU's TLB. Store first.
        *value_slot = SymbolValue::ZERO;
    }
    let placements = &context.layout.sections.placements;
    let outsecs = &context.layout.sections.outsecs;
    let merge = &context.layout.sections.merge;
    let iplt = &context.layout.synthetic.iplt;
    let symbol = &object.symbols[index];
    let symbol_type = symbol.sym_type();
    let undefined = symbol.is_undef();
    let placed: Option<(bald_input_types::SectionId, &Placement)> =
        object.sym_real_section(index).and_then(|section_index| {
            placements[file_index].get(section_index.index()).map(|placement| (section_index, placement))
        });
    let discarded_merge = symbol_type != STT_SECTION
        && placed.is_some_and(|(_, placement)| {
            placement.out_sec == MERGE_SEC && merge[placement.merge_map().index()].is_discarded(symbol.st_value)
        });
    let flags =
        (u8::from(symbol_type == STT_SECTION && placed.is_some_and(|(_, placement)| placement.out_sec == MERGE_SEC))
            * MERGE)
            | (u8::from(discarded_merge || placed.is_some_and(|(_, placement)| placement.out_sec == DROPPED))
                * DISCARDED)
            | (u8::from(symbol_type == STT_TLS && !undefined) * TLS);
    // A label in a rebuilt `.eh_frame` (crtend's `__FRAME_END__`) keeps its
    // place there, as GNU ld and lld list it; one in a dropped record goes.
    let eh_label =
        placed.filter(|(_, placement)| !undefined && placement.out_sec == EH_FRAME_SEC).and_then(|(section, _)| {
            let id = InputSectionId::new(FileId::from_usize_unchecked(file_index), section);
            context.layout.eh_frame_label(id, symbol.st_value)
        });
    let dropped = discarded_merge
        || placed.is_some_and(|(_, placement)| {
            placement.out_sec == DROPPED || placement.out_sec == EH_FRAME_SEC && eh_label.is_none()
        });
    if let Some(address) = eh_label {
        *value_slot = SymbolValue::resolved(address);
    }
    // GNU records the resolver; a directly referenced lld IFUNC records its stub.
    let mut record_value = None;
    let mut canonical_ifunc = false;
    if !undefined && !dropped && eh_label.is_none() {
        let value = if !CURSOR
            && context.deletions.is_empty()
            && !symbol.is_abs()
            && let Some((_, placement)) = placed
            && placement.out_sec.output_section().is_some()
        {
            outsecs[placement.out_sec.output_index()].addr.wrapping_add(placement.offset).wrapping_add(symbol.st_value)
        } else if CURSOR
            && !symbol.is_abs()
            && let Some((section, placement)) = placed
            && placement.out_sec.output_section().is_some()
        {
            let base = outsecs[placement.out_sec.output_index()].addr + placement.offset;
            if symbol.st_value == 0 {
                base
            } else {
                if ordinary_section.as_ref().map(|(id, _)| *id) != Some(section) {
                    *ordinary_section = Some((
                        section,
                        context
                            .deletions
                            .section(InputSectionId::new(FileId::from_usize_unchecked(file_index), section))
                            .map(|deletions| deletions.remapper()),
                    ));
                }
                let (_, remapper) = ordinary_section.as_mut().unwrap();
                base + remapper.as_mut().map_or(symbol.st_value, |cursor| cursor.remap(symbol.st_value))
            }
        } else {
            section_sym_value(
                object,
                InputSymbolId::from_usize_unchecked(file_index, index),
                placed,
                outsecs,
                merge,
                context.deletions,
            )
            .unwrap_or(0)
        };
        let value = value & value_mask;
        *value_slot = SymbolValue::resolved(value);
        if IFUNCS
            && symbol_type == STT_GNU_IFUNC
            && let Some(&slot) = iplt
                .slots
                .get(&GotTarget::local(FileId::from_usize_unchecked(file_index), SymbolId::from_usize_unchecked(index)))
        {
            canonical_ifunc = context.prep.canonical_ifunc(
                symbol,
                iplt,
                GotTarget::local(FileId::from_usize_unchecked(file_index), SymbolId::from_usize_unchecked(index)),
            );
            record_value = (!canonical_ifunc).then_some(value);
            *value_slot = SymbolValue::resolved(context.prep.ifunc_address(
                slot,
                context.layout.synthetic.iplt_addr,
                context.layout.synthetic.igot_addr,
            ));
        }
    }
    debug_assert!(
        CURSOR
            || IFUNCS
            || !context.deletions.is_empty()
            || !bald_layout_local_value::eligible(object)
            || value_slot.resolved_value()
                == bald_layout_local_value::value(context.local_layout(), file_index, object, index)
    );
    merge_slot.write(flags | (u8::from(WIDE && value_slot.resolved_value() >= SMALL_ADDRESS_LIMIT) * WIDE_ADDRESS));
    // A dropped local stays only in a non-alloc section LLD's --strip-debug removed.
    let stripped_debug = |(section, placement): (bald_input_types::SectionId, &Placement)| {
        placement.out_sec == DROPPED
            && object.sections.get(section.index()).is_some_and(|shdr| shdr.sh_flags & bald_elf_types::SHF_ALLOC == 0)
    };
    if !context.prep.emit_symtab
        || context.discard_locals
        || symbol_type == STT_SECTION
        || undefined
        || dropped && (matches!(context.stripped_debug, StrippedDebug::Off) || !placed.is_some_and(stripped_debug))
    {
        return None;
    }
    let stripped = match placed {
        Some((section, _)) if dropped => Some(stripped_value(context, (file_index, object), section, symbol)?),
        _ => None,
    };
    let name_tail = object.sym_name_tail(symbol);
    if name_tail.first().copied().unwrap_or(0) == 0
        || assembler_local(name_tail, context.prep.lld)
            && !anchors.contains(&index)
            && drops_temporary(context.temporaries, context.prep.lld, object.e_machine, placed)
    {
        return None;
    }
    if context.retain.is_some_and(|retain| !retain.contains(object.sym_name(symbol))) {
        return None;
    }
    if let (Some(folded), Some((section, _))) = (context.folded, placed)
        && folded.contains(&InputSectionId::new(FileId::from_usize_unchecked(file_index), section))
    {
        return None;
    }
    // Checked last: few locals reach it, and most of the rest are dropped labels.
    if placed.is_some_and(|(_, placement)| context.in_removed_output(placement)) {
        return None;
    }
    let (shndx, extended) = if canonical_ifunc {
        context.prep.ifunc_section(context.layout.synthetic.ifunc_sections).ok()?
    } else if symbol.is_abs() || stripped.is_some() {
        (SHN_ABS, 0)
    } else {
        let (_, placement) = placed?;
        symbol_section(if placement.out_sec == MERGE_SEC {
            let fragment = &merge[placement.merge_map().index()];
            context.prep.sec_shndx[fragment.outsec.index()]
        } else if placement.out_sec == EH_FRAME_SEC {
            context.prep.sec_shndx[context.layout.synthetic.eh_sec?.index()]
        } else {
            context.prep.sec_shndx[placement.out_sec.output_index()]
        })
    };
    let mut record = Sym {
        st_name: extended,
        st_info: plain_binding(symbol.st_info, context.gnu_unique),
        st_other: symbol.st_other & context.prep.other_mask,
        st_shndx: shndx,
        st_value: if let Some(value) = stripped {
            value
        } else if symbol_type == STT_TLS {
            (context.prep).local_tls_offset(symbol, value_slot.resolved_value(), file_index)
        } else {
            record_value.unwrap_or_else(|| value_slot.resolved_value())
        },
        st_size: placed.map_or(symbol.st_size, |(section, _)| {
            context.deletions.remap_size(
                InputSectionId::new(FileId::from_usize_unchecked(file_index), section),
                symbol.st_value,
                symbol.st_size,
            )
        }),
    };
    if IFUNCS
        && context.prep.lld
        && symbol_type == STT_GNU_IFUNC
        && iplt.canonical.contains(&GotTarget::local(
            FileId::from_usize_unchecked(file_index),
            SymbolId::from_usize_unchecked(index),
        ))
    {
        record.st_info = (record.st_info & 0xf0) | STT_FUNC;
        record.st_value = value_slot.resolved_value();
        if let Some(sections) = context.layout.synthetic.ifunc_sections {
            (record.st_shndx, record.st_name) = symbol_section(context.prep.sec_shndx[sections.iplt.index()]);
        }
    }
    Some((record, object.sym_name(symbol)))
}

/// Local symbol `index`'s scattered reads, fetched `LOCAL_AHEAD` symbols
/// before `visit_local` needs them: its section's placement and, when names
/// are emitted, the head of its name.
#[inline(always)]
fn prefetch_local(object: FileRef<'_>, placements: &[Placement], names: bool, index: usize) {
    if let Some(symbol) = object.symbols.get(index) {
        if let Some(placement) = placements.get(usize::from(symbol.st_shndx)) {
            prefetch_read(placement);
        }
        if names && let Some(name) = object.strtab.get(symbol.st_name as usize) {
            prefetch_read(name);
        }
    }
}

const LOCAL_AHEAD: usize = 16;

// Select the existing per-object IFUNC fact before the local-symbol walk.
#[inline]
fn build_object_symbols<'a, 'link, const CURSOR: bool, const WIDE: bool>(
    context: &FileSymbolContext<'a, 'link, '_>,
    file_index: usize,
    object: FileRef<'link>,
) -> FileSymbols<'link> {
    if object.symbol_features.has_ifunc() {
        build_object_symbols_inner::<CURSOR, true, WIDE>(context, file_index, object)
    } else {
        build_object_symbols_inner::<CURSOR, false, WIDE>(context, file_index, object)
    }
}

#[inline]
fn build_object_symbols_inner<'a, 'link, const CURSOR: bool, const IFUNCS: bool, const WIDE: bool>(
    context: &FileSymbolContext<'a, 'link, '_>,
    file_index: usize,
    object: FileRef<'link>,
) -> FileSymbols<'link> {
    let placements = &context.layout.sections.placements;
    // ELF32 addresses wrap; ELF64 retains every bit. Select once per file,
    // including for locals split across workers, rather than per symbol.
    let value_mask = if object.elf32 { u32::MAX as u64 } else { u64::MAX };

    // Arena-backed: these tables live for the rest of the link, so a
    // malloc/free pair per file is pure overhead.
    let local_capacity = object.first_global.min(object.symbols.len());
    // Scan once per file, only for retained RISC-V relocation output.
    let mut anchors = FxHashSet::default();
    if context.prep.emit_relocs && object.e_machine == bald_elf_types::EM_RISCV {
        for section in 0..object.sections.len() {
            if let Ok(relas) = object.relas_for(section) {
                for rela in relas {
                    if matches!(
                        rela.rtype(),
                        bald_elf_types::R_RISCV_PCREL_LO12_I | bald_elf_types::R_RISCV_PCREL_LO12_S
                    ) {
                        anchors.insert(rela.sym() as usize);
                    }
                }
            }
        }
    }

    // Tiny objects often have only the undefined null local. Its zero value
    // and flags never produce a local output record.
    let no_locals = local_capacity == 1 && object.symbols[0].is_undef();
    // Common compiler objects add only an absolute FILE local. Use its
    // existing visitor so retain/discard modes and origin indices stay exact.
    let file_local = local_capacity == 2
        && object.symbols[0].is_undef()
        && object.symbols[1].sym_type() == STT_FILE
        && object.symbols[1].is_abs();
    if (no_locals || file_local)
        && object.symbols.len() - local_capacity == 1
        && !matches!(object.symbols[local_capacity].sym_type(), STT_TLS | STT_SECTION)
    {
        let global = context.resolution.file_globals[file_index][0];
        let global = &context.resolution.globals[global.index()];
        let value = global.value;
        // Nonzero ordinary globals take none of the merge/TLS/discard flags.
        if global.value().is_some_and(|value| value != 0) {
            let mut file_value = SymbolValue::ZERO;
            let mut flag = MaybeUninit::uninit();
            let record = file_local
                .then(|| {
                    visit_local::<CURSOR, IFUNCS, WIDE>(
                        context,
                        file_index,
                        (object, value_mask),
                        1,
                        (&mut file_value, &mut flag),
                        &mut None,
                        &anchors,
                    )
                })
                .flatten();
            let (values, records) = context.storage.with_arena(|arena| match record {
                Some(record) => {
                    // This is the NULL + FILE + global shape. Pack the value
                    // table and its FILE record into one retained allocation.
                    let packed = arena.slice(1, ([SymbolValue::ZERO, file_value, value], record));
                    (&packed[0].0[..], std::slice::from_ref(&packed[0].1))
                }
                None => {
                    let values = arena.slice(object.symbols.len(), SymbolValue::ZERO);
                    if file_local {
                        values[1] = file_value;
                    }
                    values[local_capacity] = value;
                    (&*values, &[] as &[(Sym, &'link [u8])])
                }
            });
            return FileSymbols {
                values,
                symbol_flags: match (file_local, WIDE && value.resolved_value() >= SMALL_ADDRESS_LIMIT) {
                    (true, true) => &[0, 0, WIDE_ADDRESS],
                    (true, false) => &[0, 0, 0],
                    (false, true) => &[0, WIDE_ADDRESS],
                    (false, false) => &[0, 0],
                },
                local_symbols: records,
                local_indices: if context.prep.record_origins && record.is_some() { &[1] } else { &[] },
            };
        }
    }
    // RISC-V and LoongArch assemblers retain many temporary labels (`.L`,
    // `L0^A`) for paired relocations. They need values but never output
    // symbol records. Start their output records small; price the remaining
    // names only if actual emitted locals exhaust this space. Temporary
    // labels need no extra counting pass and cannot overflow a compact
    // worker arena.
    let local_record_capacity =
        if relaxing_machine(object.e_machine) && context.prep.emit_symtab && !context.discard_locals {
            local_capacity.min(64)
        } else {
            local_capacity
        };
    let split = !CURSOR && local_capacity >= 2 * SPLIT_LOCALS && rayon::current_num_threads() > 1;
    let (values, symbol_flags, mut local_symbols, mut local_indices) = context.storage.with_arena(|arena| {
        // SAFETY: both output records are smaller than each Sym in
        // the already-valid symbol table supplying this count.
        let values = unsafe { arena.slice_zeroed_trusted_len::<SymbolValue>(object.symbols.len()) };
        let symbol_flags = unsafe { arena.slice_uninit_trusted_len::<u8>(object.symbols.len()) };
        let local_symbols = if context.prep.emit_symtab && !context.discard_locals && !split {
            arena.slice_uninit::<(Sym, &'link [u8])>(local_record_capacity)
        } else {
            &mut []
        };
        let local_indices = if context.prep.record_origins && !split {
            // SAFETY: local_capacity is bounded by the validated
            // Sym table and u32 is smaller than Sym.
            unsafe { arena.slice_zeroed_trusted_len::<u32>(local_record_capacity) }
        } else {
            &mut []
        };
        (values, symbol_flags, local_symbols, local_indices)
    });
    let mut local_count = 0usize;
    let file_placements: &[Placement] = &placements[file_index][..];
    let names = context.prep.emit_symtab && !context.discard_locals;
    let ahead_on = prefetch_ahead();
    let prefetch = |index: usize| {
        if ahead_on && index < local_capacity {
            prefetch_local(object, file_placements, names, index);
        }
    };
    let lazy = context.lazy_locals
        && !CURSOR
        && !IFUNCS
        && !cfg!(debug_assertions)
        && context.deletions.is_empty()
        && bald_layout_local_value::eligible(object)
        // MTE descriptor finalization reads winning tagged definitions' values
        // even in the otherwise disposable thunk-planning layout.
        && context
            .layout
            .synthetic
            .dyn_info
            .as_ref()
            .and_then(|dynamic| dynamic.layout.memtag_globals.as_ref())
            .is_none_or(|state| !state.tags.has_file(file_index));
    if lazy {
        // Planning values these locals on demand: no record, no value.
        for flag in &mut symbol_flags[..local_capacity] {
            flag.write(0);
        }
    } else if split {
        // Ranges of locals in parallel, each collecting its own records;
        // the records then concatenate in symbol order.
        let parts: Vec<Vec<(Sym, &'link [u8], u32)>> = values[..local_capacity]
            .par_chunks_mut(SPLIT_LOCALS)
            .zip(symbol_flags[..local_capacity].par_chunks_mut(SPLIT_LOCALS))
            .enumerate()
            .map(|(part, (values, symbol_flags))| {
                let first = part * SPLIT_LOCALS;
                let mut records = Vec::new();
                let mut cursor = None;
                (first..first + LOCAL_AHEAD).for_each(prefetch);
                for (offset, (value, merge_flag)) in values.iter_mut().zip(symbol_flags).enumerate() {
                    let index = first + offset;
                    prefetch(index + LOCAL_AHEAD);
                    if let Some((sym, name)) = visit_local::<CURSOR, IFUNCS, WIDE>(
                        context,
                        file_index,
                        (object, value_mask),
                        index,
                        (value, merge_flag),
                        &mut cursor,
                        &anchors,
                    ) {
                        records.push((sym, name, index as u32));
                    }
                }
                records
            })
            .collect();
        local_count = parts.iter().map(Vec::len).sum();
        context.storage.with_arena(|arena| {
            if context.prep.emit_symtab && !context.discard_locals {
                local_symbols = arena.slice_uninit::<(Sym, &'link [u8])>(local_count);
                let records = parts.iter().flatten();
                for (slot, &(sym, name, _)) in local_symbols.iter_mut().zip(records) {
                    slot.write((sym, name));
                }
            }
            if context.prep.record_origins {
                local_indices = arena.slice_zeroed::<u32>(local_count);
                let records = parts.iter().flatten();
                for (slot, &(_, _, index)) in local_indices.iter_mut().zip(records) {
                    *slot = index;
                }
            }
        });
    } else {
        let mut ordinary_section = None;
        // The ELF symbol table is already partitioned at first_global.
        // Keep locals and globals in separate hot loops.
        (0..LOCAL_AHEAD).for_each(prefetch);
        for index in 0..local_capacity {
            prefetch(index + LOCAL_AHEAD);
            let Some(record) = visit_local::<CURSOR, IFUNCS, WIDE>(
                context,
                file_index,
                (object, value_mask),
                index,
                (&mut values[index], &mut symbol_flags[index]),
                &mut ordinary_section,
                &anchors,
            ) else {
                continue;
            };
            if local_count == local_symbols.len() {
                // This is needed only once: the exact remaining-name upper
                // bound includes this symbol and every later possible
                // emitted local.
                let remaining = object.symbols[index..local_capacity]
                    .iter()
                    .filter(|symbol| {
                        let name = object.sym_name_tail(symbol);
                        name.first().copied().unwrap_or(0) != 0
                            && (!assembler_local(name, context.prep.lld)
                                || !drops_temporary(
                                    if context.prep.emit_relocs && object.e_machine == bald_elf_types::EM_RISCV {
                                        Temporaries::All
                                    } else {
                                        context.temporaries
                                    },
                                    context.prep.lld,
                                    object.e_machine,
                                    None,
                                ))
                    })
                    .count();
                let capacity = local_count + remaining;
                context.storage.with_arena(|arena| {
                    let grown = arena.slice_uninit::<(Sym, &'link [u8])>(capacity);
                    grown[..local_count].copy_from_slice(&local_symbols[..local_count]);
                    local_symbols = grown;
                    if context.prep.record_origins {
                        let grown = arena.slice_zeroed::<u32>(capacity);
                        grown[..local_count].copy_from_slice(&local_indices[..local_count]);
                        local_indices = grown;
                    }
                });
            }
            local_symbols[local_count].write(record);
            if context.prep.record_origins {
                local_indices[local_count] = index as u32;
            }
            local_count += 1;
        }
    }
    // Each global's resolved value is a scattered read of the resolution
    // table; fetch a few ahead so the misses overlap.
    const AHEAD: usize = 16;
    let file_globals = &context.resolution.file_globals[file_index];
    let prefetch_global = |offset: usize| {
        if ahead_on
            && let Some(&global) = file_globals.get(offset)
            && let Some(global) = context.resolution.globals.get(global.index())
        {
            prefetch_read(&global.value);
        }
    };
    for offset in 0..AHEAD {
        prefetch_global(offset);
    }
    if lazy {
        // Planning reads globals' values from the resolution too.
        for flag in &mut symbol_flags[local_capacity..] {
            flag.write(0);
        }
    }
    for (global_offset, symbol) in object.symbols[local_capacity..].iter().enumerate().filter(|_| !lazy) {
        prefetch_global(global_offset + AHEAD);
        let index = local_capacity + global_offset;
        let symbol_type = symbol.sym_type();
        let placed = if symbol_type == STT_SECTION {
            object.sym_real_section(index).and_then(|section_index| {
                placements[file_index].get(section_index.index()).map(|placement| (section_index, placement))
            })
        } else {
            None
        };
        let global_index = file_globals[global_offset];
        let global = &context.resolution.globals[global_index.index()];
        values[index] = global.value;
        // A surviving definition at address zero is not a discarded target.
        let discarded = global.value() == Some(0) && discarded_global(context, object, file_index, index, global.def);
        use bald_input_types::symbol_flags::{DEFERRED, UNBOUND_IMPORT};
        // Value assignment leaves every unbound/deferred import at zero.
        let import_flags = if global.value.resolved_value() != 0 {
            0
        } else {
            match global.def {
                bald_resolve_types::Definition::WeakUndef => UNBOUND_IMPORT,
                bald_resolve_types::Definition::DeferredUndef => UNBOUND_IMPORT | DEFERRED,
                bald_resolve_types::Definition::Dynamic { .. } => {
                    u8::from(context.layout.synthetic.dyn_info.as_ref().is_none_or(|dynamic| {
                        dynamic.metadata.shared
                            || (global.value.resolved_value() == 0
                                && !dynamic.metadata.canonical_plts.contains(&global_index)
                                && !dynamic.metadata.copies.iter().any(|copy| copy.global == global_index))
                    })) * UNBOUND_IMPORT
                }
                bald_resolve_types::Definition::Section(_)
                | bald_resolve_types::Definition::Common { .. }
                | bald_resolve_types::Definition::LinkerDefined
                | bald_resolve_types::Definition::Absolute { .. }
                | bald_resolve_types::Definition::DiscardedCommon { .. } => 0,
            }
        };
        symbol_flags[index].write(
            (u8::from(
                symbol_type == STT_SECTION && placed.is_some_and(|(_, placement)| placement.out_sec == MERGE_SEC),
            ) * MERGE)
                | (u8::from(WIDE && global.value.resolved_value() >= SMALL_ADDRESS_LIMIT) * WIDE_ADDRESS)
                | import_flags
                | (u8::from(discarded) * DISCARDED)
                | (u8::from(symbol_type == STT_TLS) * TLS),
        );
    }
    // SAFETY: each slot below local_count was initialized exactly
    // once; the MaybeUninit suffix is never exposed.
    let mut local_symbols = unsafe {
        std::slice::from_raw_parts(
            local_symbols.as_ptr().cast::<(Sym, &'link [u8])>(),
            local_count.min(local_symbols.len()),
        )
    };
    // SAFETY: the symbol loops initialize every flag slot exactly
    // once before any per-file table is exposed.
    let symbol_flags = unsafe { std::slice::from_raw_parts(symbol_flags.as_ptr().cast::<u8>(), symbol_flags.len()) };
    let mut indices: &'link [u32] = if context.prep.record_origins { &local_indices[..local_count] } else { &[] };
    if !context.prep.lld
        && !local_symbols.is_empty()
        && !object.symbols[..local_capacity].iter().any(|symbol| symbol.sym_type() == STT_FILE)
    {
        let (path, member) = object.origin.file_names(object.name);
        let name = member.unwrap_or(path).rsplit(['/', '\\']).next().unwrap_or(path).as_bytes();
        context.storage.with_arena(|arena| {
            let records = arena.slice_uninit::<(Sym, &'link [u8])>(local_count + 1);
            records[0].write((
                Sym { st_info: STT_FILE, st_shndx: SHN_ABS, st_name: 0, st_other: 0, st_value: 0, st_size: 0 },
                name,
            ));
            for (slot, &record) in records[1..].iter_mut().zip(local_symbols) {
                slot.write(record);
            }
            // SAFETY: the FILE record and every copied local initialize the full slice.
            local_symbols = unsafe { std::slice::from_raw_parts(records.as_ptr().cast(), records.len()) };
            if context.prep.record_origins {
                let grown = arena.slice_zeroed::<u32>(local_count + 1);
                grown[1..].copy_from_slice(indices);
                indices = grown;
            }
        });
    }
    FileSymbols { values, symbol_flags, local_symbols, local_indices: indices }
}

/// The zero-valued global's winning definition determines whether it was
/// discarded. A lost weak copy may resolve to a live absolute zero elsewhere.
#[cold]
fn discarded_global(
    context: &FileSymbolContext<'_, '_, '_>,
    object: FileRef<'_>,
    file_index: usize,
    symbol: usize,
    definition: bald_resolve_types::Definition,
) -> bool {
    use bald_resolve_types::Definition;
    let (object, file, symbol) = match definition {
        Definition::DiscardedCommon { .. } => return true,
        Definition::Section(target) => (context.files[target.file.index()], target.file.index(), target.sym.index()),
        Definition::WeakUndef | Definition::DeferredUndef => (object, file_index, symbol),
        Definition::Dynamic { source, .. } if source == bald_resolve_types::DynamicSource::UNRESOLVED => {
            // LLD shared output permits this ordinary dynamic import; GNU's
            // deliberate discarded-reference policy diagnoses it instead.
            if context.prep.lld {
                return false;
            }
            (object, file_index, symbol)
        }
        Definition::Common { .. }
        | Definition::LinkerDefined
        | Definition::Absolute { .. }
        | Definition::Dynamic { .. } => return false,
    };
    object
        .sym_real_section(symbol)
        .and_then(|section| context.layout.sections.placements[file].get(section.index()))
        .is_some_and(|placement| {
            placement.out_sec == DROPPED
                || (placement.out_sec == MERGE_SEC
                    && context.layout.sections.merge[placement.merge_map().index()]
                        .is_discarded(object.symbols[symbol].st_value))
        })
}
