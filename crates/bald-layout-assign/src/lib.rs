use anyhow::{Context, Result};
use rayon::prelude::*;
use rustc_hash::FxHashSet;

use bald_elf::{
    SHF_ALLOC, SHF_TLS, SHN_ABS, SHN_LORESERVE, SHN_UNDEF, STB_GLOBAL, STB_WEAK, STT_GNU_IFUNC,
    STT_NOTYPE, STT_OBJECT, STT_SECTION, STT_TLS, plain_binding,
};
use bald_elf_abi::Sym;
use bald_input_storage::LinkStorage;
use bald_input_types::{
    FileId, FileRef, GlobalId, InputSymbolId, SectionFold, SymbolId, SymbolValue,
};
use bald_layout_assign_finish::{FinishInputs, FinishOptions, finish};
use bald_layout_assign_relocs::{EmitRelocInputs, EmitRelocOutput, build as build_emit_relocs};
use bald_layout_assign_sections::{SectionOptions, prepare};
use bald_layout_assign_state::{Prepared, PreparedLayout, PreparedSymbols};
use bald_layout_assign_symbols::prep::{GlobalPrep, GlobalPrepRequest, prepare_globals};
use bald_layout_assign_symbols::{
    collect_global_records, compact_global_records, relocation_globals, section_sym_value,
};
use bald_layout_bin_types::Bin;
use bald_layout_dyn::DynShape;
use bald_layout_types::{
    CopyRelocation, DROPPED, Deletions, EH_FRAME_SEC, GotTarget, IPLT_ENTRY_SIZE, Layout,
    MERGE_SEC, SymChunk,
};
use bald_resolve_types::{Definition, Resolution};

#[derive(Clone, Copy)]
pub struct AssignOptions<'a> {
    pub sections: SectionOptions<'a>,
    pub finish: FinishOptions<'a>,
    pub relax_gp: bool,
    pub strip_all: bool,
    pub emit_relocs: bool,
    pub discard_locals: bool,
    pub retain_symbols: Option<&'a [Vec<u8>]>,
}

pub struct AssignInputs<'a, 'link> {
    pub storage: &'link LinkStorage,
    pub diagnostics: &'a bald_args_diagnostics::Diagnostics,
    pub files: &'a [FileRef<'link>],
    pub options: AssignOptions<'a>,
    pub deletions: Deletions,
    pub folds: &'a [SectionFold],
    pub incremental_recording: bool,
}

#[derive(Clone, Copy)]
struct GlobalOut<'link> {
    symbol: Sym,
    name: &'link [u8],
    origin: Option<InputSymbolId>,
}

const _: [(); std::mem::size_of::<(Sym, &'static [u8], Option<InputSymbolId>)>()] =
    [(); std::mem::size_of::<GlobalOut<'static>>()];

#[derive(Clone, Copy)]
struct FastGlobalOut<'link> {
    symbol: Sym,
    name: &'link [u8],
}

const _: [(); std::mem::size_of::<(Sym, &'static [u8])>()] =
    [(); std::mem::size_of::<FastGlobalOut<'static>>()];

struct FileSymbols<'link> {
    values: &'link [SymbolValue],
    merge_flags: &'link [bool],
    local_symbols: &'link [(Sym, &'link [u8])],
    local_indices: &'link [u32],
}

const _: [(); std::mem::size_of::<(
    &'static [SymbolValue],
    &'static [bool],
    &'static [(Sym, &'static [u8])],
    &'static [u32],
)>()] = [(); std::mem::size_of::<FileSymbols<'static>>()];

enum GlobalRecords<'link> {
    General(Vec<Option<GlobalOut<'link>>>),
    Fast(Vec<Option<FastGlobalOut<'link>>>),
}

struct GlobalResolveContext<'a, 'link> {
    files: &'a [FileRef<'link>],
    layout: &'a PreparedLayout<'link>,
    symbols: &'a PreparedSymbols,
    prep: &'a GlobalPrep,
    gnu_unique: bool,
    emit_relocs: bool,
    deletions: &'a Deletions,
    by_addr: Vec<(u64, u64, u16)>,
    absolute_syms: FxHashSet<Vec<u8>>,
}

#[derive(Clone, Copy)]
struct GlobalResolvePolicy<'a> {
    script: Option<&'a bald_script_sections::Sections>,
    gnu_unique: bool,
    emit_relocs: bool,
}

impl<'a, 'link> GlobalResolveContext<'a, 'link> {
    fn new(
        files: &'a [FileRef<'link>],
        layout: &'a PreparedLayout<'link>,
        symbols: &'a PreparedSymbols,
        prep: &'a GlobalPrep,
        policy: GlobalResolvePolicy<'_>,
        deletions: &'a Deletions,
    ) -> Self {
        // Which output section an address falls in, as a section-header index:
        // the allocated section with the largest address not above it, provided
        // the address is inside (its end counts — `_end` is the byte after
        // `.bss` and ld still calls it a `.bss` symbol). TLS sections are out:
        // their addresses are offsets into the thread image, not places.
        // Only when there is a symbol table to put them in: `sec_shndx` is
        // empty under `-s`.
        let mut by_addr: Vec<(u64, u64, u16)> = layout
            .sections
            .order
            .iter()
            .map(|section| &layout.sections.outsecs[section.index()])
            .zip(layout.sections.order.iter())
            .filter(|(o, _)| o.flags & SHF_ALLOC != 0 && o.flags & SHF_TLS == 0)
            .filter(|_| !prep.sec_shndx.is_empty())
            .map(|(o, section)| (o.addr, o.addr + o.size, prep.sec_shndx[section.index()]))
            .collect();
        by_addr.sort_unstable();
        let absolute_syms = policy
            .script
            .map(|script| {
                script
                    .absolute_symbols()
                    .into_iter()
                    .map(|name| name.as_bytes().to_vec())
                    .collect()
            })
            .unwrap_or_default();
        Self {
            files,
            layout,
            symbols,
            prep,
            gnu_unique: policy.gnu_unique,
            emit_relocs: policy.emit_relocs,
            deletions,
            by_addr,
            absolute_syms,
        }
    }

    fn array_bounds(&self, name: &[u8]) -> (u64, u64) {
        self.symbols
            .by_name
            .get(name)
            .map(|section| {
                let section = &self.layout.sections.outsecs[section.index()];
                (section.addr, section.addr + section.size)
            })
            .unwrap_or((0, 0))
    }

    fn section_of_value(&self, value: u64) -> Option<u16> {
        let at = self.by_addr.partition_point(|&(addr, _, _)| addr <= value);
        let below = &self.by_addr[..at];
        // Inside one, first. Then the one that ENDS here — `_end` is the
        // byte after `.bss` and ld still calls it a `.bss` symbol, even when
        // another (empty) section starts at that address. Only then the one
        // that starts here.
        below
            .iter()
            .rev()
            .find(|&&(addr, end, _)| addr <= value && value < end)
            .or_else(|| {
                below
                    .iter()
                    .rev()
                    .find(|&&(addr, end, _)| end == value && addr < end)
            })
            .or_else(|| below.iter().rev().find(|&&(addr, _, _)| addr == value))
            .map(|&(_, _, shndx)| shndx)
    }

    fn resolve_general(
        &self,
        global_index: usize,
        global: &mut bald_resolve_types::Global<'link>,
    ) -> Result<Option<GlobalOut<'link>>> {
        let outsecs = &self.layout.sections.outsecs;
        let placements = &self.layout.sections.placements;
        let merge = &self.layout.sections.merge;
        let iplt = &self.layout.synthetic.iplt;
        let emitted = match global.def {
            Definition::Section(reference) => {
                let object = &self.files[reference.file.index()];
                let symbol = &object.symbols[reference.sym.index()];
                let placed = object
                    .sym_real_section(reference.sym.index())
                    .and_then(|index| {
                        placements[reference.file.index()]
                            .get(index.index())
                            .map(|placement| (index, placement))
                    });
                // Globals whose defining section was garbage-collected are
                // unreferenced by construction; give them address 0.
                if placed.is_some_and(|(_, placement)| placement.out_sec == DROPPED) {
                    global.value = SymbolValue::ZERO;
                    return Ok(None);
                }
                global.value = SymbolValue::resolved(
                    section_sym_value(object, reference, placed, outsecs, merge, self.deletions)
                        .with_context(|| {
                            format!(
                                "resolving symbol {} in {}",
                                String::from_utf8_lossy(global.name),
                                object.name
                            )
                        })?,
                );
                // Referenced IFUNCs get a canonical .iplt stub address; the
                // raw resolver address feeds the IRELATIVE record instead.
                if symbol.sym_type() == STT_GNU_IFUNC
                    && let Some(&slot) =
                        iplt.slots
                            .get(&GotTarget::global(GlobalId::from_usize_unchecked(
                                global_index,
                            )))
                {
                    global.value = SymbolValue::resolved(
                        self.layout.synthetic.iplt_addr + slot.byte_offset(IPLT_ENTRY_SIZE),
                    );
                }
                if !self.prep.emit_symtab {
                    None
                } else {
                    let shndx = if symbol.is_abs() {
                        SHN_ABS
                    } else {
                        let (_, placement) = placed.with_context(|| {
                            format!(
                                "resolved symbol {} has no input section",
                                String::from_utf8_lossy(global.name)
                            )
                        })?;
                        if placement.out_sec == DROPPED || placement.out_sec == EH_FRAME_SEC {
                            return Ok(None);
                        }
                        if placement.out_sec == MERGE_SEC {
                            let fragment = &merge[placement.merge_map().index()];
                            self.prep.sec_shndx[fragment.outsec.index()]
                        } else {
                            self.prep.sec_shndx[placement.out_sec.output_index()]
                        }
                    };
                    Some(GlobalOut {
                        symbol: Sym {
                            st_name: 0,
                            st_info: plain_binding(symbol.st_info, self.gnu_unique),
                            st_other: global.visibility(),
                            st_shndx: shndx,
                            st_value: if symbol.sym_type() == STT_TLS {
                                global.value.resolved_value() - self.prep.tls_vaddr
                            } else {
                                global.value.resolved_value()
                            },
                            st_size: symbol.st_size,
                        },
                        name: global.name,
                        origin: Some(reference),
                    })
                }
            }
            Definition::Common { size, .. } => self.prep.emit_symtab.then_some(GlobalOut {
                symbol: Sym {
                    st_name: 0,
                    st_info: (STB_GLOBAL << 4) | STT_OBJECT,
                    st_other: global.visibility(),
                    st_shndx: self.prep.bss_shndx,
                    st_value: global.value.resolved_value(),
                    st_size: size,
                },
                name: global.name,
                origin: None,
            }),
            Definition::Absolute(value) => {
                global.value = SymbolValue::resolved(value);
                self.prep.emit_symtab.then_some(GlobalOut {
                    symbol: Sym {
                        st_name: 0,
                        st_info: (STB_GLOBAL << 4) | STT_NOTYPE,
                        st_other: global.visibility(),
                        st_shndx: SHN_ABS,
                        st_value: value,
                        st_size: 0,
                    },
                    name: global.name,
                    origin: None,
                })
            }
            Definition::WeakUndef => {
                global.value = SymbolValue::ZERO;
                // A kept relocation against it needs a name.
                (self.prep.emit_symtab && self.emit_relocs).then_some(GlobalOut {
                    symbol: Sym {
                        st_name: 0,
                        st_info: (STB_WEAK << 4) | STT_NOTYPE,
                        st_other: 0,
                        st_shndx: SHN_UNDEF,
                        st_value: 0,
                        st_size: 0,
                    },
                    name: global.name,
                    origin: None,
                })
            }
            Definition::DeferredUndef => {
                global.value = SymbolValue::deferred_undefined();
                None
            }
            Definition::Dynamic { sym_type, weak, .. } => {
                // Canonical PLT entry for functions, .bss copy for data with
                // direct references, 0 (GLOB_DAT slot) otherwise.
                global.value = SymbolValue::ZERO;
                if let Some(dynamic) = &self.layout.synthetic.dyn_info {
                    let global_id = GlobalId::from_usize_unchecked(global_index);
                    if let Some(address) = dynamic.plt_addr(outsecs, global_id) {
                        global.value = SymbolValue::resolved(address);
                    } else if let Some(copy) = dynamic
                        .metadata
                        .copies
                        .iter()
                        .find(|copy| copy.global == global_id)
                    {
                        global.value = SymbolValue::resolved(copy.address);
                    }
                }
                // An import is not in the static symbol table of an ordinary
                // link — it is in .dynsym, where the loader looks. Under
                // --emit-relocs it has to be: a relocation the link keeps has
                // to name the symbol it was against.
                (self.prep.emit_symtab && self.emit_relocs).then_some(GlobalOut {
                    symbol: Sym {
                        st_name: 0,
                        st_info: (if weak { STB_WEAK } else { STB_GLOBAL } << 4) | sym_type,
                        st_other: 0,
                        st_shndx: SHN_UNDEF,
                        st_value: 0,
                        st_size: 0,
                    },
                    name: global.name,
                    origin: None,
                })
            }
            Definition::LinkerDefined => {
                // A script assignment outranks the built-in meaning of a
                // name: a script that says `_end = 0x8000;` means it.
                let value = if let Some(&value) = self.symbols.script_syms.get(global.name) {
                    value
                } else {
                    match global.name {
                        b"__ehdr_start" | b"__executable_start" => self.layout.image.base,
                        b"_edata" | b"edata" => self.prep.file_backed_end,
                        b"etext" | b"_etext" | b"__etext" => self.prep.exec_end,
                        b"__bss_start" => self.prep.bss_start,
                        b"_end" | b"end" => self.prep.image_end,
                        b"_GLOBAL_OFFSET_TABLE_" => self.layout.synthetic.got_base,
                        b"_TLS_MODULE_BASE_" => self.prep.tls_vaddr,
                        b"__global_pointer$" => self.prep.gp_anchor,
                        b"_DYNAMIC" => self.array_bounds(b".dynamic").0,
                        b"__init_array_start" => self.array_bounds(b".init_array").0,
                        b"__init_array_end" => self.array_bounds(b".init_array").1,
                        b"__fini_array_start" => self.array_bounds(b".fini_array").0,
                        b"__fini_array_end" => self.array_bounds(b".fini_array").1,
                        b"__preinit_array_start" | b"__preinit_array_end" => 0,
                        b"__rela_iplt_start" | b"__rel_iplt_start" => {
                            self.symbols.rela_iplt_bounds.0
                        }
                        b"__rela_iplt_end" | b"__rel_iplt_end" => self.symbols.rela_iplt_bounds.1,
                        name if name.starts_with(b"__start_") => {
                            self.array_bounds(&name[b"__start_".len()..]).0
                        }
                        name if name.starts_with(b"__stop_") => {
                            self.array_bounds(&name[b"__stop_".len()..]).1
                        }
                        _ => unreachable!(),
                    }
                };
                global.value = SymbolValue::resolved(value);
                self.prep.emit_symtab.then(|| GlobalOut {
                    symbol: Sym {
                        st_name: 0,
                        st_info: (STB_GLOBAL << 4) | STT_NOTYPE,
                        st_other: global.visibility(),
                        // A linker-defined symbol belongs to the section
                        // its value falls in. It is absolute only when
                        // nothing contains it or the script says so.
                        st_shndx: if self.absolute_syms.contains(global.name) {
                            SHN_ABS
                        } else {
                            self.section_of_value(value).unwrap_or(SHN_ABS)
                        },
                        st_value: value,
                        st_size: 0,
                    },
                    name: global.name,
                    origin: None,
                })
            }
        };
        Ok(emitted)
    }

    fn resolve_fast<const RELAXED: bool>(
        &self,
        global_index: usize,
        global: &mut bald_resolve_types::Global<'link>,
    ) -> Result<Option<FastGlobalOut<'link>>> {
        if let Definition::Section(reference) = global.def {
            let object = &self.files[reference.file.index()];
            let symbol = &object.symbols[reference.sym.index()];
            let shndx = symbol.st_shndx;
            if shndx != SHN_UNDEF
                && shndx < SHN_LORESERVE
                && symbol.sym_type() != STT_GNU_IFUNC
                && let Some(placement) =
                    self.layout.sections.placements[reference.file.index()].get(shndx as usize)
                && placement.out_sec.output_section().is_some()
            {
                let offset = if RELAXED {
                    self.deletions.remap(
                        bald_input_types::InputSectionId::from_usize_unchecked(
                            reference.file.index(),
                            shndx as usize,
                        ),
                        symbol.st_value,
                    )
                } else {
                    symbol.st_value
                };
                let value = self.layout.sections.outsecs[placement.out_sec.output_index()].addr
                    + placement.offset
                    + offset;
                global.value = SymbolValue::resolved(value);
                return Ok(Some(FastGlobalOut {
                    symbol: Sym {
                        st_name: 0,
                        st_info: plain_binding(symbol.st_info, self.gnu_unique),
                        st_other: global.visibility(),
                        st_shndx: self.prep.sec_shndx[placement.out_sec.output_index()],
                        st_value: if symbol.sym_type() == STT_TLS {
                            value - self.prep.tls_vaddr
                        } else {
                            value
                        },
                        st_size: symbol.st_size,
                    },
                    name: global.name,
                }));
            }
        }
        self.resolve_general(global_index, global).map(|record| {
            record.map(|record| FastGlobalOut {
                symbol: record.symbol,
                name: record.name,
            })
        })
    }
}

fn filter_global_records(
    records: &mut GlobalRecords<'_>,
    retain: &FxHashSet<&[u8]>,
    needed: &[bool],
) {
    let keep = |index: usize, symbol: &Sym, name: &[u8]| {
        symbol.is_undef() || retain.contains(name) || needed.get(index).copied().unwrap_or(false)
    };
    match records {
        GlobalRecords::General(records) => {
            for (index, record) in records.iter_mut().enumerate() {
                if record
                    .as_ref()
                    .is_some_and(|record| !keep(index, &record.symbol, record.name))
                {
                    *record = None;
                }
            }
        }
        GlobalRecords::Fast(records) => {
            for (index, record) in records.iter_mut().enumerate() {
                if record
                    .as_ref()
                    .is_some_and(|record| !keep(index, &record.symbol, record.name))
                {
                    *record = None;
                }
            }
        }
    }
}

struct FileSymbolContext<'a, 'link, 'retain> {
    storage: &'link LinkStorage,
    files: &'a [FileRef<'link>],
    resolution: &'a Resolution<'link>,
    layout: &'a PreparedLayout<'link>,
    prep: &'a GlobalPrep,
    discard_locals: bool,
    gnu_unique: bool,
    deletions: &'a Deletions,
    retain: Option<&'a FxHashSet<&'retain [u8]>>,
}

fn build_file_symbols<'link>(
    context: &FileSymbolContext<'_, 'link, '_>,
) -> Vec<FileSymbols<'link>> {
    // RISC-V relaxation repeats assignment between serial planning passes.
    // Batch short file tasks so idle workers do not repeatedly steal tiny
    // jobs. Leave at least one batch per worker and retain fine splitting
    // for the other backends.
    let files_per_task = if context
        .files
        .first()
        .is_some_and(|f| f.e_machine == bald_elf::EM_RISCV)
    {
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
            if object.e_machine == bald_elf::EM_RISCV
                && object.first_global >= 4096
                && !context.deletions.is_empty()
            {
                build_object_symbols::<true>(context, file_index, object)
            } else {
                build_object_symbols::<false>(context, file_index, object)
            }
        })
        .collect()
}

#[inline]
fn build_object_symbols<'link, const CURSOR: bool>(
    context: &FileSymbolContext<'_, 'link, '_>,
    file_index: usize,
    object: FileRef<'link>,
) -> FileSymbols<'link> {
    let placements = &context.layout.sections.placements;
    let outsecs = &context.layout.sections.outsecs;
    let merge = &context.layout.sections.merge;
    let iplt = &context.layout.synthetic.iplt;

    // Arena-backed: these tables live for the rest of the link, so a
    // malloc/free pair per file is pure overhead.
    // SAFETY: both output records are smaller than each Sym in the
    // already-valid symbol table supplying this count.
    let local_capacity = object.first_global.min(object.symbols.len());
    // RISC-V assemblers retain many temporary labels for paired
    // relocations. They need values but never output symbol records.
    // Start their output records small; price the remaining names only if
    // actual emitted locals exhaust this space. Temporary labels need no
    // extra counting pass and cannot overflow a compact worker arena.
    let local_record_capacity = if object.e_machine == bald_elf::EM_RISCV
        && context.prep.emit_symtab
        && !context.discard_locals
    {
        local_capacity.min(64)
    } else {
        local_capacity
    };
    let (values, merge_flags, mut local_symbols, mut local_indices) =
        context.storage.with_arena(|arena| {
            // SAFETY: both output records are smaller than each Sym in
            // the already-valid symbol table supplying this count.
            let values =
                unsafe { arena.slice_zeroed_trusted_len::<SymbolValue>(object.symbols.len()) };
            let merge_flags =
                unsafe { arena.slice_uninit_trusted_len::<bool>(object.symbols.len()) };
            let local_symbols = if context.prep.emit_symtab && !context.discard_locals {
                arena.slice_uninit::<(Sym, &'link [u8])>(local_record_capacity)
            } else {
                &mut []
            };
            let local_indices = if context.prep.record_origins {
                // SAFETY: local_capacity is bounded by the validated
                // Sym table and u32 is smaller than Sym.
                unsafe { arena.slice_zeroed_trusted_len::<u32>(local_record_capacity) }
            } else {
                &mut []
            };
            (values, merge_flags, local_symbols, local_indices)
        });
    let mut local_count = 0usize;
    let mut ordinary_section = None;
    // The ELF symbol table is already partitioned at first_global.
    // Keep locals and globals in separate hot loops.
    for (index, symbol) in object.symbols[..local_capacity].iter().enumerate() {
        let symbol_type = symbol.sym_type();
        let undefined = symbol.is_undef();
        let placed = object.sym_real_section(index).and_then(|section_index| {
            placements[file_index]
                .get(section_index.index())
                .map(|placement| (section_index, placement))
        });
        merge_flags[index].write(
            symbol_type == STT_SECTION
                && placed.is_some_and(|(_, placement)| placement.out_sec == MERGE_SEC),
        );
        let dropped = placed.is_some_and(|(_, placement)| {
            placement.out_sec == DROPPED || placement.out_sec == EH_FRAME_SEC
        });
        if !undefined && !dropped {
            let value = if CURSOR
                && !symbol.is_abs()
                && let Some((section, placement)) = placed
                && placement.out_sec.output_section().is_some()
            {
                let base = outsecs[placement.out_sec.output_index()].addr + placement.offset;
                if symbol.st_value == 0 {
                    base
                } else {
                    if ordinary_section.as_ref().map(|(id, _)| *id) != Some(section) {
                        ordinary_section = Some((
                            section,
                            context
                                .deletions
                                .section(bald_input_types::InputSectionId::new(
                                    FileId::from_usize_unchecked(file_index),
                                    section,
                                ))
                                .map(|deletions| deletions.remapper()),
                        ));
                    }
                    let (_, remapper) = ordinary_section.as_mut().unwrap();
                    base + remapper
                        .as_mut()
                        .map_or(symbol.st_value, |cursor| cursor.remap(symbol.st_value))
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
            values[index] = SymbolValue::resolved(value);
            if symbol_type == STT_GNU_IFUNC
                && let Some(&slot) = iplt.slots.get(&GotTarget::local(
                    FileId::from_usize_unchecked(file_index),
                    SymbolId::from_usize_unchecked(index),
                ))
            {
                values[index] = SymbolValue::resolved(
                    context.layout.synthetic.iplt_addr + slot.byte_offset(IPLT_ENTRY_SIZE),
                );
            }
        }
        if !context.prep.emit_symtab
            || context.discard_locals
            || symbol_type == STT_SECTION
            || undefined
            || dropped
        {
            continue;
        }
        let name_tail = object.sym_name_tail(symbol);
        if name_tail.first().copied().unwrap_or(0) == 0 || name_tail.starts_with(b".L") {
            continue;
        }
        if context
            .retain
            .is_some_and(|retain| !retain.contains(name_tail))
        {
            continue;
        }
        let shndx = if symbol.is_abs() {
            SHN_ABS
        } else {
            let Some((_, placement)) = placed else {
                continue;
            };
            if placement.out_sec == MERGE_SEC {
                let fragment = &merge[placement.merge_map().index()];
                context.prep.sec_shndx[fragment.outsec.index()]
            } else {
                context.prep.sec_shndx[placement.out_sec.output_index()]
            }
        };
        if local_count == local_symbols.len() {
            // This is needed only once: the exact remaining-name upper bound
            // includes this symbol and every later possible emitted local.
            let remaining = object.symbols[index..local_capacity]
                .iter()
                .filter(|symbol| {
                    let name = object.sym_name_tail(symbol);
                    name.first().copied().unwrap_or(0) != 0 && !name.starts_with(b".L")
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
        local_symbols[local_count].write((
            Sym {
                st_name: 0,
                st_info: plain_binding(symbol.st_info, context.gnu_unique),
                st_other: 0,
                st_shndx: shndx,
                st_value: if symbol_type == STT_TLS {
                    values[index].resolved_value() - context.prep.tls_vaddr
                } else {
                    values[index].resolved_value()
                },
                st_size: symbol.st_size,
            },
            object.sym_name(symbol),
        ));
        if context.prep.record_origins {
            local_indices[local_count] = index as u32;
        }
        local_count += 1;
    }
    for (global_offset, symbol) in object.symbols[local_capacity..].iter().enumerate() {
        let index = local_capacity + global_offset;
        let symbol_type = symbol.sym_type();
        let placed = if symbol_type == STT_SECTION {
            object.sym_real_section(index).and_then(|section_index| {
                placements[file_index]
                    .get(section_index.index())
                    .map(|placement| (section_index, placement))
            })
        } else {
            None
        };
        merge_flags[index].write(
            symbol_type == STT_SECTION
                && placed.is_some_and(|(_, placement)| placement.out_sec == MERGE_SEC),
        );
        let global_index = context.resolution.file_globals[file_index][global_offset];
        values[index] = context.resolution.globals[global_index.index()].value;
    }
    // SAFETY: each slot below local_count was initialized exactly
    // once; the MaybeUninit suffix is never exposed.
    let local_symbols = unsafe {
        std::slice::from_raw_parts(
            local_symbols.as_ptr().cast::<(Sym, &'link [u8])>(),
            local_count,
        )
    };
    // SAFETY: the symbol loops initialize every flag slot exactly
    // once before any per-file table is exposed.
    let merge_flags = unsafe {
        std::slice::from_raw_parts(merge_flags.as_ptr().cast::<bool>(), merge_flags.len())
    };
    FileSymbols {
        values,
        merge_flags,
        local_symbols,
        local_indices: if context.prep.record_origins {
            &local_indices[..local_count]
        } else {
            &[]
        },
    }
}

// The ordinary resolver retains its linear lookup for small COPY tables. Large
// tables are detached during that pass, then assigned here in O(copies) time.
// Imported static-symbol records carry zero, so only the resolved values need
// updating, before per-file values and relocations consume them.
#[inline(never)]
fn assign_bulk_copies(
    layout: &mut PreparedLayout<'_>,
    resolution: &mut Resolution<'_>,
    copies: Vec<CopyRelocation>,
) {
    let dynamic = layout.synthetic.dyn_info.as_mut().unwrap();
    // Reverse traversal preserves find()'s first-match behavior for duplicates.
    for copy in copies.iter().rev() {
        if let Some(global) = resolution.globals.get_mut(copy.global.index())
            && matches!(global.def, Definition::Dynamic { .. })
            && dynamic
                .plt_addr(&layout.sections.outsecs, copy.global)
                .is_none()
        {
            global.value = SymbolValue::resolved(copy.address);
        }
    }
    dynamic.metadata.copies = copies;
}

pub fn assign_addresses<'link>(
    inputs: AssignInputs<'_, 'link>,
    resolution: &mut Resolution<'link>,
    bin: Bin<'link>,
    shape: DynShape,
) -> Result<Layout<'link>> {
    let AssignInputs {
        storage,
        diagnostics,
        files,
        options,
        deletions,
        folds,
        incremental_recording,
    } = inputs;
    let Prepared {
        mut layout,
        symbols,
        emit_reloc_secs,
    } = prepare(
        diagnostics,
        files,
        resolution,
        bin,
        shape,
        options.sections,
        &deletions,
    )?;
    let prep = prepare_globals(GlobalPrepRequest {
        vaddr: symbols.vaddr,
        base: layout.image.base,
        outsecs: &layout.sections.outsecs,
        by_name: &symbols.by_name,
        arch: options.sections.arch,
        relax_gp: options.relax_gp,
        shared: options.sections.shared,
        strip_all: options.strip_all,
        emit_relocs: options.emit_relocs,
        resolution,
        dyn_info: &mut layout.synthetic.dyn_info,
        common_sec: symbols.common_sec,
        common_sec_base: symbols.common_sec_base,
        common_offsets: &symbols.common_offsets,
        order: &layout.sections.order,
        tls: layout.synthetic.tls,
        incremental_recording,
    });
    // Check once per link, outside the per-global loop. Moving the Vec neither
    // allocates nor copies records; an empty table makes the normal lookup free.
    let bulk_copies = layout.synthetic.dyn_info.as_mut().and_then(|dynamic| {
        bald_performance_policy::symbols::PRODUCTION
            .bulk_copy_assignment(dynamic.metadata.copies.len())
            .then(|| std::mem::take(&mut dynamic.metadata.copies))
    });
    // Each global's value depends only on read-only shared state (placements,
    // outsecs, merge, iplt, dyn_info) and writes only its own slot, so this
    // scatters across cores. On large links (100k+ globals) it is a serial
    // hotspot otherwise. The optional output record is a by-product of the
    // same pass, replacing collect_symtab's second walk.
    let resolve_context = GlobalResolveContext::new(
        files,
        &layout,
        &symbols,
        &prep,
        GlobalResolvePolicy {
            script: options.sections.script,
            gnu_unique: options.finish.gnu_unique,
            emit_relocs: options.emit_relocs,
        },
        &deletions,
    );
    // Reuse the compact record path during repeated RISC-V assignment too.
    // Its ordinary-section fast path applies the shared relaxation remapper;
    // special definitions retain the general resolver. Other architectures
    // keep their established giant-table gate and non-relaxed specialization.
    let fast_regular_globals = prep.emit_symtab
        && !prep.record_origins
        && (options.sections.arch == bald_elf::Arch::Riscv64
            || (bald_performance_policy::symbols::PRODUCTION
                .fast_global_records(resolution.globals.len())
                && deletions.is_empty()));
    // Resolving a small run of RISC-V globals is cheaper than scheduling a
    // separate task for each subdivision, especially after GC discards most
    // definitions and relaxation repeats this pass.
    let symbols_per_task = if options.sections.arch == bald_elf::Arch::Riscv64
        && resolution.globals.len() / rayon::current_num_threads() >= 128
    {
        128
    } else {
        1
    };
    let mut global_records = if prep.emit_symtab {
        if fast_regular_globals {
            GlobalRecords::Fast(collect_global_records(
                &mut resolution.globals,
                symbols_per_task,
                |index, global| {
                    if options.sections.arch == bald_elf::Arch::Riscv64 {
                        resolve_context.resolve_fast::<true>(index, global)
                    } else {
                        resolve_context.resolve_fast::<false>(index, global)
                    }
                },
            )?)
        } else {
            GlobalRecords::General(collect_global_records(
                &mut resolution.globals,
                symbols_per_task,
                |index, global| resolve_context.resolve_general(index, global),
            )?)
        }
    } else {
        // The only failure is malformed input. Keep Result off Rayon's
        // per-item plumbing and publish the rare error through one slot.
        let val_err = std::sync::Mutex::new(None);
        resolution
            .globals
            .par_iter_mut()
            .with_min_len(symbols_per_task)
            .enumerate()
            .for_each(|(index, global)| {
                if let Err(error) = resolve_context.resolve_general(index, global) {
                    *val_err
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(error);
                }
            });
        let validation_error = val_err
            .into_inner()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(error) = validation_error {
            return Err(error);
        }
        GlobalRecords::General(Vec::new())
    };
    drop(resolve_context);
    if let Some(copies) = bulk_copies {
        assign_bulk_copies(&mut layout, resolution, copies);
    }

    // --retain-symbols-file: the file lists the only names `.symtab` keeps.
    let retain_set: Option<FxHashSet<&[u8]>> = options
        .retain_symbols
        .map(|names| names.iter().map(Vec::as_slice).collect());
    if let Some(retain) = &retain_set {
        // A global that a kept relocation names stays whichever way the file
        // votes: the record has to point at a symbol, and ld keeps the ones
        // relocations need for the same reason. Locals need no rescue — a
        // dropped local's relocation is described by its section and an
        // offset within it, exactly as a compiler temporary's already is.
        let needed = if options.emit_relocs {
            relocation_globals(files, &layout.sections.placements, resolution)?
        } else {
            Vec::new()
        };
        filter_global_records(&mut global_records, retain, &needed);
    }
    let file_symbol_context = FileSymbolContext {
        storage,
        files,
        resolution,
        layout: &layout,
        prep: &prep,
        discard_locals: options.discard_locals,
        gnu_unique: options.finish.gnu_unique,
        deletions: &deletions,
        retain: retain_set.as_ref(),
    };
    // Compact globals concurrently with the per-file value/local-symbol
    // pass. Both are stable indexed scatters, preserving the established
    // file-then-resolution output order byte for byte.
    let ((global_syms, global_origins), per_file) = rayon::join(
        || {
            if !prep.emit_symtab {
                return (Vec::new(), Vec::new());
            }
            match &global_records {
                GlobalRecords::General(records) => {
                    compact_global_records(records, prep.record_origins, |record| {
                        ((record.symbol, record.name), record.origin)
                    })
                }
                GlobalRecords::Fast(records) => compact_global_records(records, false, |record| {
                    ((record.symbol, record.name), None)
                }),
            }
        },
        || build_file_symbols(&file_symbol_context),
    );
    let mut values = Vec::with_capacity(per_file.len());
    let mut merge_sym = Vec::with_capacity(per_file.len());
    let mut local_chunks: Vec<SymChunk<'link>> =
        Vec::with_capacity(if prep.emit_symtab { per_file.len() } else { 0 });
    let mut local_idxs = Vec::with_capacity(if prep.emit_symtab { per_file.len() } else { 0 });
    for file in per_file {
        values.push(file.values);
        merge_sym.push(file.merge_flags);
        if prep.emit_symtab {
            local_chunks.push(file.local_symbols);
            local_idxs.push(file.local_indices);
        }
    }
    let global_present: Vec<bool> = match &global_records {
        GlobalRecords::General(records) => records.iter().map(Option::is_some).collect(),
        GlobalRecords::Fast(records) => records.iter().map(Option::is_some).collect(),
    };
    let EmitRelocOutput {
        emit_relocs,
        section_syms,
    } = build_emit_relocs(EmitRelocInputs {
        storage,
        files,
        resolution,
        deletions: &deletions,
        emit_reloc_secs: &emit_reloc_secs,
        emit_symtab: prep.emit_symtab,
        outsecs: &layout.sections.outsecs,
        order: &layout.sections.order,
        sec_shndx: &prep.sec_shndx,
        local_chunks: &local_chunks,
        local_idxs: &local_idxs,
        global_present: &global_present,
        placements: &layout.sections.placements,
        merge: &layout.sections.merge,
    })?;
    if let Some(section_syms) = section_syms {
        local_chunks.push(storage.retain(section_syms).as_slice());
        local_idxs.push(&[]);
    }
    finish(FinishInputs {
        files,
        resolution,
        options: options.finish,
        deletions,
        folds,
        prepared: layout,
        local_chunks,
        global_syms,
        local_idxs,
        global_origins,
        emit_relocs,
        values,
        merge_sym,
        gp_addr: prep.gp_addr,
    })
}
