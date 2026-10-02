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
    FileId, FileRef, GlobalId, InputSectionId, InputSymbolId, SymbolId, SymbolValue,
};
use bald_layout_assign_state::{PreparedLayout, PreparedSymbols};
use bald_layout_assign_symbols::prep::GlobalPrep;
use bald_layout_assign_symbols::section_sym_value;
use bald_layout_placement::{DROPPED, Deletions, EH_FRAME_SEC, MERGE_SEC};
use bald_layout_types::{CopyRelocation, GotTarget};
use bald_resolve_types::{Definition, Global, Resolution};

/// Where a label inside an input .eh_frame landed in the rebuilt .eh_frame:
/// the first of that section's records at or after `offset`, else the
/// output terminator. crtbeginT's __EH_FRAME_BEGIN__, which static startup
/// code hands to __register_frame_info, is one such label. Left at zero it is
/// unreachable from a program linked high — LoongArch's text starts at
/// 0x120000000, beyond a pcalau12i's ±2 GiB.
fn eh_frame_label(
    layout: &PreparedLayout<'_>,
    section: InputSectionId,
    offset: u64,
) -> Option<u64> {
    let eh_sec = layout.synthetic.eh_sec?;
    let eh = &layout.synthetic.eh;
    // Every AArch64 and ARM object labels its .eh_frame with a `$d`
    // mapping symbol, so a scan per label is quadratic in a large link.
    let at = eh
        .frags
        .partition_point(|f| (f.section, u64::from(f.in_off)) < (section, offset));
    let out_off = eh
        .frags
        .get(at)
        .filter(|f| f.section == section)
        .map_or(eh.size.saturating_sub(4), |f| f.out_off);
    Some(layout.sections.outsecs[eh_sec.index()].addr + out_off)
}

#[derive(Clone, Copy)]
pub struct GlobalOut<'link> {
    pub symbol: Sym,
    pub name: &'link [u8],
    pub origin: Option<InputSymbolId>,
}

const _: [(); std::mem::size_of::<(Sym, &'static [u8], Option<InputSymbolId>)>()] =
    [(); std::mem::size_of::<GlobalOut<'static>>()];

#[derive(Clone, Copy)]
pub struct FastGlobalOut<'link> {
    pub symbol: Sym,
    pub name: &'link [u8],
}

const _: [(); std::mem::size_of::<(Sym, &'static [u8])>()] =
    [(); std::mem::size_of::<FastGlobalOut<'static>>()];

pub struct FileSymbols<'link> {
    pub values: &'link [SymbolValue],
    pub merge_flags: &'link [bool],
    pub local_symbols: &'link [(Sym, &'link [u8])],
    pub local_indices: &'link [u32],
}

const _: [(); std::mem::size_of::<(
    &'static [SymbolValue],
    &'static [bool],
    &'static [(Sym, &'static [u8])],
    &'static [u32],
)>()] = [(); std::mem::size_of::<FileSymbols<'static>>()];

pub enum GlobalRecords<'link> {
    General(Vec<Option<GlobalOut<'link>>>),
    Fast(Vec<Option<FastGlobalOut<'link>>>),
}

pub struct GlobalResolveContext<'a, 'link> {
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
pub struct GlobalResolvePolicy<'a> {
    pub script: Option<&'a bald_script_sections::Sections>,
    pub gnu_unique: bool,
    pub emit_relocs: bool,
}

impl<'a, 'link> GlobalResolveContext<'a, 'link> {
    pub fn new(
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

    /// `array_bounds` for the section's load image (`--physical-image-base`).
    fn load_bounds(&self, name: &[u8]) -> (u64, u64) {
        self.symbols
            .by_name
            .get(name)
            .map(|section| {
                let section = &self.layout.sections.outsecs[section.index()];
                (section.lma, section.lma + section.size)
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

    pub fn resolve_general(
        &self,
        global_index: usize,
        global: &mut Global<'link>,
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
                // compiler-rt's crtend defines a hidden global
                // __EH_FRAME_LIST_END__ on its .eh_frame terminator.
                if let Some((section, placement)) = placed
                    && placement.out_sec == EH_FRAME_SEC
                    && let Some(address) = eh_frame_label(
                        self.layout,
                        InputSectionId::new(reference.file, section),
                        symbol.st_value,
                    )
                {
                    global.value = SymbolValue::resolved(address);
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
                    global.value = SymbolValue::resolved(self.prep.ifunc_address(
                        slot,
                        self.layout.synthetic.iplt_addr,
                        self.layout.synthetic.igot_addr,
                    ));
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
                            st_other: global.visibility()
                                | (symbol.st_other & self.prep.other_mask),
                            st_shndx: shndx,
                            st_value: if symbol.sym_type() == STT_TLS {
                                global.value.resolved_value() - self.prep.tls_vaddr
                            } else {
                                global.value.resolved_value()
                            },
                            st_size: placed.map_or(symbol.st_size, |(section, _)| {
                                self.deletions.remap_size(
                                    InputSectionId::new(reference.file, section),
                                    symbol.st_value,
                                    symbol.st_size,
                                )
                            }),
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
                        b"__ehdr_start" | b"__executable_start" | b"__dso_handle" => {
                            self.layout.image.base
                        }
                        b"_edata" | b"edata" => self.prep.file_backed_end,
                        b"etext" | b"_etext" | b"__etext" => self.prep.exec_end,
                        b"__bss_start" => self.prep.bss_start,
                        b"_end" | b"end" => self.prep.image_end,
                        b"_GLOBAL_OFFSET_TABLE_" => self.layout.synthetic.got_base,
                        b"_TLS_MODULE_BASE_" => self.prep.tls_vaddr,
                        b"__global_pointer$" => self.prep.gp_anchor,
                        b".TOC." => self.layout.synthetic.got_addr + 0x8000,
                        // GNU ld's: 32 KiB into `.sdata`, the reach of r13's
                        // signed displacements. mold's 0 without one.
                        b"_SDA_BASE_" => match self.array_bounds(b".sdata").0 {
                            0 => 0,
                            sdata => sdata + 0x8000,
                        },
                        b"_DYNAMIC" => self.array_bounds(b".dynamic").0,
                        b"__init_array_start" => self.array_bounds(b".init_array").0,
                        b"__init_array_end" => self.array_bounds(b".init_array").1,
                        b"__fini_array_start" => self.array_bounds(b".fini_array").0,
                        b"__fini_array_end" => self.array_bounds(b".fini_array").1,
                        b"__preinit_array_start" | b"__preinit_array_end" => 0,
                        b"__exidx_start" => self.array_bounds(b".ARM.exidx").0,
                        b"__exidx_end" => self.array_bounds(b".ARM.exidx").1,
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
                        name if name.starts_with(b"__phys_start_") => {
                            self.load_bounds(&name[b"__phys_start_".len()..]).0
                        }
                        name if name.starts_with(b"__phys_stop_") => {
                            self.load_bounds(&name[b"__phys_stop_".len()..]).1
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

    pub fn resolve_fast<const RELAXED: bool>(
        &self,
        global_index: usize,
        global: &mut Global<'link>,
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
                        InputSectionId::from_usize_unchecked(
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
                        st_other: global.visibility() | (symbol.st_other & self.prep.other_mask),
                        st_shndx: self.prep.sec_shndx[placement.out_sec.output_index()],
                        st_value: if symbol.sym_type() == STT_TLS {
                            value - self.prep.tls_vaddr
                        } else {
                            value
                        },
                        st_size: self.deletions.remap_size(
                            InputSectionId::from_usize_unchecked(
                                reference.file.index(),
                                shndx as usize,
                            ),
                            symbol.st_value,
                            symbol.st_size,
                        ),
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

/// The section `symbol` is defined in, for `.symtab` filtering.
fn defining_section(files: &[FileRef], global: &Global) -> Option<InputSectionId> {
    let Definition::Section(origin) = global.def else {
        return None;
    };
    let object = &files[origin.file.index()];
    let section = object.sym_real_section(origin.sym.index())?;
    Some(InputSectionId::new(origin.file, section))
}

/// `.symtab` leaves out symbols defined in a section ICF folded into an
/// identical copy, as Mold does: that copy's own symbols already name the
/// address, and on Chrome release the folded duplicates were 387k symbols
/// and 62 MB of output. Values are unchanged; only the records go.
pub fn drop_folded_global_records(
    records: &mut GlobalRecords<'_>,
    files: &[FileRef],
    resolution: &Resolution,
    folded: &bald_folded_sections::FoldedSections,
) {
    let folded_def = |index: usize| {
        defining_section(files, &resolution.globals[index])
            .is_some_and(|section| folded.contains(&section))
    };
    match records {
        GlobalRecords::General(records) => {
            records
                .par_iter_mut()
                .enumerate()
                .for_each(|(index, record)| {
                    if record.is_some() && folded_def(index) {
                        *record = None;
                    }
                });
        }
        GlobalRecords::Fast(records) => {
            records
                .par_iter_mut()
                .enumerate()
                .for_each(|(index, record)| {
                    if record.is_some() && folded_def(index) {
                        *record = None;
                    }
                });
        }
    }
}

pub fn filter_global_records(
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

pub struct FileSymbolContext<'a, 'link, 'retain> {
    pub storage: &'link LinkStorage,
    pub files: &'a [FileRef<'link>],
    pub resolution: &'a Resolution<'link>,
    pub layout: &'a PreparedLayout<'link>,
    pub prep: &'a GlobalPrep,
    pub discard_locals: bool,
    pub gnu_unique: bool,
    pub deletions: &'a Deletions,
    pub retain: Option<&'a FxHashSet<&'retain [u8]>>,
    /// Sections ICF folded away, whose symbols `.symtab` omits.
    pub folded: Option<&'a bald_folded_sections::FoldedSections>,
}

/// An assembler-temporary label, which ld leaves out of the symbol table:
/// `.L*`, and the `L0^A` LoongArch's gas gives every label it makes for
/// relaxation's sake (tens of thousands in a static glibc link).
#[inline]
fn assembler_local(name_tail: &[u8]) -> bool {
    name_tail.starts_with(b".L") || name_tail.starts_with(b"L0\x01\0")
}

/// The machines whose links delete instruction bytes and lay out again
/// until the deletions settle (RISC-V and LoongArch), and whose objects are
/// mostly assembler temporaries.
#[inline]
fn relaxing_machine(machine: u16) -> bool {
    machine == bald_elf::EM_RISCV || machine == bald_elf::EM_LOONGARCH
}

pub fn build_file_symbols<'link>(
    context: &FileSymbolContext<'_, 'link, '_>,
) -> Vec<FileSymbols<'link>> {
    // RISC-V and LoongArch relaxation repeats assignment between serial
    // planning passes. Batch short file tasks so idle workers do not
    // repeatedly steal tiny jobs. Leave at least one batch per worker and
    // retain fine splitting for the other backends.
    let files_per_task = if context
        .files
        .first()
        .is_some_and(|f| relaxing_machine(f.e_machine))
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
            if relaxing_machine(object.e_machine)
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
    let local_capacity = object.first_global.min(object.symbols.len());
    // RISC-V and LoongArch assemblers retain many temporary labels (`.L`,
    // `L0^A`) for paired relocations. They need values but never output
    // symbol records. Start their output records small; price the remaining
    // names only if actual emitted locals exhaust this space. Temporary
    // labels need no extra counting pass and cannot overflow a compact
    // worker arena.
    let local_record_capacity = if relaxing_machine(object.e_machine)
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
        if !undefined
            && symbol_type != STT_SECTION
            && let Some((section, placement)) = placed
            && placement.out_sec == EH_FRAME_SEC
            && let Some(address) = eh_frame_label(
                context.layout,
                InputSectionId::new(FileId::from_usize_unchecked(file_index), section),
                symbol.st_value,
            )
        {
            values[index] = SymbolValue::resolved(address);
        }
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
                                .section(InputSectionId::new(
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
                values[index] = SymbolValue::resolved(context.prep.ifunc_address(
                    slot,
                    context.layout.synthetic.iplt_addr,
                    context.layout.synthetic.igot_addr,
                ));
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
        if name_tail.first().copied().unwrap_or(0) == 0 || assembler_local(name_tail) {
            continue;
        }
        if context
            .retain
            .is_some_and(|retain| !retain.contains(name_tail))
        {
            continue;
        }
        if let (Some(folded), Some((section, _))) = (context.folded, placed)
            && folded.contains(&InputSectionId::new(
                FileId::from_usize_unchecked(file_index),
                section,
            ))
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
                    name.first().copied().unwrap_or(0) != 0 && !assembler_local(name)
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
                st_other: symbol.st_other & context.prep.other_mask,
                st_shndx: shndx,
                st_value: if symbol_type == STT_TLS {
                    values[index].resolved_value() - context.prep.tls_vaddr
                } else {
                    values[index].resolved_value()
                },
                st_size: placed.map_or(symbol.st_size, |(section, _)| {
                    context.deletions.remap_size(
                        InputSectionId::new(FileId::from_usize_unchecked(file_index), section),
                        symbol.st_value,
                        symbol.st_size,
                    )
                }),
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
pub fn assign_bulk_copies(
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
