use anyhow::{Context, Result};
use bald_script_expr::eval::SymbolSection;
use rustc_hash::{FxHashMap, FxHashSet};

use bald_elf_abi::Sym;
use bald_elf_types::{
    Arch, SHF_ALLOC, SHF_TLS, SHN_ABS, SHN_LORESERVE, SHN_UNDEF, STB_GLOBAL, STB_LOCAL, STB_WEAK,
    STT_GNU_IFUNC, STT_NOTYPE, STT_OBJECT, STT_TLS, plain_binding,
};
use bald_input_types::{FileRef, GlobalId, InputSectionId, InputSymbolId, SymbolValue};
use bald_layout_assign_state::{PreparedLayout, PreparedSymbols};
use bald_layout_assign_symbols::prep::GlobalPrep;
use bald_layout_assign_symbols::{PrefetchStage, section_sym_value};
use bald_layout_placement::{DROPPED, Deletions, EH_FRAME_SEC, MERGE_SEC, symbol_section};
use bald_layout_types::{CopyRelocation, GotTarget};
use bald_parallel_write::prefetch_read;
use bald_resolve_types::{Definition, Global, Resolution, ScriptSection};

/// Where a label inside an input .eh_frame landed in the rebuilt .eh_frame:
/// the first record at or after `offset` in that section or, past its last
/// one, in the sections after it (records are laid out in input-section
/// order, as ld lays the sections out), else the output terminator.
/// crtbeginT's __EH_FRAME_BEGIN__, which static startup code hands to
/// __register_frame_info, is one such label, at the start of an empty
/// section: it names the records of the objects linked after it. Its code
/// refers to it through the section symbol, `mov $.eh_frame, %edi`, which is
/// the label at offset zero. Left at zero it is unreachable from a program
/// linked high — LoongArch's text starts at 0x120000000, beyond a
/// pcalau12i's ±2 GiB.
pub fn eh_frame_label(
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
        .map_or(eh.size.saturating_sub(4), |f| f.out_off);
    Some(layout.sections.outsecs[eh_sec.index()].addr + eh.base + out_off)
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
    by_addr: Vec<(u64, u64, u32)>,
    absolute_syms: FxHashSet<Vec<u8>>,
    rejected: &'a rustc_hash::FxHashMap<GlobalId, bald_resolve_types::RejectedSymbol>,
    shared: bool,
    relocation_needed: &'a [bool],
    linker_aliases: &'a [(&'a [u8], &'a [u8])],
    /// Each linker alias's ordinary target (a COMMON's) with its value and
    /// type; see [`Self::settle_alias_targets`].
    alias_targets: FxHashMap<&'a [u8], (u64, u8)>,
}

#[derive(Clone, Copy)]
pub struct GlobalResolvePolicy<'a> {
    pub rejected: &'a rustc_hash::FxHashMap<GlobalId, bald_resolve_types::RejectedSymbol>,
    pub shared: bool,
    pub relocation_needed: &'a [bool],
    pub script: Option<&'a bald_script_sections::Sections>,
    pub gnu_unique: bool,
    pub emit_relocs: bool,
    /// See `Resolution::linker_aliases`.
    pub linker_aliases: &'a [(&'a [u8], &'a [u8])],
}

impl<'a, 'link> GlobalResolveContext<'a, 'link> {
    pub fn new(
        files: &'a [FileRef<'link>],
        layout: &'a PreparedLayout<'link>,
        symbols: &'a PreparedSymbols,
        prep: &'a GlobalPrep,
        policy: GlobalResolvePolicy<'a>,
        deletions: &'a Deletions,
    ) -> Self {
        // Which output section an address falls in, as a section-header index:
        // the allocated section with the largest address not above it, provided
        // the address is inside (its end counts — `_end` is the byte after
        // `.bss` and ld still calls it a `.bss` symbol). TLS sections are out:
        // their addresses are offsets into the thread image, not places.
        // Only when there is a symbol table to put them in: `sec_shndx` is
        // empty under `-s`.
        let mut by_addr: Vec<(u64, u64, u32)> = layout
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
        // Only evaluated assignments can need fallback metadata. Unused
        // PROVIDEs have no value and must not build a names index here.
        let absolute_syms = policy
            .script
            .filter(|_| !symbols.script_syms.is_empty())
            .map(|script| {
                script
                    .absolute_symbols()
                    .into_iter()
                    .filter(|name| symbols.script_syms.contains_key(name.as_bytes()))
                    .map(|name| name.as_bytes().to_vec())
                    .collect()
            })
            .unwrap_or_default();
        Self {
            rejected: policy.rejected,
            shared: policy.shared,
            relocation_needed: policy.relocation_needed,
            linker_aliases: policy.linker_aliases,
            alias_targets: FxHashMap::default(),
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

    /// Value the ordinary symbols `--defsym` aliases name (a COMMON's, which
    /// has its slot only now), before the aliases themselves are valued.
    pub fn settle_alias_targets(&mut self, resolution: &Resolution<'link>) -> Result<()> {
        for &(_, target) in self.linker_aliases {
            let Some(index) = resolution.lookup_idx(target) else {
                continue;
            };
            let global = &resolution.globals[index.index()];
            let sym_type = match global.def {
                Definition::LinkerDefined => continue,
                Definition::Common { .. } | Definition::DiscardedCommon { .. } => STT_OBJECT,
                Definition::Section(r) => {
                    self.files[r.file.index()].symbols[r.sym.index()].sym_type()
                }
                _ => STT_NOTYPE,
            };
            let mut copy = Global {
                name: global.name,
                def: global.def,
                value: global.value,
                rank: global.rank,
                strong_ref: global.strong_ref,
                undef_type: global.undef_type,
                visibility: global.visibility,
                tls: global.tls,
                lost_weak_copy: global.lost_weak_copy,
            };
            self.resolve_general(index.index(), &mut copy)?;
            (self.alias_targets).insert(target, (copy.value.resolved_value(), sym_type));
        }
        Ok(())
    }

    /// The type of the ordinary symbol a chain of aliases ends at.
    fn alias_type<'n>(&self, mut name: &'n [u8]) -> u8
    where
        'a: 'n,
    {
        for _ in 0..=self.linker_aliases.len() {
            if let Some(&(_, sym_type)) = self.alias_targets.get(name) {
                return sym_type;
            }
            match self.linker_aliases.iter().find(|(alias, _)| *alias == name) {
                Some(&(_, target)) => name = target,
                None => break,
            }
        }
        STT_NOTYPE
    }

    /// What a name the linker makes is worth. A script assignment outranks
    /// its built-in meaning: a script that says `_end = 0x8000;` means it.
    /// A `--defsym` alias of one is worth what its target is.
    fn linker_value(&self, mut name: &'a [u8]) -> u64 {
        for _ in 0..=self.linker_aliases.len() {
            if let Some(&value) = self.symbols.script_syms.get(name) {
                return value;
            }
            match self.linker_aliases.iter().find(|(alias, _)| *alias == name) {
                Some(&(_, target)) => name = target,
                None => break,
            }
        }
        if let Some(&(value, _)) = self.alias_targets.get(name) {
            return value;
        }
        match name {
            b"__ehdr_start" | b"__executable_start" | b"__dso_handle" => self.layout.image.base,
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
            b"__init_array_start" => self.init_array_bounds(b".init_array").0,
            b"__init_array_end" => self.init_array_bounds(b".init_array").1,
            b"__fini_array_start" => self.init_array_bounds(b".fini_array").0,
            b"__fini_array_end" => self.init_array_bounds(b".fini_array").1,
            b"__preinit_array_start" => self.init_array_bounds(b".preinit_array").0,
            b"__preinit_array_end" => self.init_array_bounds(b".preinit_array").1,
            b"__exidx_start" => self.array_bounds(b".ARM.exidx").0,
            b"__exidx_end" => self.array_bounds(b".ARM.exidx").1,
            b"__rela_iplt_start" | b"__rel_iplt_start" => self.symbols.rela_iplt_bounds.0,
            b"__rela_iplt_end" | b"__rel_iplt_end" => self.symbols.rela_iplt_bounds.1,
            name if name.starts_with(b"__start_") => {
                self.array_bounds(&name[b"__start_".len()..]).0
            }
            name if name.starts_with(b"__stop_") => self.array_bounds(&name[b"__stop_".len()..]).1,
            name if name.starts_with(b"__phys_start_") => {
                self.load_bounds(&name[b"__phys_start_".len()..]).0
            }
            name if name.starts_with(b"__phys_stop_") => {
                self.load_bounds(&name[b"__phys_stop_".len()..]).1
            }
            _ => unreachable!(),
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

    /// `array_bounds` for an init/fini array, which startup code reaches
    /// PC-relative: the image base when there is none, as lld defines them
    /// (GNU ld's script places them where the section would be), so the
    /// empty range is inside the image rather than at 0, out of reach.
    fn init_array_bounds(&self, name: &[u8]) -> (u64, u64) {
        match self.symbols.by_name.get(name) {
            Some(_) => self.array_bounds(name),
            None => (self.layout.image.base, self.layout.image.base),
        }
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

    pub fn section_of_value(&self, value: u64) -> Option<u32> {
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

    /// The section a linker-defined or script-assigned symbol belongs to:
    /// the one ld's evaluation of its script expression gave it, else the
    /// section its value falls in, absolute only when nothing contains it
    /// or the script says so.
    fn section_index(&self, section: &bald_script_expr::SectionRef) -> Option<usize> {
        match section {
            bald_script_expr::SectionRef::Undefined => None,
            bald_script_expr::SectionRef::Name(name) => self
                .symbols
                .by_name
                .get(name.as_bytes())
                .map(|id| id.index()),
            bald_script_expr::SectionRef::Output(index) => Some(*index as usize),
        }
    }

    /// `(st_shndx, extended index)`, as `symbol_section` pairs them.
    fn script_symbol_shndx(&self, name: &[u8], value: u64) -> (u16, u32) {
        let by_value = || {
            self.section_of_value(value)
                .map_or((SHN_ABS, 0), symbol_section)
        };
        match self.symbols.script_sym_sections.get(name) {
            Some(SymbolSection::Section(bald_script_expr::SectionRef::Undefined)) => (SHN_UNDEF, 0),
            Some(SymbolSection::Absolute) => (SHN_ABS, 0),
            Some(SymbolSection::Section(section) | SymbolSection::DotIn(section)) => self
                .section_index(section)
                .and_then(|index| self.prep.sec_shndx.get(index).copied())
                .filter(|&shndx| shndx != 0)
                .map_or_else(by_value, symbol_section),
            Some(SymbolSection::Dot) => by_value(),
            None if self.absolute_syms.contains(name) => (SHN_ABS, 0),
            None => by_value(),
        }
    }

    /// Prefetch hints for `collect_global_records`: a global's defining
    /// symbol, then that symbol's section placement.
    #[inline(always)]
    pub fn prefetch(&self, global: &Global<'link>, stage: PrefetchStage) {
        let Definition::Section(reference) = global.def else {
            return;
        };
        let Some(object) = self.files.get(reference.file.index()) else {
            return;
        };
        if stage == PrefetchStage::Object {
            prefetch_read(&object.symbols);
            if let Some(placements) = self.layout.sections.placements.get(reference.file.index()) {
                prefetch_read(placements);
            }
            return;
        }
        let Some(symbol) = object.symbols.get(reference.sym.index()) else {
            return;
        };
        match stage {
            PrefetchStage::Object | PrefetchStage::Symbol => prefetch_read(symbol),
            PrefetchStage::Placement => {
                if let Some(placement) = self.layout.sections.placements[reference.file.index()]
                    .get(usize::from(symbol.st_shndx))
                {
                    prefetch_read(placement);
                }
            }
        }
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
                let value =
                    section_sym_value(object, reference, placed, outsecs, merge, self.deletions)
                        .with_context(|| {
                            format!(
                                "resolving symbol {} in {}",
                                String::from_utf8_lossy(global.name),
                                object.name
                            )
                        })?;
                reserved_check(global.name, value)?;
                global.value = SymbolValue::resolved(value);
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
                    let (shndx, index) = if symbol.is_abs() {
                        (SHN_ABS, 0)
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
                        symbol_section(if placement.out_sec == MERGE_SEC {
                            let fragment = &merge[placement.merge_map().index()];
                            self.prep.sec_shndx[fragment.outsec.index()]
                        } else {
                            self.prep.sec_shndx[placement.out_sec.output_index()]
                        })
                    };
                    Some(GlobalOut {
                        symbol: Sym {
                            st_name: index,
                            st_info: global
                                .defined_info(plain_binding(symbol.st_info, self.gnu_unique)),
                            st_other: global.visibility()
                                | (symbol.st_other & self.prep.other_mask),
                            st_shndx: shndx,
                            st_value: if symbol.sym_type() == STT_TLS {
                                global
                                    .value
                                    .resolved_value()
                                    .wrapping_sub(self.prep.tls_vaddr)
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
                    st_name: self.prep.common_shndx.1,
                    st_info: (STB_GLOBAL << 4) | STT_OBJECT,
                    st_other: global.visibility(),
                    st_shndx: self.prep.common_shndx.0,
                    st_value: global.value.resolved_value(),
                    st_size: size,
                },
                name: global.name,
                origin: None,
            }),
            Definition::Absolute(value) => {
                reserved_check(global.name, value)?;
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
            Definition::DiscardedCommon { .. } => {
                global.value = SymbolValue::ZERO;
                None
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
                    // A weak import's plain x86 PLT entry in an executable
                    // is only for its calls (which route there as an undefined weak one's
                    // do); its address is the loader's answer, so 0 here,
                    // as when the --as-needed library defining it is left
                    // out.
                    let calls_only = weak
                        && !dynamic.metadata.shared
                        && matches!(dynamic.metadata.arch, Arch::X86_64 | Arch::X86)
                        && !dynamic.metadata.canonical_plts.contains(&global_id);
                    if let Some(address) =
                        (dynamic.plt_addr(outsecs, global_id)).filter(|_| !calls_only)
                    {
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
                let value = self.linker_value(global.name);
                reserved_check(global.name, value)?;
                global.value = SymbolValue::resolved(value);
                let original = self
                    .rejected
                    .get(&GlobalId::from_usize_unchecked(global_index));
                let (shndx, index) = self.script_symbol_shndx(global.name, value);
                let emit = shndx != SHN_UNDEF
                    || original.is_some_and(|o| {
                        (!o.hidden && o.original.is_some() && self.shared)
                            || self
                                .relocation_needed
                                .get(global_index)
                                .copied()
                                .unwrap_or(false)
                    });
                (self.prep.emit_symtab && emit).then(|| GlobalOut {
                    symbol: Sym {
                        st_name: index,
                        st_info: (original.map_or(STB_GLOBAL, |o| {
                            bald_script_rejected::binding(
                                o,
                                self.files,
                                global.strong_reference().is_some() || shndx != SHN_UNDEF,
                            )
                        }) << 4)
                            | if self.alias_targets.is_empty() {
                                STT_NOTYPE
                            } else {
                                self.alias_type(global.name)
                            },
                        st_other: if original.is_some_and(|o| o.hidden) {
                            0
                        } else {
                            global.visibility()
                        },
                        // A linker-defined symbol belongs to the section
                        // its value falls in. It is absolute only when
                        // nothing contains it or the script says so.
                        st_shndx: shndx,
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
                // The input section the deletions are keyed by, not the
                // output section the record names below.
                let section =
                    InputSectionId::from_usize_unchecked(reference.file.index(), shndx as usize);
                let offset = if RELAXED {
                    self.deletions.remap(section, symbol.st_value)
                } else {
                    symbol.st_value
                };
                let value = self.layout.sections.outsecs[placement.out_sec.output_index()].addr
                    + placement.offset
                    + offset;
                global.value = SymbolValue::resolved(value);
                let (out_shndx, index) =
                    symbol_section(self.prep.sec_shndx[placement.out_sec.output_index()]);
                return Ok(Some(FastGlobalOut {
                    symbol: Sym {
                        st_name: index,
                        st_info: global
                            .defined_info(plain_binding(symbol.st_info, self.gnu_unique)),
                        st_other: global.visibility() | (symbol.st_other & self.prep.other_mask),
                        st_shndx: out_shndx,
                        st_value: if symbol.sym_type() == STT_TLS {
                            value.wrapping_sub(self.prep.tls_vaddr)
                        } else {
                            value
                        },
                        st_size: self.deletions.remap_size(
                            section,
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
///
/// Callers test each global right after resolving it, while its defining
/// symbol is still in cache: a separate pass over every record re-read
/// each definition's symbol cold (0.7% of a Chrome release link).
#[inline]
pub fn defined_in_folded(
    files: &[FileRef],
    global: &Global,
    folded: &bald_folded_sections::FoldedSections,
) -> bool {
    defining_section(files, global).is_some_and(|section| folded.contains(&section))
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

/// Give the `.symtab` records of script assignments outside SECTIONS the
/// type and section the reference linker gives them (see
/// `Resolution::script_symbols`); .dynsym reads the same table.
pub fn script_symbol_records(
    records: &mut GlobalRecords<'_>,
    resolution: &Resolution<'_>,
    context: &GlobalResolveContext<'_, '_>,
) {
    for symbol in &resolution.script_symbols {
        let record = match records {
            GlobalRecords::General(records) => records
                .get_mut(symbol.global.index())
                .and_then(Option::as_mut)
                .map(|record| &mut record.symbol),
            GlobalRecords::Fast(records) => records
                .get_mut(symbol.global.index())
                .and_then(Option::as_mut)
                .map(|record| &mut record.symbol),
        };
        let Some(record) = record.filter(|record| record.st_shndx != SHN_UNDEF) else {
            continue;
        };
        record.st_info = (record.st_info & 0xf0) | symbol.sym_type;
        // A thread-local's value is its offset in the TLS segment, as for
        // the thread-local it names.
        if symbol.sym_type == STT_TLS {
            record.st_value = record.st_value.wrapping_sub(context.prep.tls_vaddr);
        }
        match symbol.section {
            ScriptSection::Evaluated => {}
            // `st_name` carries the extended section index until the
            // records are written (see `symbol_section`).
            ScriptSection::Absolute => (record.st_shndx, record.st_name) = (SHN_ABS, 0),
            ScriptSection::RelativeTo(global) => {
                let value = resolution.globals[global.index()].value.resolved_value();
                if let Some(shndx) = context.section_of_value(value) {
                    (record.st_shndx, record.st_name) = symbol_section(shndx);
                }
            }
        }
    }
}

/// A `--defsym` alias is a symbol of its own, of size 0 in `.symtab` as in
/// ld.bfd and lld, rather than its target's size.
pub fn zero_alias_sizes(records: &mut GlobalRecords<'_>, aliases: &[GlobalId]) {
    for alias in aliases {
        let symbol = match records {
            GlobalRecords::General(records) => records
                .get_mut(alias.index())
                .and_then(Option::as_mut)
                .map(|record| &mut record.symbol),
            GlobalRecords::Fast(records) => records
                .get_mut(alias.index())
                .and_then(Option::as_mut)
                .map(|record| &mut record.symbol),
        };
        if let Some(symbol) = symbol {
            symbol.st_size = 0;
        }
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

/// A symbol defined to the value bald marks deferred-undefined symbols with
/// would read as undefined; say so instead.
#[inline(always)]
fn reserved_check(name: &[u8], value: u64) -> Result<()> {
    if SymbolValue::is_reserved(value) {
        return Err(reserved_value(name, value));
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn reserved_value(name: &[u8], value: u64) -> anyhow::Error {
    anyhow::anyhow!(
        "symbol `{}` is defined as {value:#x}, a value bald reserves internally",
        String::from_utf8_lossy(name)
    )
}

/// Whether a global's `.symtab` record is written `STB_LOCAL`, as GNU ld
/// and lld write it: a definition with hidden or internal visibility, the
/// GOT symbol (which both define hidden), or one
/// [`localize_script_records`] marked. Its visibility stays, as in lld (GNU
/// ld writes it default). Relocatable output, which keeps such symbols
/// global for the next link, never comes here.
#[inline]
pub fn is_local_record(symbol: &Sym, name: &[u8]) -> bool {
    // Cheapest tests first: this runs for every global record of a link.
    let visibility = symbol.st_other & 3;
    (visibility == 1
        || visibility == 2
        || symbol.st_info >> 4 == STB_LOCAL
        || (name.len() == 21 && name == b"_GLOBAL_OFFSET_TABLE_"))
        && !symbol.is_undef()
}

/// Mark the definitions the version script localizes `STB_LOCAL`.
pub fn localize_script_records(
    records: &mut GlobalRecords<'_>,
    globals: &[Global<'_>],
    script: &bald_version_script::VersionScript,
) {
    use rayon::prelude::*;
    let localize = |index: usize, symbol: &mut Sym, name: &[u8]| {
        if !symbol.is_undef()
            && script
                .classify_global(globals, index, name, false)
                .is_none()
        {
            symbol.st_info = (STB_LOCAL << 4) | (symbol.st_info & 0xf);
        }
    };
    match records {
        GlobalRecords::General(records) => {
            (records.par_iter_mut().enumerate()).for_each(|(index, record)| {
                if let Some(record) = record {
                    localize(index, &mut record.symbol, record.name);
                }
            })
        }
        GlobalRecords::Fast(records) => {
            (records.par_iter_mut().enumerate()).for_each(|(index, record)| {
                if let Some(record) = record {
                    localize(index, &mut record.symbol, record.name);
                }
            })
        }
    }
}
