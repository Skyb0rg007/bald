use anyhow::{Context, Result};
use bald_elf_abi::Sym;
use bald_elf_types::{
    Arch, SHF_ALLOC, SHF_TLS, SHN_ABS, SHN_LORESERVE, SHN_UNDEF, STB_GLOBAL, STB_LOCAL, STB_WEAK,
    STT_GNU_IFUNC, STT_NOTYPE, STT_OBJECT, STT_TLS, plain_binding,
};
use bald_got_types::GotTarget;
use bald_input_types::{FileRef, GlobalId, InputSectionId, InputSymbolId, SymbolValue};
use bald_layout_assign_state::{PreparedLayout, PreparedSymbols};
use bald_layout_assign_symbols::prep::GlobalPrep;
use bald_layout_assign_symbols::{PrefetchStage, section_sym_value};
use bald_layout_placement::{DROPPED, Deletions, EH_FRAME_SEC, MERGE_SEC, symbol_section};
use bald_layout_types::CopyRelocation;
use bald_parallel_write::prefetch_read;
use bald_resolve_types::{Definition, Global, Resolution, StrongReference};
use bald_script_expr::eval::SymbolSection;
use rustc_hash::{FxHashMap, FxHashSet};
/// Where a label inside an input .eh_frame landed in the rebuilt .eh_frame:
/// the byte within its surviving record, else the first record at or after
/// `offset`, including in subsequent input sections (records are laid out
/// in input-section order, as ld lays the sections out), else the terminator.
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
    // Exact record starts retain the existing lookup. An interior label
    // belongs to the preceding record, not to the next record's header.
    if offset != 0
        && let Some(previous) = at.checked_sub(1).map(|index| &eh.frags[index])
        && previous.section == section
        && offset - u64::from(previous.in_off) < u64::from(previous.len)
    {
        return Some(
            layout.sections.outsecs[eh_sec.index()].addr + eh.base + previous.out_off + offset
                - u64::from(previous.in_off),
        );
    }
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
    deletions: &'a Deletions,
    by_addr: Vec<(u64, u64, u32)>,
    absolute_syms: FxHashSet<Vec<u8>>,
    rejected: &'a rustc_hash::FxHashMap<GlobalId, bald_resolve_types::RejectedSymbol>,
    shared: bool,
    lld: bool,
    gnu_arrays: bool,
    relocation_needed: &'a [bool],
    linker_aliases: &'a [(&'a [u8], &'a [u8])],
    /// Each linker alias's ordinary target with its value and
    /// type; see [`Self::settle_alias_targets`].
    alias_targets: FxHashMap<&'a [u8], (u64, u8)>,
}

#[derive(Clone, Copy)]
pub struct GlobalResolvePolicy<'a> {
    pub rejected: &'a rustc_hash::FxHashMap<GlobalId, bald_resolve_types::RejectedSymbol>,
    pub shared: bool,
    pub lld: bool,
    pub relocation_needed: &'a [bool],
    pub script: Option<&'a bald_script_sections::Sections>,
    pub gnu_unique: bool,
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
            lld: policy.lld,
            gnu_arrays: !policy.lld && policy.script.is_none(),
            relocation_needed: policy.relocation_needed,
            linker_aliases: policy.linker_aliases,
            alias_targets: FxHashMap::default(),
            files,
            layout,
            symbols,
            prep,
            gnu_unique: policy.gnu_unique,
            deletions,
            by_addr,
            absolute_syms,
        }
    }
    /// Value ordinary targets (COMMONs and imports get their slots only at
    /// layout) before the `--defsym` aliases themselves are valued. `bulk`
    /// is the COPY table detached for `assign_bulk_copies`, when it was.
    pub fn settle_alias_targets(
        &mut self,
        resolution: &Resolution<'link>,
        bulk: Option<&[CopyRelocation]>,
    ) -> Result<()> {
        for &(_, target) in self.linker_aliases {
            let Some(index) = resolution.lookup_idx(target) else {
                continue;
            };
            let global = &resolution.globals[index.index()];
            let sym_type = match global.def {
                Definition::LinkerDefined => continue,
                Definition::Common { .. } | Definition::DiscardedCommon { .. } => STT_OBJECT,
                Definition::Dynamic { sym_type, .. } => sym_type,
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
                lost_copy: global.lost_copy,
                version_alias: global.version_alias,
                variant_cc: global.variant_cc,
            };
            self.resolve_general(index.index(), &mut copy)?;
            // A detached COPY table is not in the layout yet: value the
            // target from it as `assign_bulk_copies` will.
            if let (Definition::Dynamic { .. }, Some(bulk), Some(d)) =
                (global.def, bulk, self.layout.synthetic.dyn_info.as_ref())
                && d.plt_addr(&self.layout.sections.outsecs, index).is_none()
                && let Some(slot) = bulk.iter().find(|c| c.global == index)
            {
                copy.value = SymbolValue::resolved(slot.address);
            }
            if let Definition::Dynamic { weak, .. } = global.def
                && !self.layout.synthetic.dyn_info.as_ref().is_some_and(|d| {
                    (bulk.unwrap_or(&d.metadata.copies).iter()).any(|c| c.global == index)
                        || (!(weak
                            && !d.metadata.shared
                            && matches!(d.metadata.arch, Arch::X86_64 | Arch::X86)
                            && !d.metadata.canonical_plts.contains(&index))
                            && d.plt_addr(&self.layout.sections.outsecs, index).is_some())
                })
            {
                anyhow::bail!(
                    "--defsym target `{}` has no link-time address",
                    String::from_utf8_lossy(target)
                );
            }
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
            None if self.gnu_arrays => {
                let rank = bald_layout_script_order::rank::section_rank(
                    name,
                    SHF_ALLOC | bald_elf_types::SHF_WRITE,
                    bald_elf_types::SHT_PROGBITS,
                );
                let value = self
                    .layout
                    .sections
                    .outsecs
                    .iter()
                    .filter(|s| s.flags & SHF_ALLOC != 0 && s.rank >= rank)
                    .map(|s| s.addr)
                    .min()
                    .unwrap_or(self.prep.image_end);
                (value, value)
            }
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

    /// TLS segment base for symbol values.
    pub fn tls_vaddr(&self) -> u64 {
        self.prep.tls_vaddr
    }

    /// The layout the values are assigned in.
    pub fn layout(&self) -> &'a PreparedLayout<'link> {
        self.layout
    }

    fn unused_discarded_copy(&self, index: usize, global: &Global<'_>) -> bool {
        global.lost_copy
            && global.strong_ref != Some(StrongReference::Forced)
            && self.relocation_needed.get(index).copied() != Some(true)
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
                let value = if let Some((section, placement)) = placed
                    && placement.out_sec == EH_FRAME_SEC
                {
                    eh_frame_label(
                        self.layout,
                        InputSectionId::new(reference.file, section),
                        symbol.st_value,
                    )
                    .context("unwind symbol has no output section")?
                } else {
                    section_sym_value(object, reference, placed, outsecs, merge, self.deletions)
                        .with_context(|| {
                            format!(
                                "resolving symbol {} in {}",
                                String::from_utf8_lossy(global.name),
                                object.name
                            )
                        })?
                };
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
                        if placement.out_sec == DROPPED {
                            return Ok(None);
                        }
                        symbol_section(if placement.out_sec == MERGE_SEC {
                            let fragment = &merge[placement.merge_map().index()];
                            self.prep.sec_shndx[fragment.outsec.index()]
                        } else if placement.out_sec == EH_FRAME_SEC {
                            self.prep.sec_shndx[self
                                .layout
                                .synthetic
                                .eh_sec
                                .context("unwind symbol has no output section")?
                                .index()]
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
                                | (u8::from(global.variant_cc) << 7)
                                | (symbol.st_other & self.prep.other_mask),
                            st_shndx: shndx,
                            // An IFUNC's record names its resolver, as GNU
                            // ld's does: its type and section say so, even
                            // when references use the canonical stub.
                            st_value: match symbol.sym_type() {
                                STT_TLS => self.prep.tls_offset(symbol, value, object.name)?,
                                _ => value,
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
                    st_name: if global.tls & bald_resolve_types::TLS_COMMON != 0 {
                        self.prep.tls_common_shndx.1
                    } else {
                        self.prep.common_shndx.1
                    },
                    st_info: (STB_GLOBAL << 4)
                        | if global.tls & bald_resolve_types::TLS_COMMON != 0 {
                            STT_TLS
                        } else {
                            STT_OBJECT
                        },
                    st_other: global.visibility() | (u8::from(global.variant_cc) << 7),
                    st_shndx: if global.tls & bald_resolve_types::TLS_COMMON != 0 {
                        self.prep.tls_common_shndx.0
                    } else {
                        self.prep.common_shndx.0
                    },
                    st_value: global.value.resolved_value().wrapping_sub(
                        if global.tls & bald_resolve_types::TLS_COMMON != 0 {
                            self.prep.tls_vaddr
                        } else {
                            0
                        },
                    ),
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
                        st_other: global.visibility() | (u8::from(global.variant_cc) << 7),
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
                if self.unused_discarded_copy(global_index, global) {
                    return Ok(None);
                }
                // Listed undefined, as lld and Mold list it: local when
                // hidden (`is_local_record`).
                self.prep.emit_symtab.then_some(GlobalOut {
                    symbol: Sym {
                        st_name: 0,
                        st_info: (STB_WEAK << 4) | STT_NOTYPE,
                        st_other: global.visibility() | (u8::from(global.variant_cc) << 7),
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
                // Undefined still, whether or not relaxation took every
                // reference, as lld and Mold list `__tls_get_addr`.
                self.prep.emit_symtab.then_some(GlobalOut {
                    symbol: Sym {
                        st_name: 0,
                        st_info: (STB_GLOBAL << 4) | STT_NOTYPE,
                        st_other: global.visibility() | (u8::from(global.variant_cc) << 7),
                        st_shndx: SHN_UNDEF,
                        st_value: 0,
                        st_size: 0,
                    },
                    name: global.name,
                    origin: None,
                })
            }
            Definition::Dynamic {
                sym_type,
                size,
                weak,
                source,
            } => {
                if source.dso().is_none() && self.unused_discarded_copy(global_index, global) {
                    global.value = SymbolValue::ZERO;
                    return Ok(None);
                }
                // Canonical PLT entry for functions, .bss copy for data with
                // direct references, 0 (GLOB_DAT slot) otherwise.
                global.value = SymbolValue::ZERO;
                // As .dynsym has it (and GNU ld, lld and Mold in .symtab): a
                // copy is defined where it sits, a canonical PLT entry's
                // address is the import's value, every other import is 0.
                let (mut copied, mut canonical, mut sym_type, mut size) =
                    (false, false, sym_type, size);
                // Only an import live code names: one --gc-sections left
                // with no reference is in neither table, as in GNU ld and
                // lld (a relocation --emit-relocs keeps still names it).
                let mut listed = true;
                if let Some(dynamic) = &self.layout.synthetic.dyn_info {
                    let global_id = GlobalId::from_usize_unchecked(global_index);
                    listed = dynamic.metadata.dynsym_map.get(global_id).is_some()
                        || self.relocation_needed.get(global_index).copied() == Some(true);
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
                        canonical = !dynamic.metadata.shared
                            && dynamic.metadata.canonical_plts.contains(&global_id);
                    } else if let Some(copy) = dynamic
                        .metadata
                        .copies
                        .iter()
                        .find(|copy| copy.global == global_id)
                    {
                        global.value = SymbolValue::resolved(copy.address);
                        copied = true;
                    }
                    if !dynamic.metadata.dynsym_undef_overrides.is_empty()
                        && let Some(&(t, s)) =
                            dynamic.metadata.dynsym_undef_overrides.get(&global_id)
                    {
                        (sym_type, size) = (t, s);
                    }
                }
                // An import is listed in .symtab too, as GNU ld, lld and
                // Mold list it (and a relocation --emit-relocs keeps names
                // it), without a version.
                (self.prep.emit_symtab && listed).then(|| {
                    let value = global.value.resolved_value();
                    let (st_shndx, st_name, st_value, st_size) =
                        match copied.then(|| self.section_of_value(value)).flatten() {
                            Some(shndx) => {
                                let (shndx, index) = symbol_section(shndx);
                                (shndx, index, value, size)
                            }
                            None if canonical => (SHN_UNDEF, 0, value, 0),
                            None => (SHN_UNDEF, 0, 0, 0),
                        };
                    GlobalOut {
                        symbol: Sym {
                            st_name,
                            st_info: (if weak { STB_WEAK } else { STB_GLOBAL } << 4) | sym_type,
                            st_other: 0,
                            st_shndx,
                            st_value,
                            st_size,
                        },
                        name: global.name,
                        origin: None,
                    }
                })
            }
            Definition::LinkerDefined => {
                if let (Some(StrongReference::File(file)), false) = (global.strong_ref, self.shared)
                    && self.symbols.unplaced_start_stop(global.name)
                {
                    anyhow::bail!(
                        "undefined symbol: {}\n>>> referenced by {}",
                        String::from_utf8_lossy(global.name),
                        self.files[file.index()].name
                    );
                }
                let script_hidden = !self.lld
                    && global.visibility() == 2
                    && self.symbols.script_syms.contains_key(global.name);
                let value = self.linker_value(global.name);
                reserved_check(global.name, value)?;
                // IFUNC references use stubs; IRELATIVE keeps the raw resolver.
                let stub = iplt
                    .slots
                    .get(&GotTarget::global(GlobalId::from_usize_unchecked(
                        global_index,
                    )));
                let value = stub.map_or(value, |&slot| {
                    self.prep.ifunc_address(
                        slot,
                        self.layout.synthetic.iplt_addr,
                        self.layout.synthetic.igot_addr,
                    )
                });
                global.value = SymbolValue::resolved(value);
                let original = self
                    .rejected
                    .get(&GlobalId::from_usize_unchecked(global_index));
                let (shndx, index) = if global.name == b"__ehdr_start" && !self.lld {
                    self.layout
                        .sections
                        .order
                        .iter()
                        .find(|s| self.layout.sections.outsecs[s.index()].flags & SHF_ALLOC != 0)
                        .map(|s| {
                            symbol_section(self.prep.sec_shndx.get(s.index()).copied().unwrap_or(0))
                        })
                        .unwrap_or((SHN_ABS, 0))
                } else if stub.is_some() {
                    self.section_of_value(value)
                        .map_or((SHN_ABS, 0), symbol_section)
                } else {
                    self.script_symbol_shndx(global.name, value)
                };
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
                        st_info: (original.map_or(
                            if script_hidden
                                || !self.lld
                                    && (global.name == b"__ehdr_start"
                                        || global.name.starts_with(b"__preinit_array_")
                                        || global.name.starts_with(b"__init_array_")
                                        || global.name.starts_with(b"__fini_array_"))
                                    && !self.symbols.script_syms.contains_key(global.name)
                            {
                                STB_LOCAL
                            } else {
                                STB_GLOBAL
                            },
                            |o| {
                                bald_script_rejected::binding(
                                    o,
                                    self.files,
                                    global.strong_reference().is_some() || shndx != SHN_UNDEF,
                                )
                            },
                        ) << 4)
                            | if global.name == b"_TLS_MODULE_BASE_" {
                                STT_TLS
                            } else if self.alias_targets.is_empty() {
                                STT_NOTYPE
                            } else {
                                self.alias_type(global.name)
                            },
                        st_other: if original.is_some_and(|o| o.hidden) || script_hidden {
                            0
                        } else {
                            global.visibility()
                        },
                        // A linker-defined symbol belongs to the section
                        // its value falls in. It is absolute only when
                        // nothing contains it or the script says so.
                        st_shndx: shndx,
                        st_value: value.wrapping_sub(if global.name == b"_TLS_MODULE_BASE_" {
                            self.prep.tls_vaddr
                        } else {
                            0
                        }),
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
                        st_other: global.visibility()
                            | (u8::from(global.variant_cc) << 7)
                            | (symbol.st_other & self.prep.other_mask),
                        st_shndx: out_shndx,
                        st_value: if symbol.sym_type() == STT_TLS {
                            self.prep.tls_offset(symbol, value, object.name)?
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
/// GOT symbol (which both define hidden), a hidden undefined weak symbol
/// (as in lld and Mold), or one bald-layout-assign-records'
/// `localize_script_records` marked. Its visibility stays, as in lld (GNU
/// ld writes it default). Relocatable output, which keeps such symbols
/// global for the next link, never comes here.
#[inline]
pub fn is_local_record(symbol: &Sym, name: &[u8]) -> bool {
    // Cheapest tests first: this runs for every global record of a link.
    let visibility = symbol.st_other & 3;
    visibility == 1
        || visibility == 2
        || ((symbol.st_info >> 4 == STB_LOCAL
            || (name.len() == 21 && name == b"_GLOBAL_OFFSET_TABLE_"))
            && !symbol.is_undef())
}
