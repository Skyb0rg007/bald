use anyhow::{Context, Result};
use bald_elf_abi::Sym;
use bald_elf_ppc64::plt_notoc_shift;
use bald_elf_types::{
    Arch, SHF_ALLOC, SHF_TLS, SHN_ABS, SHN_LORESERVE, SHN_UNDEF, STB_GLOBAL, STB_LOCAL, STB_WEAK, STT_FUNC,
    STT_GNU_IFUNC, STT_NOTYPE, STT_TLS, plain_binding,
};
use bald_folded_sections::FoldedSections;
use bald_got_types::GotTarget;
use bald_input_types::{FileRef, GlobalId, InputSectionId, InputSymbolId, SymbolValue};
use bald_layout_assign_state::{PreparedLayout, PreparedSymbols};
use bald_layout_assign_symbols::prep::{GlobalPrep, missing_section};
use bald_layout_assign_symbols::{PrefetchStage, discarded_special, section_sym_value};
use bald_layout_placement::{DROPPED, Deletions, EH_FRAME_SEC, MERGE_SEC, symbol_section};
use bald_layout_symbol_range::array_fallback;
use bald_layout_types::CopyRelocation;
use bald_parallel_write::prefetch_read;
use bald_resolve_defsym::check_undefined_alias_target;
use bald_resolve_types::{
    Definition, Global, LostCopy, Resolution, StrongReference, TLS_COMMON, start_stop_section_name,
};
use bald_script_env::SectionRef;
use bald_script_expr::eval::SymbolSection;
use rustc_hash::{FxHashMap, FxHashSet};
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
const _: [(); std::mem::size_of::<(Sym, &'static [u8])>()] = [(); std::mem::size_of::<FastGlobalOut<'static>>()];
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
    gc_sections: bool,
    gnu_arrays: bool,
    relocation_needed: &'a [bool],
    linker_aliases: &'a [(&'a [u8], &'a [u8])],
    start_stop_renamed: &'a [(&'a [u8], &'a [u8])],
    alias_targets: FxHashMap<&'a [u8], (u64, u8)>,
    headers: bald_elf_reserved_symbols::headers::Policy,
    script_metadata: Option<Box<FxHashMap<GlobalId, (u8, u64)>>>,
    script_thumb: Option<Box<FxHashSet<GlobalId>>>,
    inactive_provides: Option<Box<FxHashSet<GlobalId>>>,
}
#[derive(Clone)]
pub struct GlobalResolvePolicy<'a> {
    pub headers: bald_elf_reserved_symbols::headers::Policy,
    pub script_metadata: Option<Box<FxHashMap<GlobalId, (u8, u64)>>>,
    pub rejected: &'a rustc_hash::FxHashMap<GlobalId, bald_resolve_types::RejectedSymbol>,
    pub shared: bool,
    pub lld: bool,
    pub gc_sections: bool,
    pub headerless: bool,
    pub relocation_needed: &'a [bool],
    pub script: Option<&'a bald_script_sections::Sections>,
    pub gnu_unique: bool,
    pub linker_aliases: &'a [(&'a [u8], &'a [u8])],
    pub start_stop_renamed: &'a [(&'a [u8], &'a [u8])],
}
impl<'a, 'link> GlobalResolveContext<'a, 'link> {
    pub fn new(
        files: &'a [FileRef<'link>],
        layout: &'a PreparedLayout<'link>,
        symbols: &'a PreparedSymbols,
        prep: &'a GlobalPrep,
        policy: GlobalResolvePolicy<'a>,
        deletions: &'a Deletions,
        resolution: &Resolution<'link>,
    ) -> Self {
        let mut by_addr: Vec<(u64, u64, u32)> = layout
            .sections
            .order
            .iter()
            .map(|section| &layout.sections.outsecs[*section])
            .zip(layout.sections.order.iter())
            .filter(|(o, _)| o.flags & SHF_ALLOC != 0 && o.flags & SHF_TLS == 0)
            .filter(|_| !prep.sec_shndx.is_empty())
            .map(|(o, section)| (o.addr, o.addr + o.size, prep.sec_shndx[section.index()]))
            .collect();
        by_addr.sort_unstable();
        let absolute_syms = policy
            .script
            .filter(|_| !symbols.script_syms.is_empty())
            .map(|script| {
                script
                    .absolute_symbols()
                    .into_iter()
                    .filter(|name| symbols.script_syms.contains_key(*name))
                    .map(|name| name.to_vec())
                    .collect()
            })
            .unwrap_or_default();
        Self {
            inactive_provides: (!policy.lld).then(|| bald_resolve_defsym::provides::inactive(resolution)).flatten(),
            script_thumb: (!policy.lld && prep.arch.is_arm() && !resolution.script_symbols.is_empty())
                .then(|| Box::new(thumb_aliases(files, resolution))),
            headers: policy.headers,
            script_metadata: policy.script_metadata,
            rejected: policy.rejected,
            shared: policy.shared,
            lld: policy.lld,
            gc_sections: policy.gc_sections,
            gnu_arrays: !policy.lld && policy.script.is_none(),
            relocation_needed: policy.relocation_needed,
            linker_aliases: policy.linker_aliases,
            start_stop_renamed: policy.start_stop_renamed,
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
            check_undefined_alias_target(self.files, resolution, index, self.lld)?;
            let sym_type = match global.def {
                Definition::LinkerDefined => continue,
                Definition::Common { .. } | Definition::DiscardedCommon { .. } => global.common_type(self.lld),
                Definition::Dynamic { sym_type, .. } => sym_type,
                Definition::Section(r) => self.files[r.file.index()].symbols[r.sym.index()].sym_type(),
                Definition::Absolute { .. } | Definition::WeakUndef | Definition::DeferredUndef => STT_NOTYPE,
            };
            let mut copy = Global { ..*global };
            self.resolve_general(index.index(), &mut copy)?;
            let dynamic = self.layout.synthetic.dyn_info.as_ref();
            if !self.lld
                && matches!(global.def, Definition::Dynamic { .. })
                && let Some(address) = dynamic.and_then(|d| d.plt_addr(&self.layout.sections.outsecs, index))
            {
                copy.value = SymbolValue::resolved(address);
            }
            if let (Definition::Dynamic { .. }, Some(bulk), Some(d)) =
                (global.def, bulk, self.layout.synthetic.dyn_info.as_ref())
                && d.plt_addr(&self.layout.sections.outsecs, index).is_none()
                && let Some(slot) = bulk.iter().find(|c| c.global == index)
            {
                copy.value = SymbolValue::resolved(slot.address);
            }
            if let Definition::Dynamic { weak, source, .. } = global.def
                && !self.layout.synthetic.dyn_info.as_ref().is_some_and(|d| {
                    (bulk.unwrap_or(&d.metadata.copies).iter()).any(|c| c.global == index)
                        || d.link_storage(index, weak && (self.lld || source.dso().is_none()), |_| None).is_some()
                })
            {
                anyhow::bail!("--defsym target `{}` has no link-time address", String::from_utf8_lossy(target));
            }
            (self.alias_targets).insert(target, (copy.value.resolved_value(), sym_type));
        }
        Ok(())
    }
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
    fn linker_value(&self, mut name: &'a [u8]) -> Result<u64> {
        if let Some(at) = name.iter().position(|&byte| byte == b'@') {
            // Quoted assignments spell literal names, not input versions.
            if let Some(&value) = self.symbols.script_syms.get(name) {
                return Ok(value);
            }
            name = &name[..at];
        }
        for _ in 0..=self.linker_aliases.len() {
            if let Some(&value) = self.symbols.script_syms.get(name) {
                anyhow::ensure!(
                    !(self.lld && name == b"_GLOBAL_OFFSET_TABLE_"),
                    "cannot redefine linker defined symbol '_GLOBAL_OFFSET_TABLE_'"
                );
                return Ok(value);
            }
            match self.linker_aliases.iter().find(|(alias, _)| *alias == name) {
                Some(&(_, target)) => name = target,
                None => break,
            }
        }
        if let Some(&(value, _)) = self.alias_targets.get(name) {
            return Ok(value);
        }
        if let Some(value) = self.prep.insert_bounds.as_ref().and_then(|bounds| bounds.value(name)) {
            return Ok(value);
        }
        if self.prep.gnu_end {
            match name {
                b"__bss_start__" => return Ok(self.prep.bss_start),
                b"__bss_end__" | b"_bss_end__" => {
                    let stop = self
                        .symbols
                        .by_name
                        .get(b".bss".as_slice())
                        .map(|id| &self.layout.sections.outsecs[*id])
                        .filter(|section| section.size != 0)
                        // The alignment command lives inside .bss. A dropped
                        // empty description leaves the outer cursor unchanged.
                        .map_or(self.prep.bss_start, |section| {
                            (section.addr + section.size).next_multiple_of(self.prep.arch.word_size())
                        });
                    return Ok(stop);
                }
                _ => {}
            }
        }
        if matches!(name, b"__end__" | b"__BSS_END__") {
            return Ok(bald_layout_symbol_range::end_value(
                self.prep.image_end,
                self.prep.arch.word_size(),
                self.prep.gnu_end,
            ));
        }
        if name == b"__SDATA_BEGIN__" && !self.symbols.by_name.contains_key(b".sdata".as_slice()) {
            return Ok(self.prep.file_backed_end);
        }
        if let Some((section, end)) = bald_elf_reserved_symbols::gnu_bound(name) {
            let (start, stop) = self.init_array_bounds(section);
            let value = if end { stop } else { start };
            return Ok(if end && section == b".bss" {
                value.next_multiple_of(self.prep.arch.word_size())
            } else {
                value
            });
        }
        Ok(match name {
            b"__ehdr_start" => self.headers.address.unwrap_or(0),
            b"__executable_start" | b"__dso_handle" if self.lld => self.headers.address.unwrap_or(0),
            b"__executable_start" | b"__dso_handle" => self.layout.image.base,
            b"__GNU_EH_FRAME_HDR" => {
                self.layout.synthetic.eh_hdr_sec.map_or(0, |section| self.layout.sections.outsecs[section].addr)
            }
            b"_edata" | b"edata" => self.prep.file_backed_end,
            b"etext" | b"_etext" | b"__etext" => self.prep.exec_end,
            b"__bss_start" if self.lld => self.bounds(self.prep.bss_section(&self.symbols.by_name), false).0,
            b"__bss_start" => self.prep.bss_start,
            b"_end" | b"end" => {
                bald_layout_symbol_range::end_value(self.prep.image_end, self.prep.arch.word_size(), self.prep.gnu_end)
            }
            b"_GLOBAL_OFFSET_TABLE_" => self.layout.synthetic.got_base,
            b"_TLS_MODULE_BASE_" => self.prep.module_base(self.shared, self.layout.synthetic.tls.as_ref()),
            b"__global_pointer$" => self.prep.gp_anchor,
            b".TOC." => {
                let got = self.layout.synthetic.got_addr;
                let toc = (!self.lld).then(|| self.bounds(b".toc", false).0).filter(|&toc| toc != 0);
                bald_elf_ppc64::toc_pointer(got, toc, self.lld)
            }
            b"_SDA_BASE_" if self.lld => 0,
            b"_SDA_BASE_" => match self.bounds(b".sdata", false).0 {
                0 => 0,
                sdata => sdata + 0x8000,
            },
            b"_SDA2_BASE_" => {
                let base = [b".sdata2".as_slice(), b".sbss2", b".got"]
                    .into_iter()
                    .map(|name| self.bounds(name, false).0)
                    .find(|&address| address != 0);
                base.map_or(0, |address| address.wrapping_add(0x8000))
            }
            b"_DYNAMIC" => self.bounds(b".dynamic", false).0,
            b"__init_array_start" => self.init_array_bounds(b".init_array").0,
            b"__init_array_end" => self.init_array_bounds(b".init_array").1,
            b"__fini_array_start" => self.init_array_bounds(b".fini_array").0,
            b"__fini_array_end" => self.init_array_bounds(b".fini_array").1,
            b"__preinit_array_start" => self.init_array_bounds(b".preinit_array").0,
            b"__preinit_array_end" => self.init_array_bounds(b".preinit_array").1,
            b"__exidx_start" => self.bounds(b".ARM.exidx", false).0,
            b"__exidx_end" => self.bounds(b".ARM.exidx", false).1,
            b"__rela_iplt_start" | b"__rel_iplt_start" | b"__rela_iplt_end" | b"__rel_iplt_end"
                if self.lld && self.symbols.rela_iplt_bounds == (0, 0) =>
            {
                self.headers.address.unwrap_or(self.layout.image.base)
            }
            b"__rela_iplt_start" | b"__rel_iplt_start" | b"__rela_iplt_end" | b"__rel_iplt_end"
                if self.gnu_arrays && self.symbols.rela_iplt_bounds == (0, 0) =>
            {
                self.prep.empty_statement_dots[2]
            }
            b"__rela_iplt_start" if !self.lld && self.prep.arch.is_arm() => self.symbols.rela_iplt_bounds.1,
            b"__rela_iplt_start" | b"__rel_iplt_start" => self.symbols.rela_iplt_bounds.0,
            b"__rela_iplt_end" | b"__rel_iplt_end" => self.symbols.rela_iplt_bounds.1,
            name if name.starts_with(b"__start_") => {
                self.bounds(start_stop_section_name(self.start_stop_renamed, &name[b"__start_".len()..]), false).0
            }
            name if name.starts_with(b"__stop_") => {
                self.bounds(start_stop_section_name(self.start_stop_renamed, &name[b"__stop_".len()..]), false).1
            }
            name if name.starts_with(b"__phys_start_") => self.bounds(&name[b"__phys_start_".len()..], true).0,
            name if name.starts_with(b"__phys_stop_") => self.bounds(&name[b"__phys_stop_".len()..], true).1,
            _ => anyhow::bail!("undefined or cyclic linker alias `{}`", String::from_utf8_lossy(name)),
        })
    }
    fn bounds(&self, name: &[u8], load: bool) -> (u64, u64) {
        self.symbols
            .by_name
            .get(name)
            .map(|section| {
                let section = &self.layout.sections.outsecs[*section];
                if load {
                    (section.lma.get(), (section.lma + section.size).get())
                } else {
                    (section.addr, section.addr + section.size)
                }
            })
            .unwrap_or_else(|| {
                if self.gnu_arrays && name == b".ARM.exidx" {
                    (self.prep.empty_statement_dots[1], self.prep.empty_statement_dots[1])
                } else {
                    (0, 0)
                }
            })
    }
    fn init_array_bounds(&self, name: &[u8]) -> (u64, u64) {
        match self.symbols.by_name.get(name) {
            Some(_) => self.bounds(name, false),
            None if self.gnu_arrays => {
                let sections = &self.layout.sections.outsecs;
                let value = array_fallback(name, sections, self.prep.image_end, self.prep.empty_statement_dots[0]);
                (value, value)
            }
            None => (self.layout.image.base, self.layout.image.base),
        }
    }
    pub fn script_ifunc_resolver(&self, name: &[u8]) -> Option<u64> {
        (!self.lld
            && (self.prep.arch.is_aarch64()
                || self.prep.arch.is_riscv()
                || matches!(self.prep.arch, Arch::X86_64 | Arch::X86)))
        .then(|| self.symbols.script_syms.get(name).copied())
        .flatten()
    }
    pub fn tls_vaddr(&self) -> u64 {
        self.prep.tls_vaddr
    }
    pub fn lld(&self) -> bool {
        self.prep.lld
    }
    pub fn layout(&self) -> &'a PreparedLayout<'link> {
        self.layout
    }
    fn unused_discarded_copy(&self, index: usize, global: &Global<'_>) -> bool {
        let ordinary = matches!(global.strong_ref, None | Some(StrongReference::File(_)));
        (self.gc_sections || !self.lld && global.lost_copy == LostCopy::Strong)
            && (ordinary || self.gc_sections && self.lld)
            && self.relocation_needed.get(index).copied() != Some(true)
    }
    pub fn section_of_value(&self, value: u64) -> Option<u32> {
        bald_layout_symbol_range::section_of_value(&self.by_addr, value)
    }
    fn script_symbol_shndx(&self, name: &[u8], value: u64) -> (u16, u32) {
        let by_value = || {
            self.prep
                .empty_bound_section(name, value)
                .filter(|_| !self.symbols.script_syms.contains_key(name))
                .or_else(|| {
                    self.section_of_value(bald_layout_symbol_range::lookup_address(
                        name,
                        value,
                        self.prep.image_end,
                        self.prep.arch.word_size(),
                        self.prep.gnu_end,
                        !self.symbols.script_syms.contains_key(name),
                    ))
                })
                .map_or((SHN_ABS, 0), symbol_section)
        };
        match self.symbols.script_sym_sections.get(name) {
            Some(
                SymbolSection::Section(SectionRef::Undefined)
                | SymbolSection::Input(SectionRef::Undefined)
                | SymbolSection::BodyDot(SectionRef::Undefined),
            ) => (SHN_UNDEF, 0),
            Some(SymbolSection::Absolute) => (SHN_ABS, 0),
            Some(
                SymbolSection::Section(section)
                | SymbolSection::Input(section)
                | SymbolSection::BodyDot(section)
                | SymbolSection::DotIn(section),
            ) => bald_layout_symbol_range::section_index(section, &self.symbols.by_name)
                .and_then(|index| self.prep.sec_shndx.get(index).copied())
                .filter(|&shndx| shndx != 0)
                .map_or_else(by_value, symbol_section),
            Some(SymbolSection::Dot) => by_value(),
            None if self.absolute_syms.contains(name) => (SHN_ABS, 0),
            None => by_value(),
        }
    }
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
                if let Some(placement) =
                    self.layout.sections.placements[reference.file.index()].get(usize::from(symbol.st_shndx))
                {
                    prefetch_read(placement);
                }
            }
        }
    }
    #[inline(always)]
    pub fn resolve_general(&self, global_index: usize, global: &mut Global<'link>) -> Result<Option<GlobalOut<'link>>> {
        let outsecs = &self.layout.sections.outsecs;
        let placements = &self.layout.sections.placements;
        let merge = &self.layout.sections.merge;
        let iplt = &self.layout.synthetic.iplt;
        let emitted = match global.def {
            Definition::Section(reference) => {
                let object = &self.files[reference.file.index()];
                let symbol = &object.symbols[reference.sym.index()];
                let placed = object.sym_real_section(reference.sym.index()).and_then(|index| {
                    placements[reference.file.index()].get(index.index()).map(|placement| (index, placement))
                });
                self.prep.note_merge_section(symbol, placed.map(|(_, p)| p));
                if placed.is_some_and(|(_, placement)| {
                    placement.out_sec == DROPPED
                        || (placement.out_sec.output_section().is_none()
                            && discarded_special(placement, merge, symbol.st_value))
                }) {
                    global.value = SymbolValue::ZERO;
                    return Ok(None);
                }
                let value = if let Some((section, placement)) = placed
                    && placement.out_sec == EH_FRAME_SEC
                {
                    self.layout
                        .eh_frame_label(InputSectionId::new(reference.file, section), symbol.st_value)
                        .context("unwind symbol has no output section")?
                } else {
                    section_sym_value(object, reference, placed, outsecs, merge, self.deletions).with_context(|| {
                        format!("resolving symbol {} in {}", String::from_utf8_lossy(global.name), object.name)
                    })?
                };
                let ifunc_target = GotTarget::global(GlobalId::from_usize_unchecked(global_index));
                let canonical_ifunc = self.prep.canonical_ifunc(symbol, iplt, ifunc_target);
                global.value = SymbolValue::resolved(value);
                if symbol.sym_type() == STT_GNU_IFUNC
                    && let Some(&slot) = iplt.slots.get(&ifunc_target)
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
                    let (shndx, index) = if canonical_ifunc {
                        self.prep.ifunc_section(self.layout.synthetic.ifunc_sections)?
                    } else if symbol.is_abs() {
                        (SHN_ABS, 0)
                    } else {
                        let Some((_, placement)) = placed else {
                            return Err(missing_section(global.name));
                        };
                        if placement.out_sec == DROPPED {
                            return Ok(None);
                        }
                        symbol_section(if placement.out_sec == MERGE_SEC {
                            let fragment = &merge[placement.merge_map().index()];
                            self.prep.sec_shndx[fragment.outsec.index()]
                        } else if placement.out_sec == EH_FRAME_SEC {
                            self.prep.sec_shndx
                                [self.layout.synthetic.eh_sec.context("unwind symbol has no output section")?.index()]
                        } else {
                            self.prep.sec_shndx[placement.out_sec.output_index()]
                        })
                    };
                    Some(GlobalOut {
                        symbol: Sym {
                            st_name: index,
                            st_info: global.defined_info(if canonical_ifunc {
                                (symbol.st_info & 0xf0) | STT_FUNC
                            } else {
                                plain_binding(symbol.st_info, self.gnu_unique)
                            }),
                            st_other: global.visibility()
                                | (u8::from(global.variant_cc) << 7)
                                | (symbol.st_other & self.prep.other_mask),
                            st_shndx: shndx,
                            st_value: match symbol.sym_type() {
                                STT_TLS => self.prep.tls_offset(symbol, value, object.name)?,
                                _ if canonical_ifunc => global.value.resolved_value(),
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
                    st_name: if global.tls & TLS_COMMON != 0 {
                        self.prep.tls_common_shndx.1
                    } else {
                        self.prep.common_shndx.1
                    },
                    st_info: (STB_GLOBAL << 4) | global.common_type(self.lld),
                    st_other: global.visibility() | (u8::from(global.variant_cc) << 7),
                    st_shndx: if global.tls & TLS_COMMON != 0 {
                        self.prep.tls_common_shndx.0
                    } else {
                        self.prep.common_shndx.0
                    },
                    st_value: global.value.resolved_value().wrapping_sub(if global.tls & TLS_COMMON != 0 {
                        self.prep.tls_vaddr
                    } else {
                        0
                    }),
                    st_size: size,
                },
                name: global.name,
                origin: None,
            }),
            Definition::Absolute { value, size, sym_type, .. } => {
                global.value = SymbolValue::resolved(value);
                self.prep.emit_symtab.then_some(GlobalOut {
                    symbol: Sym {
                        st_name: 0,
                        st_info: (STB_GLOBAL << 4) | sym_type,
                        st_other: global.visibility() | (u8::from(global.variant_cc) << 7),
                        st_shndx: SHN_ABS,
                        st_value: value,
                        st_size: size,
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
                if self
                    .inactive_provides
                    .as_ref()
                    .is_some_and(|names| names.contains(&GlobalId::from_usize_unchecked(global_index)))
                {
                    global.value = SymbolValue::ZERO;
                    return Ok(None);
                }
                if self.headers.missing(global, false, false)? {
                    global.value = SymbolValue::ZERO;
                    return Ok(None);
                }
                if global.name == b"_DYNAMIC" && self.prep.arch.is_aarch64() && self.layout.synthetic.dyn_info.is_some()
                {
                    global.def = Definition::LinkerDefined;
                    return self.resolve_general(global_index, global);
                }
                global.value = SymbolValue::ZERO;
                if (!self.lld
                    && global.strong_ref.is_some()
                    && global.strong_ref != Some(StrongReference::Forced)
                    && self.relocation_needed.get(global_index) != Some(&true))
                    || self.unused_discarded_copy(global_index, global)
                {
                    return Ok(None);
                }
                let binding = if self.lld || global.strong_ref == Some(StrongReference::Forced) {
                    global.unresolved_binding()
                } else {
                    STB_WEAK
                };
                let symbol_type =
                    if global.lost_copy == LostCopy::None { STT_NOTYPE } else { global.unresolved_type() };
                self.prep.emit_symtab.then_some(GlobalOut {
                    symbol: Sym {
                        st_name: 0,
                        st_info: plain_binding((binding << 4) | symbol_type, self.gnu_unique),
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
                global.value = SymbolValue::ZERO;
                if self.unused_discarded_copy(global_index, global) {
                    return Ok(None);
                }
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
            Definition::Dynamic { sym_type, size, mut weak, source } => {
                if source.dso().is_none() && self.unused_discarded_copy(global_index, global) {
                    global.value = SymbolValue::ZERO;
                    return Ok(None);
                }
                global.value = SymbolValue::ZERO;
                let (mut copied, mut canonical, mut sym_type, mut size, mut other) = (false, false, sym_type, size, 0);
                let mut listed = true;
                if let Some(dynamic) = &self.layout.synthetic.dyn_info {
                    let global_id = GlobalId::from_usize_unchecked(global_index);
                    listed = (!self.lld && global.strong_ref == Some(StrongReference::Forced))
                        || dynamic.metadata.dynsym_map.get(global_id).is_some()
                        || self.relocation_needed.get(global_index).copied() == Some(true);
                    // Keep relocation values independent of the zero value
                    // published for noncanonical imports in .dynsym.
                    if let Some(address) = dynamic.plt_addr(outsecs, global_id) {
                        canonical = !dynamic.metadata.shared && dynamic.metadata.canonical_plts.contains(&global_id);
                        if canonical
                            || (!self.lld
                                && !dynamic.metadata.shared
                                && (dynamic.metadata.arch == Arch::X86_64
                                    || (dynamic.metadata.arch == Arch::X86 || dynamic.metadata.arch.is_aarch64())
                                        && dynamic.layout.dt_flags_1 & bald_elf_types::DF_1_PIE == 0))
                        {
                            let address = if canonical && matches!(dynamic.metadata.arch, Arch::Ppc64 | Arch::Ppc64Be) {
                                address + plt_notoc_shift(dynamic.metadata.plt_syms.len() as u64)
                            } else {
                                address
                            };
                            global.value = SymbolValue::resolved(address);
                        }
                    } else if let Some(copy) = dynamic.metadata.copies.iter().find(|copy| copy.global == global_id) {
                        global.value = SymbolValue::resolved(copy.address);
                        copied = true;
                        if !self.lld {
                            weak = copy.weak;
                        }
                    }
                    if !dynamic.metadata.dynsym_undef_overrides.is_empty()
                        && let Some(&(t, s)) = dynamic.metadata.dynsym_undef_overrides.get(&global_id)
                    {
                        (sym_type, size, other) = (t as u8, s, (t >> 8) as u8);
                    }
                }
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
                            st_info: (if global.lost_copy == LostCopy::Unique && self.gnu_unique {
                                bald_elf_types::STB_GNU_UNIQUE
                            } else if weak {
                                STB_WEAK
                            } else {
                                STB_GLOBAL
                            } << 4)
                                | sym_type,
                            st_other: other,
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
                if global.name == b"_GLOBAL_OFFSET_TABLE_"
                    && self.layout.synthetic.got_sec.is_none()
                    && self.layout.synthetic.dyn_info.is_none()
                    && !self.symbols.by_name.contains_key(b".got.plt".as_slice())
                {
                    global.value = SymbolValue::ZERO;
                    return Ok(None);
                }
                if self.headers.missing(global, self.relocation_needed.get(global_index) == Some(&true), false)? {
                    global.value = SymbolValue::ZERO;
                    return Ok(None);
                }
                let ehdr = self.headers.auto(global.name);
                if let (Some(StrongReference::File(file)), false) = (global.strong_ref, self.shared)
                    && self.symbols.unplaced_start_stop(global.name)
                {
                    anyhow::bail!(
                        "undefined symbol: {}\n>>> referenced by {}",
                        String::from_utf8_lossy(global.name),
                        self.files[file.index()].name
                    );
                }
                let toc = global.name == b".TOC."
                    && self.files.first().is_some_and(|file| file.e_machine == bald_elf_types::EM_PPC64);
                let explicit = self.symbols.script_syms.contains_key(global.name);
                let script_hidden = !self.lld && global.visibility() == 2 && explicit;
                let anchor = bald_layout_symbol_range::anchor_metadata(global.name, self.lld, explicit);
                let value = self.linker_value(global.name)?;
                let value = value
                    | u64::from(
                        self.script_thumb
                            .as_ref()
                            .is_some_and(|aliases| aliases.contains(&GlobalId::from_usize_unchecked(global_index))),
                    );
                let stub = iplt.slots.get(&GotTarget::global(GlobalId::from_usize_unchecked(global_index)));
                let value = stub.map_or(value, |&slot| {
                    self.prep.ifunc_address(slot, self.layout.synthetic.iplt_addr, self.layout.synthetic.igot_addr)
                });
                let original = self.rejected.get(&GlobalId::from_usize_unchecked(global_index));
                let header = ehdr
                    || !explicit
                        && bald_layout_symbol_range::header_anchor(global.name, self.lld, &self.symbols.by_name)
                        && value == self.headers.address.unwrap_or(self.layout.image.base);
                let (shndx, index) = if header || (!self.lld && global.name == b"_TLS_MODULE_BASE_") {
                    self.layout
                        .sections
                        .order
                        .iter()
                        .find(|s| outsecs[**s].flags & if header { SHF_ALLOC } else { SHF_TLS } != 0)
                        .map(|s| symbol_section(self.prep.sec_shndx.get(s.index()).copied().unwrap_or(0)))
                        .unwrap_or((SHN_ABS, 0))
                } else if global.name == b"__GNU_EH_FRAME_HDR" && !explicit {
                    self.layout
                        .synthetic
                        .eh_hdr_sec
                        .map(|section| symbol_section(self.prep.sec_shndx[section.index()]))
                        .unwrap_or((SHN_ABS, 0))
                } else if self.lld && global.name == b"__global_pointer$" && !explicit {
                    self.symbols
                        .by_name
                        .get(b".sdata".as_slice())
                        .and_then(|section| self.prep.sec_shndx.get(section.index()).copied())
                        .filter(|&index| index != 0)
                        .map_or((1, 0), symbol_section)
                } else if self.lld && global.name == b"__bss_start" && !explicit {
                    self.symbols
                        .by_name
                        .get(self.prep.bss_section(&self.symbols.by_name))
                        .and_then(|section| self.prep.sec_shndx.get(section.index()).copied())
                        .filter(|&index| index != 0)
                        .or_else(|| self.prep.empty_bound_section(global.name, value))
                        .map_or((SHN_ABS, 0), symbol_section)
                } else if toc && !explicit {
                    outsecs
                        .iter()
                        .position(|s| &*s.name == b".got")
                        .map(|i| symbol_section(self.prep.sec_shndx.get(i).copied().unwrap_or(0)))
                        .unwrap_or((SHN_ABS, 0))
                } else if stub.is_some() {
                    self.section_of_value(value).map_or((SHN_ABS, 0), symbol_section)
                } else if let Some(suffix) = bald_layout_symbol_range::bound_suffix(global.name).filter(|_| !explicit) {
                    self.symbols
                        .by_name
                        .get(start_stop_section_name(self.start_stop_renamed, suffix))
                        .and_then(|id| self.prep.sec_shndx.get(id.index()).copied())
                        .map_or((SHN_ABS, 0), symbol_section)
                } else {
                    self.script_symbol_shndx(global.name, value)
                };
                // Resolve full-width ownership before publishing the target-width value.
                let value = if self.prep.arch.is_32bit() { u64::from(value as u32) } else { value };
                global.value = SymbolValue::resolved(value);
                // GNU's default-script `PROVIDE_HIDDEN` bounds: local, default visibility.
                let gnu_local = !(self.lld || explicit || original.is_some())
                    && bald_elf_reserved_symbols::local_symbol(global.name);
                let emit = shndx != SHN_UNDEF
                    || original.is_some_and(|o| {
                        (!o.hidden && o.original.is_some() && self.shared)
                            || self.relocation_needed.get(global_index).copied().unwrap_or(false)
                    });
                (self.prep.emit_symtab && emit).then(|| {
                    let metadata = self
                        .script_metadata
                        .as_deref()
                        .and_then(|values| values.get(&GlobalId::from_usize_unchecked(global_index)));
                    GlobalOut {
                        symbol: Sym {
                            st_name: index,
                            st_info: (original.map_or(
                                if script_hidden
                                    || global.name == b"_TLS_MODULE_BASE_"
                                    || toc
                                    || ehdr
                                    || gnu_local
                                    || anchor.is_some()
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
                                | if let Some(&(kind, _)) = metadata {
                                    kind
                                } else if let Some((kind, _)) = anchor {
                                    kind
                                } else if global.name == b"_TLS_MODULE_BASE_" {
                                    STT_TLS
                                } else if self.alias_targets.is_empty() {
                                    STT_NOTYPE
                                } else {
                                    self.alias_type(global.name)
                                },
                            st_other: if let Some((_, visibility)) = anchor {
                                visibility
                            } else if ehdr && self.lld {
                                2
                            } else if original.is_some_and(|o| o.hidden) || script_hidden || gnu_local {
                                0
                            } else {
                                global.visibility()
                            },
                            st_shndx: shndx,
                            st_value: value.wrapping_sub(if global.name == b"_TLS_MODULE_BASE_" {
                                self.prep.tls_vaddr
                            } else {
                                0
                            }),
                            st_size: metadata.map_or(0, |&(_, size)| size),
                        },
                        name: global.name,
                        origin: None,
                    }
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
                && let Some(placement) = self.layout.sections.placements[reference.file.index()].get(shndx as usize)
                && placement.out_sec.output_section().is_some()
            {
                let section = InputSectionId::from_usize_unchecked(reference.file.index(), shndx as usize);
                let offset = if RELAXED { self.deletions.remap(section, symbol.st_value) } else { symbol.st_value };
                let value =
                    self.layout.sections.outsecs[placement.out_sec.output_index()].addr + placement.offset + offset;
                let value = if object.elf32 { value as u32 as u64 } else { value };
                global.value = SymbolValue::resolved(value);
                let (out_shndx, index) = symbol_section(self.prep.sec_shndx[placement.out_sec.output_index()]);
                return Ok(Some(FastGlobalOut {
                    symbol: Sym {
                        st_name: index,
                        st_info: global.defined_info(plain_binding(symbol.st_info, self.gnu_unique)),
                        st_other: global.visibility()
                            | (u8::from(global.variant_cc) << 7)
                            | (symbol.st_other & self.prep.other_mask),
                        st_shndx: out_shndx,
                        st_value: if symbol.sym_type() == STT_TLS {
                            self.prep.tls_offset(symbol, value, object.name)?
                        } else {
                            value
                        },
                        st_size: self.deletions.remap_size(section, symbol.st_value, symbol.st_size),
                    },
                    name: global.name,
                }));
            }
        }
        self.resolve_general(global_index, global)
            .map(|record| record.map(|record| FastGlobalOut { symbol: record.symbol, name: record.name }))
    }
}
// Script values stay instruction addresses; function-metadata aliases alone publish the interworking bit.
fn thumb_aliases(files: &[FileRef], resolution: &Resolution<'_>) -> FxHashSet<GlobalId> {
    let aliases: FxHashMap<_, _> = resolution
        .script_symbols
        .iter()
        .filter(|symbol| symbol.sym_type == STT_FUNC)
        .filter_map(|symbol| symbol.alias.map(|target| (symbol.global, target)))
        .collect();
    let mut state = FxHashMap::default();
    let mut path = Vec::new();
    for &start in aliases.keys() {
        let mut current = start;
        let thumb = loop {
            match state.get(&current) {
                Some(3) => break true,
                Some(_) => break false,
                None => {}
            }
            if let Some(&target) = aliases.get(&current) {
                state.insert(current, 1u8);
                path.push(current);
                current = target;
            } else {
                break match resolution.globals[current.index()].def {
                    Definition::Section(origin) => {
                        let symbol = &files[origin.file.index()].symbols[origin.sym.index()];
                        symbol.sym_type() == STT_FUNC && symbol.st_value & 1 != 0
                    }
                    Definition::Absolute { value, sym_type, .. } => sym_type == STT_FUNC && value & 1 != 0,
                    Definition::LinkerDefined
                    | Definition::Common { .. }
                    | Definition::DiscardedCommon { .. }
                    | Definition::Dynamic { .. }
                    | Definition::WeakUndef
                    | Definition::DeferredUndef => false,
                };
            }
        };
        for global in path.drain(..) {
            state.insert(global, if thumb { 3 } else { 2 });
        }
    }
    state.into_iter().filter_map(|(global, state)| (state == 3).then_some(global)).collect()
}
#[inline]
pub fn defined_in_folded(files: &[FileRef], global: &Global, folded: &FoldedSections) -> bool {
    let Definition::Section(origin) = global.def else { return false };
    files[origin.file.index()]
        .sym_real_section(origin.sym.index())
        .is_some_and(|section| folded.contains(&InputSectionId::new(origin.file, section)))
}
