use bald_elf_abi::Sym;
use bald_elf_types::{Arch, SHF_ALLOC, SHF_EXECINSTR, SHF_TLS, SHF_WRITE, SHN_ABS};
use bald_input_types::{GlobalId, SymbolValue};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_script_types::SectionNames;
use bald_layout_types::{DynInfo, IPLT_ENTRY_SIZE, IpltSlotId, TlsInfo};
use bald_resolve_types::{Definition, Resolution};
/// Keep the missing-placement diagnostic off every resolved global's path.
#[cold]
#[inline(never)]
pub fn missing_section(name: &[u8]) -> anyhow::Error {
    use anyhow::Context;
    None::<()>
        .with_context(|| format!("resolved symbol {} has no input section", String::from_utf8_lossy(name)))
        .unwrap_err()
}

pub struct GlobalPrep {
    pub merge_section_globals: std::sync::atomic::AtomicBool,
    pub arch: Arch,
    pub insert_bounds: Option<Box<bald_layout_insert_contract::bounds::Bounds>>,
    /// Exact owners selected while synthesizing image/file/BSS/code bounds.
    pub crossref_bounds: [Option<OutputSectionId>; 4],
    pub image_end: u64,
    pub file_backed_end: u64,
    pub bss_start: u64,
    pub exec_end: u64,
    pub empty_statement_dots: [u64; 3],
    pub gp_anchor: u64,
    pub gp_addr: Option<u64>,
    pub emit_symtab: bool,
    pub record_origins: bool,
    pub emit_relocs: bool,
    /// Header indices: see `bald_layout_placement::symbol_section`.
    pub sec_shndx: Vec<u32>,
    /// The commons' `(st_shndx, extended index)`.
    pub common_shndx: (u16, u32),
    pub tls_common_shndx: (u16, u32),
    pub tls_vaddr: u64,
    /// ld.lld without a TLS segment (see [`GlobalPrep::tls_offset`]).
    refuse_tls: bool,
    pub lld: bool,
    /// GNU default/INSERT end alignment, independent of array fallback.
    pub gnu_end: bool,
    /// Emitted owners of virtual empty image/file/BSS cursors.
    pub empty_bound_owners: [Option<OutputSectionId>; 3],
    /// One plus the index of a file with such a local TLS symbol.
    refused_local_tls: std::sync::atomic::AtomicUsize,
    /// st_other bits beyond visibility that travel from a definition to its
    /// output symbol: ppc64's local entry point, which a debugger or a later
    /// link against a relocatable output reads there. None elsewhere.
    pub other_mask: u8,
    /// ppc64 ELFv1: an IFUNC's address is its `.igot` descriptor slot, a
    /// function pointer the loader fills, rather than an `.iplt` stub.
    ifunc_descriptors: bool,
    /// Bytes between `.iplt` stubs, which are IFUNCs' canonical addresses:
    /// ppc32's find their slots PC-relatively and take 36.
    iplt_stride: u64,
}

impl GlobalPrep {
    /// LLD's RISC-V BSS boundary includes small zero-initialized data.
    pub fn bss_section(&self, names: &SectionNames) -> &[u8] {
        if self.arch.is_riscv() && names.contains_key(b".sbss".as_slice()) { b".sbss" } else { b".bss" }
    }

    #[inline]
    pub fn note_merge_section(&self, symbol: &Sym, placement: Option<&bald_layout_placement::Placement>) {
        if symbol.sym_type() == bald_elf_types::STT_SECTION
            && placement.is_some_and(|p| p.out_sec == bald_layout_placement::MERGE_SEC)
        {
            self.merge_section_globals.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// Default empty descriptions retain the preceding emitted section's identity.
    pub fn empty_bound_owner(&self, name: &[u8], value: u64) -> Option<OutputSectionId> {
        if let Some(owner) = self.insert_bounds.as_ref().and_then(|bounds| bounds.owner(name)) {
            return Some(owner);
        }
        let index = match name {
            b"_end" | b"end" | b"__end__" | b"__BSS_END__" | b"__bss_end__" | b"_bss_end__"
                if value
                    == bald_layout_symbol_range::end_value(self.image_end, self.arch.word_size(), self.gnu_end) =>
            {
                0
            }
            b"_edata" | b"edata" if value == self.file_backed_end => 1,
            b"__bss_start" | b"__data_start" | b"__bss_start__" | b"__DATA_BEGIN__" | b"__SDATA_BEGIN__"
                if value == self.bss_start =>
            {
                2
            }
            _ => return None,
        };
        self.empty_bound_owners[index]
    }
    pub fn empty_bound_section(&self, name: &[u8], value: u64) -> Option<u32> {
        self.empty_bound_owner(name, value)
            .and_then(|id| self.sec_shndx.get(id.index()).copied())
            .filter(|&index| index != 0)
    }

    /// A directly referenced lld IFUNC exposes the canonical stub as FUNC.
    #[inline]
    pub fn canonical_ifunc(
        &self,
        symbol: &Sym,
        table: &bald_layout_types::IpltTable,
        target: bald_got_types::GotTarget,
    ) -> bool {
        symbol.sym_type() == bald_elf_types::STT_GNU_IFUNC && self.lld && table.canonical.contains(&target)
    }
    pub fn ifunc_section(&self, sections: Option<bald_layout_types::IfuncSections>) -> anyhow::Result<(u16, u32)> {
        let section =
            sections.ok_or_else(|| bald_error::implementation::missing("canonical IFUNC has no IPLT section"))?;
        Ok(bald_layout_placement::symbol_section(self.sec_shndx[section.iplt.index()]))
    }

    /// A TLS symbol's `.symtab` value. ld.lld cannot give one without a TLS
    /// segment, as when an STT_TLS symbol sits in an ordinary section, and
    /// refuses the link; GNU ld does not.
    #[inline]
    pub fn tls_offset(&self, symbol: &Sym, value: u64, file: &str) -> anyhow::Result<u64> {
        if self.refuse_tls && !symbol.is_abs() {
            return Err(missing_tls_segment(file));
        }
        Ok(value.wrapping_sub(if symbol.is_abs() { 0 } else { self.tls_vaddr }))
    }
    /// GNU x86-64 executables place the module anchor at the static TLS block end.
    pub fn module_base(&self, shared: bool, tls: Option<&bald_layout_types::TlsInfo>) -> u64 {
        if !self.lld && !shared && self.arch == Arch::X86_64 {
            tls.map_or(self.tls_vaddr, |tls| tls.vaddr + tls.memsz.next_multiple_of(tls.align.max(1)))
        } else {
            self.tls_vaddr
        }
    }

    /// [`Self::tls_offset`] for a local symbol of file `file`, whose walk
    /// cannot fail: [`Self::check_local_tls`] reports the file afterwards.
    #[inline]
    pub fn local_tls_offset(&self, symbol: &Sym, value: u64, file: usize) -> u64 {
        if self.refuse_tls && !symbol.is_abs() {
            (self.refused_local_tls).store(file + 1, std::sync::atomic::Ordering::Relaxed);
        }
        value.wrapping_sub(if symbol.is_abs() { 0 } else { self.tls_vaddr })
    }
    pub fn check_local_tls<'n>(&self, name: impl Fn(usize) -> &'n str) -> anyhow::Result<()> {
        match self.refused_local_tls.load(std::sync::atomic::Ordering::Relaxed) {
            0 => Ok(()),
            file => Err(missing_tls_segment(name(file - 1))),
        }
    }

    /// The canonical address of the IFUNC in `.iplt` slot `slot`.
    #[inline]
    pub fn ifunc_address(&self, slot: IpltSlotId, iplt_addr: u64, igot_addr: u64) -> u64 {
        if self.ifunc_descriptors {
            igot_addr + slot.byte_offset(bald_elf_ppc64::V1_DESCRIPTOR)
        } else {
            iplt_addr + slot.byte_offset(self.iplt_stride)
        }
    }
}

#[cold]
#[inline(never)]
fn missing_tls_segment(file: &str) -> anyhow::Error {
    anyhow::anyhow!("{file} has an STT_TLS symbol but doesn't have an SHF_TLS section")
}

pub struct GlobalPrepRequest<'a, 'link> {
    pub crossrefs: bool,
    pub script: Option<&'a bald_script_sections::Sections>,
    pub vaddr: u64,
    pub base: u64,
    pub headers_end: u64,
    pub outsecs: &'a [OutputSection],
    pub by_name: &'a SectionNames,
    pub arch: Arch,
    pub relax_gp: bool,
    pub shared: bool,
    pub strip_all: bool,
    pub emit_relocs: bool,
    pub resolution: &'a mut Resolution<'link>,
    pub dyn_info: &'a mut Option<DynInfo>,
    pub common_sec: Option<OutputSectionId>,
    pub tls_common_sec: Option<OutputSectionId>,
    pub common_sec_base: Option<(OutputSectionId, u64)>,
    pub common_offsets: &'a [(GlobalId, u64)],
    pub order: &'a [OutputSectionId],
    pub tls: Option<TlsInfo>,
    /// The value a linker script assigns `__global_pointer$`, if it does:
    /// GNU ld's riscv scripts compute it from the small-data sections.
    pub script_gp: Option<u64>,
    pub incremental_recording: bool,
    pub pac_iplt: bool,
    pub lld: bool,
    pub ldata_segment: Option<u64>,
    pub bss_placed: bool,
    pub data_cursor_placed: bool,
    pub empty_text_cursor: Option<u64>,
    pub empty_rodata_cursor: Option<u64>,
    pub empty_data_cursor: bald_layout_user_placement::empty_data::Cursor,
    pub empty_data_alignment: u64,
    pub empty_data_skew: bool,
    pub relro_range: (u64, u64),
}

pub fn prepare_globals(request: GlobalPrepRequest<'_, '_>) -> GlobalPrep {
    let GlobalPrepRequest {
        crossrefs,
        script,
        vaddr,
        base,
        headers_end,
        outsecs,
        by_name,
        arch,
        relax_gp,
        shared,
        strip_all,
        emit_relocs,
        resolution,
        dyn_info,
        common_sec,
        tls_common_sec,
        common_sec_base,
        common_offsets,
        order,
        tls,
        script_gp,
        incremental_recording,
        pac_iplt,
        lld,
        ldata_segment,
        bss_placed,
        data_cursor_placed,
        empty_text_cursor,
        empty_rodata_cursor,
        empty_data_cursor,
        empty_data_alignment,
        empty_data_skew,
        relro_range,
    } = request;
    // The traditional end symbols mark positions in the section order, as
    // GNU ld's default script and lld define them, not address maxima: a
    // `-Ttext` below the base or an "awx" section in the data must not move
    // them. Empty .data/.bss still mark the writable cursor: a startup
    // clearing [_edata, _end) must not start inside the read-only segment.
    // A `.tbss` takes no room in the image.
    let image: Vec<&OutputSection> = order
        .iter()
        .map(|section| &outsecs[*section])
        .filter(|s| {
            s.flags & SHF_ALLOC != 0
                // Retained empty descriptions, including assignment-only
                // markers after BSS, establish LLD's image cursor too.
                && (s.size != 0 || lld && s.script_index().is_some())
                && !(s.flags & SHF_TLS != 0 && s.is_nobits())
                && (lld || s.rank != 99)
                && !(!lld && script.is_some_and(|script| script.default_precedes) && s.script_index().is_some())
        })
        .collect();
    let end_of = |s: &&OutputSection| s.addr + s.size;
    let mut image_end = image.last().map_or(vaddr, end_of);
    // The last initialized section, ahead of the trailing NOBITS run.
    let ordinary = |s: &&OutputSection| arch != Arch::X86_64 || s.flags & (1 << 28) == 0;
    let gnu_plt = script.filter(|s| !s.lld).map(|s| s.z.now && !s.z.norelro);
    let statement = |section: &OutputSection| {
        bald_layout_insert_contract::target_order(arch, gnu_plt, &section.name, section.flags, section.sh_type)
    };
    let data_statement = bald_layout_insert_contract::default_order(b".data", 0, 0);
    let data1_statement = bald_layout_insert_contract::default_order(b".data1", 0, 0);
    let bss_statement = bald_layout_insert_contract::default_order(b".bss", 0, 0);
    let inserted_at = |section: &OutputSection| {
        bald_layout_insert_contract::inserted_position(script?, arch, section.script_index()?, |name| {
            by_name.get(name).map(|id| statement(&outsecs[*id]))
        })
    };
    let initialized = |s: &&&OutputSection| {
        !s.is_nobits()
            && (lld || !(relro_range.0 <= s.addr && s.addr < relro_range.1))
            && ordinary(s)
            && (lld
                || inserted_at(s).is_none_or(|(position, after)| {
                    position < data1_statement || position == data1_statement && !after
                }))
    };
    let file = image.iter().rfind(initialized);
    let mut file_backed_end = file.map_or(empty_text_cursor.unwrap_or(base), end_of);
    // A default empty description can survive without being placed (-n).
    // GNU default/INSERT bounds align that logical cursor below; other
    // descriptions must not replace it with an unset address zero.
    let bss = by_name.get(b".bss".as_slice()).map(|section| &outsecs[*section]).filter(|section| {
        section.size != 0 || section.addr != 0 || bss_placed || !lld && script.is_none_or(|s| s.insert().is_some())
    });
    let missing_data_cursor = if !lld
        && script.is_none_or(|s| s.insert().is_some())
        && !image.iter().any(|s| s.flags & bald_elf_types::SHF_WRITE != 0)
    {
        empty_data_cursor.at(file_backed_end, file.map_or(0, |s| s.perm_for(false)))
    } else {
        file_backed_end
    };
    // NMAGIC omits empty sections from placement, but their alignment still
    // advances the default script's logical BSS cursor.
    let bss_address = |section: &OutputSection| {
        if !lld && script.is_none_or(|s| s.insert().is_some()) && !bss_placed && section.size == 0 && section.addr == 0
        {
            bald_arithmetic::align_up_pow2(missing_data_cursor.max(relro_range.1), section.align.max(1))
        } else {
            section.addr
        }
    };
    let mut bss_start = if !lld && (arch.is_riscv() || arch.is_loongarch() || arch.is_sh4() || arch == Arch::Ppc32) {
        by_name
            .get(b".sbss".as_slice())
            .map(|id| outsecs[*id].addr)
            .into_iter()
            .chain(bss.map(bss_address))
            .min()
            .unwrap_or(missing_data_cursor.max(relro_range.1))
    } else {
        bss.map_or(missing_data_cursor.max(if !lld { relro_range.1 } else { 0 }), bss_address)
    };
    // Empty data descriptions still establish the cursor. An INSERT inside
    // the data statements, including BEFORE .data1, precedes edata too.
    let empty_data = file.is_none_or(|section| section.flags & bald_elf_types::SHF_WRITE == 0)
        && !image.iter().any(|section| {
            initialized(&section)
                && (section.flags & bald_elf_types::SHF_WRITE != 0
                    || inserted_at(section).is_some_and(|(position, after)| {
                        data_statement <= position
                            && (position < data1_statement || position == data1_statement && !after)
                    }))
        });
    let real_bss = image.iter().any(|section| section.is_nobits() && section.flags & bald_elf_types::SHF_WRITE != 0);
    let virtual_empty_data = empty_data && !lld && script.is_none() && (!real_bss || data_cursor_placed || bss_placed);
    let rodata_bounds = empty_rodata_cursor
        .filter(|_| empty_data && file.is_none_or(|s| s.flags & SHF_EXECINSTR != 0))
        .map(|address| empty_data_cursor.bounds(address, bald_elf_types::PF_R, bss.map_or(1, |s| s.align)));
    if virtual_empty_data {
        // Empty -Tdata descriptions move their successor, not the preceding
        // _edata assignment. A zero-size output may still have address zero.
        (file_backed_end, bss_start) = rodata_bounds.unwrap_or_else(|| {
            let address = file_backed_end.max(relro_range.1);
            let flags = file.map_or(
                if empty_text_cursor.is_some() { bald_elf_types::PF_R | bald_elf_types::PF_X } else { 0 },
                |s| s.perm_for(false),
            );
            if !real_bss && !data_cursor_placed && !bss_placed {
                let end = empty_data_cursor.at(address, flags);
                (end, end)
            } else {
                empty_data_cursor.bounds(address, flags, bss.map_or(1, |s| s.align))
            }
        });
    } else if empty_data {
        file_backed_end = if !lld && script.is_none() && file.is_some() {
            empty_data_cursor
                .bounds(
                    file_backed_end.max(relro_range.1),
                    file.map_or(0, |s| s.perm_for(false)),
                    bss.map_or(1, |s| s.align),
                )
                .0
                .min(bss_start)
        } else if !lld && script.is_none() {
            bss_start
        } else {
            by_name.get(b".data1".as_slice()).or_else(|| by_name.get(b".data".as_slice())).map_or(
                bss_start,
                |section| {
                    let section = &outsecs[*section];
                    section.addr + section.size
                },
            )
        };
        if let Some((logical_end, _)) = rodata_bounds {
            file_backed_end = logical_end;
        }
    }
    if !lld && bss_placed && !virtual_empty_data && script.is_none_or(|s| s.insert().is_some()) {
        bss_start = file_backed_end;
    }
    // The default end assignment follows even an empty BSS description.
    // Explicit statements after BSS keep their own cursor, including low VMAs.
    let before_bss = |section: &&&OutputSection| {
        if let Some((position, after)) = inserted_at(section) {
            position < bss_statement || position == bss_statement && !after
        } else {
            (ordinary(section) || section.flags & SHF_EXECINSTR != 0)
                && bss.map_or_else(|| statement(section) < bss_statement, |bss| section.rank < bss.rank)
        }
    };
    let empty_bss = bss.is_some_and(|bss| bss.size == 0) || bss.is_none() && empty_data && !lld;
    let end_at_bss = empty_bss && image.last().is_none_or(|section| before_bss(&section));
    if end_at_bss {
        image_end = bss_start;
    }
    if !lld
        && script.is_none_or(|s| s.insert().is_some())
        && let Some(address) = ldata_segment
    {
        image_end = image
            .iter()
            .filter(|s| matches!(s.name.as_ref(), b".lrodata" | b".ldata"))
            .map(end_of)
            .fold(address, u64::max);
    }
    let insert_bounds = (!lld)
        .then(|| {
            bald_layout_insert_contract::bounds::evaluate(
                script,
                outsecs,
                order,
                arch,
                (base, empty_data_alignment, empty_data_skew, bss.map_or(1, |section| section.align)),
            )
        })
        .flatten();
    if let Some(bounds) = &insert_bounds {
        file_backed_end = bounds.file;
        bss_start = bounds.bss;
        image_end = bounds.image;
    }
    // GNU ends the first code run; LLD ends the last read-only LOAD.
    let is_exec = |s: &&OutputSection| s.flags & SHF_EXECINSTR != 0;
    let exec = if lld {
        image.iter().rfind(|s| s.flags & SHF_WRITE == 0)
    } else {
        image.iter().skip_while(|s| !is_exec(s)).take_while(|s| is_exec(s)).last()
    };
    let exec_end =
        exec.map_or_else(|| empty_text_cursor.map_or(base, |cursor| empty_data_cursor.text_end(cursor)), end_of);
    let owner = |section: Option<&&OutputSection>| {
        section.and_then(|section| {
            outsecs
                .iter()
                .position(|candidate| std::ptr::eq(*section, candidate))
                .map(OutputSectionId::from_usize_unchecked)
        })
    };
    let crossref_bounds = if crossrefs {
        let file_owner = if empty_data {
            by_name
                .get(b".data1".as_slice())
                .or_else(|| by_name.get(b".data".as_slice()))
                .or_else(|| by_name.get(b".bss".as_slice()))
                .copied()
                .or_else(|| owner(file))
        } else {
            owner(file)
        };
        [
            if end_at_bss { by_name.get(b".bss".as_slice()).copied() } else { owner(image.last()) },
            file_owner,
            by_name.get(b".bss".as_slice()).copied().or(file_owner),
            owner(exec),
        ]
    } else {
        [None; 4]
    };
    // riscv64's GP anchor, shared by the two places that need it: the value
    // of `__global_pointer$` itself, and the relaxation pass, which may only
    // turn an absolute access into a gp-relative one when the link really
    // does define the register's contents.
    // A script's own value is the one the startup code loads into `gp`.
    let gp_anchor = script_gp.unwrap_or_else(|| {
        let sdata = by_name.get(b".sdata".as_slice()).map(|id| &outsecs[*id]);
        if lld {
            return sdata.map_or(base, |section| section.addr).wrapping_add(0x800);
        }
        let data = by_name.get(b".data".as_slice()).map(|id| &outsecs[*id]);
        let data_begin = data.map_or(bss_start, |section| section.addr);
        let sdata_begin = sdata.map_or(file_backed_end, |section| section.addr);
        // GNU's script measures from `__BSS_END__`, the word-aligned end.
        let gnu_end = !lld && script.is_none_or(|script| script.default_precedes || script.insert().is_some());
        let bss_end = bald_layout_symbol_range::end_value(image_end, arch.word_size(), gnu_end);
        sdata_begin.wrapping_add(0x800).min(data_begin.wrapping_add(0x800).max(bss_end.saturating_sub(0x800)))
    });
    let gp_addr = (arch.is_riscv()
        && relax_gp
        && !shared
        && resolution.lookup(b"__global_pointer$").is_some_and(|g| matches!(g.def, Definition::LinkerDefined)))
    .then_some(gp_anchor);
    // Convert COPY offsets to absolute .bss addresses.
    if let Some(d) = dyn_info.as_mut() {
        let readonly_storage = (script.is_some() && d.metadata.copies.iter().any(|copy| copy.readonly)).then(|| {
            outsecs
                .iter()
                .find(|section| section.name.as_ref() == b".data.rel.ro" && section.backend_metadata.produced())
                .or_else(|| by_name.get(b".data.rel.ro".as_slice()).map(|id| &outsecs[*id]))
                .map_or(0, |section| section.addr)
        });
        for copy in &mut d.metadata.copies {
            copy.address += if copy.readonly {
                readonly_storage
                    .unwrap_or_else(|| by_name.get(b".data.rel.ro".as_slice()).map_or(0, |s| outsecs[*s].addr))
            } else {
                by_name
                    .get(b".dynbss".as_slice())
                    .map(|id| &outsecs[*id])
                    .or(bss)
                    .map_or(bss_start, |section| section.addr)
            };
        }
    }

    // Commons live in .bss, or wherever a script's `*(COMMON)` put them.
    // Under a replacing script the block's offset inside that section comes
    // from the replay at the final address, not from binning's provisional
    // pass, so the offsets recorded there are rebased onto it.
    let tls_bytes = if tls_common_sec.is_some() {
        common_offsets
            .iter()
            .filter_map(|(id, off)| {
                let g = &resolution.globals[id.index()];
                match g.def {
                    Definition::Common { size, .. } if g.tls & bald_resolve_types::TLS_COMMON != 0 => Some(off + size),
                    Definition::Section(_)
                    | Definition::Common { .. }
                    | Definition::LinkerDefined
                    | Definition::Absolute { .. }
                    | Definition::WeakUndef
                    | Definition::DeferredUndef
                    | Definition::Dynamic { .. }
                    | Definition::DiscardedCommon { .. } => None,
                }
            })
            .max()
            .unwrap_or(0)
    } else {
        0
    };
    let common_base = common_sec.map(|section| {
        let shift = match common_sec_base {
            Some((sec, base)) if sec == section => base,
            _ => 0,
        };
        outsecs[section].addr + shift
    });
    let tls_base = tls_common_sec.map(|section| outsecs[section].addr + outsecs[section].size - tls_bytes);
    if tls_base.is_none() {
        if let Some(base) = common_base {
            for (gidx, offset) in common_offsets {
                resolution.globals[gidx.index()].value = SymbolValue::resolved(base + offset);
            }
        }
    } else {
        for (gidx, offset) in common_offsets {
            let global = &mut resolution.globals[gidx.index()];
            let base = if global.tls & bald_resolve_types::TLS_COMMON != 0 { tls_base } else { common_base };
            if let Some(base) = base {
                global.value = SymbolValue::resolved(base + offset);
            }
        }
    }
    // Section header index per output section, for the static symbol
    // records the value-assignment passes emit.
    let emit_symtab = !strip_all;
    // The per-local input indices: the incremental patcher needs them to
    // repair a symbol in place, and --emit-relocs needs them to rewrite a
    // relocation against the output's symbol table.
    let record_origins = emit_symtab && (incremental_recording || emit_relocs);
    let sec_shndx = if emit_symtab { bald_layout_segments::header_indices(outsecs, order) } else { Vec::new() };
    let virtual_owner = |enabled: bool, value: u64, section: Option<&&OutputSection>| {
        enabled
            .then(|| {
                // Numeric ownership wins whenever an emitted section contains the cursor.
                (!image.iter().any(|s| s.addr <= value && value <= s.addr + s.size)).then(|| owner(section)).flatten()
            })
            .flatten()
    };
    let common_shndx = if emit_symtab {
        common_sec
            .map(|section| bald_layout_placement::symbol_section(sec_shndx[section.index()]))
            .unwrap_or((SHN_ABS, 0))
    } else {
        (SHN_ABS, 0)
    };
    let tls_base = tls.map(|t| t.vaddr);
    let (empty_statement_dots, tls_vaddr) = if !lld && script.is_none() {
        let prior = image.iter().take_while(|s| s.rank <= 29 && s.flags & SHF_TLS == 0).last();
        let data = prior.map_or_else(
            || image.first().map_or(base, |s| s.addr),
            |s| empty_data_cursor.at(end_of(s), s.perm_for(false)),
        );
        let (readonly, tls_base) =
            bald_layout_symbol_range::default_statement_metadata(outsecs, [exec_end, headers_end], tls_base);
        ([data, readonly[0], readonly[1]], tls_base)
    } else {
        let base = match tls_base {
            Some(base) => base,
            None if !lld => bald_layout_symbol_range::empty_tls_base(outsecs),
            None => 0,
        };
        ([0; 3], base)
    };
    GlobalPrep {
        merge_section_globals: std::sync::atomic::AtomicBool::new(false),
        arch,
        insert_bounds,
        crossref_bounds,
        image_end,
        file_backed_end,
        bss_start,
        exec_end,
        empty_statement_dots,
        gp_anchor,
        gp_addr,
        emit_symtab,
        record_origins,
        emit_relocs,
        common_shndx,
        tls_common_shndx: tls_common_sec
            .filter(|_| emit_symtab)
            .map(|s| bald_layout_placement::symbol_section(sec_shndx[s.index()]))
            .unwrap_or((SHN_ABS, 0)),
        empty_bound_owners: if script.is_none_or(|script| script.default_precedes || script.insert().is_some()) {
            [
                virtual_owner(end_at_bss, image_end, image.last()),
                virtual_owner(empty_data, file_backed_end, file),
                virtual_owner(empty_bss, bss_start, image.iter().rfind(before_bss)),
            ]
        } else {
            [None; 3]
        },
        sec_shndx,
        tls_vaddr,
        refuse_tls: lld && tls.is_none() && emit_symtab,
        lld,
        gnu_end: !lld && script.is_none_or(|script| script.default_precedes || script.insert().is_some()),
        refused_local_tls: Default::default(),
        other_mask: if matches!(arch, Arch::Ppc64 | Arch::Ppc64Be) {
            0xe0
        } else if matches!(arch.e_machine(), bald_elf_types::EM_AARCH64 | bald_elf_types::EM_RISCV) {
            0x80
        } else {
            0
        },
        ifunc_descriptors: arch == Arch::Ppc64V1,
        iplt_stride: if arch == Arch::Ppc32 {
            bald_elf_ppc32::PLT_ENTRY_SIZE
        } else if arch.is_aarch64() && pac_iplt {
            24
        } else {
            IPLT_ENTRY_SIZE
        },
    }
}
