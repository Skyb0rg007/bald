//! Output-section ordering, segment construction, and address placement.

use anyhow::{Context, Result};
use rustc_hash::{FxHashMap, FxHashSet};

use bald_arithmetic::align_up_pow2 as align_up;
use bald_elf::{Arch, PF_R, PF_X, SHF_ALLOC, SHF_TLS, SHF_WRITE, SHN_ABS, SHT_NOTE};
use bald_elf_abi::Phdr;
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_assign_state::{
    Prepared, PreparedImage, PreparedLayout, PreparedScript, PreparedSections, PreparedSymbols,
    PreparedSynthetic,
};
use bald_layout_bin_types::Bin;
use bald_layout_dyn::DynShape;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_script_order::rank::section_rank;
use bald_layout_script_order::{Plan, anchors, insert_order, order_keys, orphans};
use bald_layout_script_output::data_writes;
use bald_layout_script_pass as script;
use bald_layout_script_state::{ObjSym, ScriptLayoutInputs};
use bald_layout_script_types::{
    MemoryRegionUsage, OutSecs, ScriptDataSite, ScriptDot, ScriptWrite,
};
use bald_layout_types::{
    BASE_ADDR, Deletions, PAGE, Placement, Segment, TCB_SIZE_AARCH64, TlsInfo, ehdr_size, phdr_size,
};
use bald_resolve_types::{Definition, Resolution};

/// Address-assignment policy, snapshotted from the root linker options before
/// entering this crate.
#[derive(Clone, Copy)]
pub struct SectionOptions<'a> {
    pub arch: Arch,
    pub pie: bool,
    pub relro: bool,
    pub shared: bool,
    pub page_size: u64,
    pub image_base: Option<u64>,
    pub emit_relocs: bool,
    pub script: Option<&'a bald_script_sections::Sections>,
    pub orphan_handling: bald_args_elf::OrphanHandling,
    pub magic: bald_args_elf::Magic,
    pub rosegment: bool,
    pub section_start: &'a [(String, u64)],
    pub execute_only: bool,
    pub spare_program_headers: u64,
    pub now: bool,
    pub check_sections: bool,
}

fn is_relro(name: &[u8], now: bool) -> bool {
    matches!(
        name,
        b".preinit_array"
            | b".init_array"
            | b".fini_array"
            | b".dynamic"
            | b".got"
            | b".data.rel.ro"
    ) || (now && name == b".got.plt")
}

pub fn validate_elf_program_header_count(program_headers: u64) -> Result<()> {
    if program_headers >= u64::from(u16::MAX) {
        return Err(bald_error::unsupported(format!(
            "too many program headers ({program_headers}); extended program-header numbering is not supported"
        )));
    }
    Ok(())
}

fn order_sections(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    outsecs: &mut [OutputSection],
    placements: &[&mut [Placement]],
    script: Option<&bald_script_sections::Sections>,
    orphan_handling: bald_args_elf::OrphanHandling,
) -> Result<(Vec<OutputSectionId>, Vec<i64>)> {
    for osec in &mut *outsecs {
        osec.rank = section_rank(&osec.name, osec.flags, osec.sh_type);
    }
    let mut order: Vec<OutputSectionId> = (0..outsecs.len())
        .map(OutputSectionId::from_usize_unchecked)
        .collect();
    let mut script_anchors = Vec::new();
    match script {
        // Script order, with the sections it never named slotted in by their
        // ordinary rank (see `script::order_keys`).
        Some(sc) if sc.insert().is_none() => {
            report_orphans(diagnostics, sc, outsecs, placements, orphan_handling)?;
            let keys = order_keys(sc, outsecs);
            script_anchors = anchors(&keys);
            order.sort_by_key(|section| keys[section.index()]);
        }
        // An INSERT script only adds sections: rank the image as usual, then
        // move the script's own sections to where its INSERT points.
        script => {
            order.sort_by(|&a, &b| {
                let a = &outsecs[a.index()];
                let b = &outsecs[b.index()];
                (a.rank, a.name.as_ref()).cmp(&(b.rank, b.name.as_ref()))
            });
            if let Some(sc) = script {
                insert_order(sc, outsecs, &mut order);
            }
        }
    }

    // The TLS template image must start aligned to the whole segment's
    // alignment (e.g. .tbss may be more aligned than .tdata), or TP-relative
    // offsets computed from align_up(vaddr + memsz, align) would be wrong at
    // runtime.
    let tls_align = outsecs
        .iter()
        .filter(|s| s.flags & SHF_TLS != 0)
        .map(|s| s.align)
        .max();
    if let Some(align) = tls_align
        && let Some(&first) = order
            .iter()
            .find(|section| outsecs[section.index()].flags & SHF_TLS != 0)
    {
        let osec = &mut outsecs[first.index()];
        osec.align = osec.align.max(align);
    }
    Ok((order, script_anchors))
}

fn report_orphans(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    sc: &bald_script_sections::Sections,
    outsecs: &[OutputSection],
    placements: &[&mut [Placement]],
    orphan_handling: bald_args_elf::OrphanHandling,
) -> Result<()> {
    if matches!(
        orphan_handling,
        bald_args_elf::OrphanHandling::Place | bald_args_elf::OrphanHandling::Discard
    ) {
        return Ok(());
    }

    // Only sections an input section actually landed in: the rest are the
    // linker's own, which no script could have named.
    let mut fed = vec![false; outsecs.len()];
    for file in placements {
        for p in file.iter() {
            if let Some(output_section) = p.out_sec.output_section()
                && let Some(slot) = fed.get_mut(output_section.index())
            {
                *slot = true;
            }
        }
    }
    let orphans = orphans(sc, outsecs, &fed);
    let fatal = orphan_handling == bald_args_elf::OrphanHandling::Error;
    for name in &orphans {
        let name = String::from_utf8_lossy(name);
        if fatal {
            eprintln!("bald: error: orphan section `{name}' is not named by the script");
        } else {
            diagnostics.warn(format_args!(
                "orphan section `{name}' is not named by the script"
            ));
        }
    }
    if fatal && !orphans.is_empty() {
        return Err(bald_error::invalid_invocation(format!(
            "{} orphan section(s) the script does not name (--orphan-handling=error)",
            orphans.len()
        )));
    }
    Ok(())
}

fn script_object_symbols(
    sc: Option<&bald_script_sections::Sections>,
    resolution: &Resolution,
    files: &[FileRef],
    placements: &[&mut [Placement]],
) -> FxHashMap<Vec<u8>, ObjSym> {
    let Some(sc) = sc else {
        return FxHashMap::default();
    };
    sc.symbol_refs()
        .into_iter()
        .filter_map(|name| {
            let g = resolution.lookup(name.as_bytes())?;
            let value = match g.def {
                Definition::Absolute(value) => ObjSym::Abs(value),
                Definition::Section(reference) => {
                    let object = &files[reference.file.index()];
                    let symbol = object.symbols.get(reference.sym.index())?;
                    if symbol.st_shndx == SHN_ABS {
                        ObjSym::Abs(symbol.st_value)
                    } else {
                        let placement =
                            placements[reference.file.index()].get(symbol.st_shndx as usize)?;
                        let sec = placement.out_sec.output_section()?;
                        ObjSym::Sec {
                            sec,
                            off: placement.offset + symbol.st_value,
                            input: InputSectionId::from_u32(
                                reference.file.get(),
                                symbol.st_shndx as u32,
                            ),
                            val: symbol.st_value,
                        }
                    }
                }
                _ => return None,
            };
            Some((name.as_bytes().to_vec(), value))
        })
        .collect()
}

#[expect(
    clippy::too_many_arguments,
    reason = "segment construction keeps independent layout policies explicit"
)]
fn build_load_segments(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    outsecs: &[OutputSection],
    order: &[OutputSectionId],
    magic: bald_args_elf::Magic,
    rosegment: bool,
    section_start: &[(String, u64)],
    execute_only: bool,
    scripted: bool,
) -> (Vec<Segment>, bool) {
    let one_segment = magic != bald_args_elf::Magic::Normal;
    let mut segments: Vec<Segment> = Vec::new();
    if !scripted {
        for (pos, &i) in order.iter().enumerate() {
            // Non-alloc sections (a strict suffix, by rank) join no segment.
            if outsecs[i.index()].flags & SHF_ALLOC == 0 {
                continue;
            }
            let perm = match outsecs[i.index()].perm() {
                PF_R if !rosegment => PF_R | PF_X,
                p => p,
            };
            if one_segment {
                match segments.last_mut() {
                    Some(seg) => {
                        seg.last = pos;
                        seg.flags |= perm;
                    }
                    None => segments.push(empty_segment(perm, pos)),
                }
                continue;
            }
            // A section placed by hand starts its own LOAD segment even when
            // its permissions match the previous one.
            let placed = section_start
                .iter()
                .any(|(name, _)| name.as_bytes() == outsecs[i.index()].name.as_ref());
            match segments.last_mut() {
                Some(seg) if seg.flags == perm && !placed => seg.last = pos,
                _ => segments.push(empty_segment(perm, pos)),
            }
        }
    }

    // The first LOAD carries the readable ELF and program headers. Any later
    // executable LOAD can be made execute-only.
    if execute_only {
        let mut demoted = false;
        for (i, seg) in segments.iter_mut().enumerate() {
            if i > 0 && seg.flags == PF_R | PF_X {
                seg.flags = PF_X;
                demoted = true;
            }
        }
        if !demoted {
            diagnostics.warn(format_args!(
                "--execute-only: the only executable segment also carries the ELF headers, \
                 which the loader must read; it stays readable"
            ));
        }
    }
    (segments, one_segment)
}

fn empty_segment(flags: u32, pos: usize) -> Segment {
    Segment {
        flags,
        first: pos,
        last: pos,
        vaddr: 0,
        paddr: 0,
        offset: 0,
        filesz: 0,
        memsz: 0,
    }
}

fn validate_section_addresses(
    outsecs: &[OutputSection],
    order: &[OutputSectionId],
    check_sections: bool,
    script: Option<&bald_script_sections::Sections>,
) -> Result<()> {
    if !check_sections {
        return Ok(());
    }
    let mut placed: Vec<OutputSectionId> = order
        .iter()
        .copied()
        .filter(|&i| {
            let section = &outsecs[i.index()];
            section.flags & SHF_ALLOC != 0
                && section.size != 0
                // A TLS NOBITS section is a thread-block image, not a range
                // of the address space, so it overlaps by design.
                && !(section.flags & SHF_TLS != 0 && section.is_nobits())
        })
        .collect();
    placed.sort_by_key(|section| outsecs[section.index()].addr);
    let overlay_of = |section: OutputSectionId| -> Option<u32> {
        script
            .and_then(|sc| sc.output(&outsecs[section.index()].name))
            .and_then(|os| os.overlay)
    };
    for pair in placed.windows(2) {
        let (a, b) = (&outsecs[pair[0].index()], &outsecs[pair[1].index()]);
        if overlay_of(pair[0]).is_some() && overlay_of(pair[0]) == overlay_of(pair[1]) {
            continue;
        }
        if a.addr + a.size > b.addr {
            return Err(bald_error::invalid_invocation(format!(
                "section {} VMA [{:016x},{:016x}] overlaps section {} VMA [{:016x},{:016x}]",
                String::from_utf8_lossy(&a.name),
                a.addr,
                a.addr + a.size - 1,
                String::from_utf8_lossy(&b.name),
                b.addr,
                b.addr + b.size - 1,
            )));
        }
    }
    Ok(())
}

fn tls_layout(outsecs: &[OutputSection], arch: Arch) -> (Option<TlsInfo>, u64) {
    let mut sections = outsecs
        .iter()
        .filter(|section| section.flags & SHF_TLS != 0);
    let Some(first) = sections.next() else {
        return (None, 0);
    };
    let mut tls = TlsInfo {
        vaddr: first.addr,
        offset: first.offset,
        filesz: 0,
        memsz: 0,
        align: 1,
    };
    let mut filesz_end = 0;
    let mut memsz_end = 0;
    for section in std::iter::once(first).chain(sections) {
        if section.addr < tls.vaddr {
            tls.vaddr = section.addr;
            tls.offset = section.offset;
        }
        tls.align = tls.align.max(section.align);
        memsz_end = memsz_end.max(section.addr + section.size);
        if !section.is_nobits() {
            filesz_end = filesz_end.max(section.addr + section.size);
        }
    }
    tls.filesz = filesz_end.saturating_sub(tls.vaddr);
    tls.memsz = memsz_end - tls.vaddr;
    let tp_addr = match arch {
        Arch::Aarch64 => tls.vaddr - align_up(TCB_SIZE_AARCH64, tls.align),
        Arch::X86_64 | Arch::X86 => align_up(tls.vaddr + tls.memsz, tls.align),
        Arch::Riscv64 => tls.vaddr,
    };
    (Some(tls), tp_addr)
}

struct AddressInputs<'a, 'opts, 'link> {
    script: Option<&'opts bald_script_sections::Sections>,
    section_start: &'opts [(String, u64)],
    magic: bald_args_elf::Magic,
    now: bool,
    resolution: &'a Resolution<'link>,
    order: &'a [OutputSectionId],
    script_dots: &'a [ScriptDot],
    script_objsyms: &'a FxHashMap<Vec<u8>, ObjSym>,
    base: u64,
    page: u64,
    headers_size: u64,
    relro_enabled: bool,
}

struct AssignedAddresses {
    segments: Vec<Segment>,
    vaddr: u64,
    file_data_end: u64,
    common_sec_base: Option<(OutputSectionId, u64)>,
    script_writes: Vec<ScriptWrite>,
    script_syms: FxHashMap<Vec<u8>, u64>,
    script_phdrs: Option<Vec<Phdr>>,
    script_regions: Vec<MemoryRegionUsage>,
    relro_addr: u64,
    relro_offset: u64,
    relro_size: u64,
}

fn assign_addresses(
    inputs: AddressInputs<'_, '_, '_>,
    outsecs: &mut [OutputSection],
    placements: &mut [&mut [Placement]],
    mut segments: Vec<Segment>,
    script_plan: Option<Plan>,
    mut script_data: Vec<ScriptDataSite>,
    mut script_fills: Vec<ScriptWrite>,
) -> Result<AssignedAddresses> {
    let AddressInputs {
        script,
        section_start,
        magic,
        now,
        resolution,
        order,
        script_dots,
        script_objsyms,
        base,
        page,
        headers_size,
        relro_enabled,
    } = inputs;
    let mut vaddr = base + headers_size;
    let mut off = headers_size;
    let mut relro_start = None;
    let mut relro_end = 0;
    let mut script_phdrs = None;
    let mut script_regions = Vec::new();
    let mut script_relro = None;
    let mut common_sec_base = None;

    let script_syms = if let Some(plan) = script_plan {
        segments = plan.segments;
        off = plan.file_off;
        vaddr = plan.image_end;
        script_phdrs = plan.phdrs;
        script_regions = plan.regions;
        script_relro = plan.relro;
        script_data = plan.replayed.data;
        script_fills = plan.replayed.fills;
        common_sec_base = plan.replayed.commons_base;
        plan.symbols
    } else {
        layout_builtin_segments(BuiltinLayout {
            outsecs,
            order,
            segments: &mut segments,
            section_start,
            magic,
            now,
            base,
            page,
            relro_enabled,
            vaddr: &mut vaddr,
            off: &mut off,
            relro_start: &mut relro_start,
            relro_end: &mut relro_end,
        })?;
        match script {
            Some(sc) => script::symbols(
                ScriptLayoutInputs {
                    sections: sc,
                    order,
                    script_dots,
                    object_symbols: script_objsyms,
                    provided_symbols: &provided_syms(sc, resolution),
                    base,
                    page,
                },
                outsecs,
                placements,
                headers_size,
            )?,
            None => Default::default(),
        }
    };

    if let Some(sc) = script {
        script_fills.extend(data_writes(
            sc,
            outsecs,
            &script_syms,
            script_objsyms,
            &script_data,
            page,
            headers_size,
        )?);
    }
    let (relro_addr, relro_size) = match (script_relro, relro_start) {
        (Some(region), _) => region,
        (None, Some(start)) => (start, align_up(relro_end, page) - start),
        (None, None) => (0, 0),
    };
    let relro_offset = outsecs
        .iter()
        .find(|section| {
            section.flags & SHF_ALLOC != 0
                && !section.is_nobits()
                && section.addr <= relro_addr
                && relro_addr < section.addr + section.size
        })
        .map(|section| section.offset + (relro_addr - section.addr))
        .unwrap_or(relro_addr.saturating_sub(base));

    layout_non_allocated_sections(outsecs, order, &mut off);
    Ok(AssignedAddresses {
        segments,
        vaddr,
        file_data_end: off,
        common_sec_base,
        script_writes: script_fills,
        script_syms,
        script_phdrs,
        script_regions,
        relro_addr,
        relro_offset,
        relro_size,
    })
}

struct BuiltinLayout<'a, 'opts> {
    outsecs: &'a mut [OutputSection],
    order: &'a [OutputSectionId],
    segments: &'a mut [Segment],
    section_start: &'opts [(String, u64)],
    magic: bald_args_elf::Magic,
    now: bool,
    base: u64,
    page: u64,
    relro_enabled: bool,
    vaddr: &'a mut u64,
    off: &'a mut u64,
    relro_start: &'a mut Option<u64>,
    relro_end: &'a mut u64,
}

fn layout_builtin_segments(inputs: BuiltinLayout<'_, '_>) -> Result<()> {
    let BuiltinLayout {
        outsecs,
        order,
        segments,
        section_start,
        magic,
        now,
        base,
        page,
        relro_enabled,
        vaddr,
        off,
        relro_start,
        relro_end,
    } = inputs;
    for (seg_idx, seg) in segments.iter_mut().enumerate() {
        if seg_idx > 0 {
            *vaddr = align_up(*vaddr, page);
            *off = align_up(*off, page);
        }
        let placed_addr = section_start.iter().find_map(|(name, addr)| {
            (name.as_bytes() == outsecs[order[seg.first].index()].name.as_ref()).then_some(*addr)
        });
        if let Some(addr) = placed_addr {
            if addr < *vaddr {
                return Err(bald_error::invalid_invocation(format!(
                    "--section-start: {} at {addr:#x} would overlap the layout \
                     already assigned up to {vaddr:#x}",
                    String::from_utf8_lossy(&outsecs[order[seg.first].index()].name),
                )));
            }
            *off = align_up(*off, page) + (addr & (page - 1));
            *vaddr = addr;
        }
        let (seg_vaddr, seg_off) = if seg_idx == 0 && placed_addr.is_none() {
            (base, 0)
        } else {
            (*vaddr, *off)
        };
        seg.vaddr = seg_vaddr;
        seg.paddr = seg_vaddr;
        seg.offset = seg_off;
        let mut prev_relro = false;
        let mut wrote_writable = false;
        for &sec in &order[seg.first..=seg.last] {
            let section = &mut outsecs[sec.index()];
            if magic == bald_args_elf::Magic::NMagic
                && !wrote_writable
                && section.flags & SHF_WRITE != 0
            {
                wrote_writable = true;
                let aligned = align_up(*vaddr, page);
                *off += aligned - *vaddr;
                *vaddr = aligned;
            }
            let this_relro = relro_enabled && is_relro(&section.name, now);
            if prev_relro && !this_relro {
                let aligned = align_up(*vaddr, page);
                *off += aligned - *vaddr;
                *vaddr = aligned;
                *relro_end = *vaddr;
            }
            prev_relro = this_relro;
            if section.flags & SHF_TLS != 0 && section.is_nobits() {
                section.addr = align_up(*vaddr, section.align);
                section.lma = section.addr;
                section.offset = *off;
                continue;
            }
            let pad = align_up(*vaddr, section.align) - *vaddr;
            *vaddr += pad;
            section.addr = *vaddr;
            section.lma = *vaddr;
            if section.is_nobits() {
                section.offset = *off;
            } else {
                *off += pad;
                section.offset = *off;
                *off += section.size;
            }
            *vaddr += section.size;
            if this_relro {
                relro_start.get_or_insert(section.addr);
                *relro_end = *vaddr;
            }
        }
        seg.filesz = *off - seg_off;
        seg.memsz = *vaddr - seg_vaddr;
    }
    Ok(())
}

fn layout_non_allocated_sections(
    outsecs: &mut [OutputSection],
    order: &[OutputSectionId],
    off: &mut u64,
) {
    for &i in order {
        let section = &mut outsecs[i.index()];
        if section.flags & SHF_ALLOC != 0 {
            continue;
        }
        if section.is_nobits() {
            section.offset = *off;
            continue;
        }
        *off = align_up(*off, section.align.max(1));
        section.offset = *off;
        *off += section.size;
    }
}

pub fn prepare<'link>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    bin: Bin<'link>,
    shape: DynShape,
    opts: SectionOptions<'_>,
    deletions: &Deletions,
) -> Result<Prepared<'link>> {
    let SectionOptions {
        arch,
        pie,
        relro,
        shared,
        page_size,
        ..
    } = opts;
    let pic = pie || shared;
    // An explicit -Ttext-segment overrides.
    // Default load address for a fixed-position (non-PIC) image. GNU ld uses
    // a per-target default: riscv64 links non-PIE executables at 0x10000 and
    // i386 at 0x08048000, not the 0x400000 x86-64 and aarch64 use.
    let default_base = match opts.arch {
        Arch::Riscv64 => 0x1_0000,
        Arch::X86 => Arch::X86.default_image_base(),
        _ => BASE_ADDR,
    };
    let base: u64 = if pic {
        0
    } else {
        opts.image_base.unwrap_or(default_base)
    };
    let page = page_size.max(PAGE);
    let Bin {
        outsecs,
        mut placements,
        merge,
        merge_inputs,
        merge_writes,
        many_merge_frags,
        common_offsets,
        common_sec,
        link_order_targets,
        script_plans,
        script_dots,
        script_data,
        script_fills,
        has_eh_frame: _,
        metadata,
        stack_exec,
        link_warnings,
    } = bin;
    let OutSecs {
        secs: mut outsecs,
        by_name,
    } = outsecs;
    let DynShape {
        got,
        iplt,
        abs64_sites,
        global_flags,
        dyn_info,
        ifunc_sections,
        eh,
        eh_sec,
        eh_hdr_sec,
        got_sec,
    } = shape;
    // Create relocation output sections before ordering so they receive file
    // offsets and section headers like every other non-allocated section.
    let emit_reloc_secs = bald_layout_emit_relocs::plan_sections(
        opts.emit_relocs,
        arch,
        files,
        &placements,
        &mut outsecs,
        deletions,
    )?;

    let (order, script_anchors) = order_sections(
        diagnostics,
        &mut outsecs,
        &placements,
        opts.script,
        opts.orphan_handling,
    )?;

    let has_tls = outsecs.iter().any(|s| s.flags & SHF_TLS != 0);
    // RELRO is a page-granular region the linker inserts padding to create.
    // A script's addresses are the author's, not ours to pad, so a script
    // link does not build one.
    let replacing_script = opts.script.filter(|sc| sc.insert().is_none());
    // A script owns the addresses, so the linker cannot pad a RELRO region
    // into existence; `DATA_SEGMENT_RELRO_END` is how a script says where
    // one ends, and without it there is none.
    let relro_enabled =
        relro && dyn_info.is_some() && replacing_script.is_none_or(|sc| sc.marks_relro_end());
    // Program headers that are not LOAD segments: PT_GNU_STACK [+ PT_TLS]
    // [+ PT_GNU_EH_FRAME] [+ PT_NOTE] [+ PT_GNU_PROPERTY] [+ PT_GNU_RELRO],
    // and for a dynamic image PT_PHDR + PT_DYNAMIC [+ PT_INTERP].
    // Allocated notes are only reachable through a PT_NOTE: that is how a
    // crash handler finds `.note.package`, how the loader reads the ABI tag,
    // and how anything reads a note without a section header table.
    let note_groups = note_groups(&outsecs, &order);
    let fixed_extra_phdrs = 1
        + has_tls as u64
        + eh_hdr_sec.is_some() as u64
        + note_groups.len() as u64
        + metadata.gnu_property.is_some() as u64
        + relro_enabled as u64
        + match &dyn_info {
            Some(d) => 2 + d.layout.interp_sec.is_some() as u64,
            None => 0,
        };
    let extra_phdrs = opts
        .spare_program_headers
        .checked_add(fixed_extra_phdrs)
        .context("program-header count overflows")?;
    // A replacing script needs this count while it iterates layout, before
    // the final LOAD-segment count is known.
    validate_elf_program_header_count(extra_phdrs)?;
    // Symbols the script's expressions read that the script does not itself
    // define — `LONG(_start)` in a vector table, `ASSERT(_end < ...)`. They
    // are captured as (output section, offset) so every pass of the walk
    // reads the address that pass assigned, and the values converge with the
    // layout instead of lagging one iteration behind it.
    let script_objsyms = script_object_symbols(opts.script, resolution, files, &placements);
    // A SECTIONS command owns the allocated image: which sections exist, in
    // what order, at what address, in which segments, and what the symbols
    // it assigns are worth.
    let (script_plan, script_objsyms) = match replacing_script {
        Some(sc) => {
            let assigned = script::assign(
                script::AssignInputs {
                    sections: sc,
                    order: &order,
                    script_dots: &script_dots,
                    object_symbols: script_objsyms,
                    provided_symbols: &provided_syms(sc, resolution),
                    base,
                    page,
                },
                &mut outsecs,
                &script_plans,
                &script_anchors,
                &mut placements,
                extra_phdrs,
                arch,
            )?;
            (Some(assigned.plan), assigned.object_symbols)
        }
        None => (None, script_objsyms),
    };

    let (segments, one_segment) = build_load_segments(
        diagnostics,
        &outsecs,
        &order,
        opts.magic,
        opts.rosegment,
        opts.section_start,
        opts.execute_only,
        script_plan.is_some(),
    );
    let phnum = match &script_plan {
        Some(p) => p.phnum,
        None => segments.len() as u64 + extra_phdrs,
    };
    // A PHDRS script owns the complete table. The ordinary synthesized table
    // reserves requested PT_NULL slots after its real entries.
    let spare_program_headers = if script_plan.is_some() {
        0
    } else {
        opts.spare_program_headers
    };
    validate_elf_program_header_count(phnum)?;

    // --- Assign addresses. The ELF and program headers live at the start of
    // the first segment so the kernel maps them along with the first page.
    let headers_size = match &script_plan {
        Some(p) => p.headers_size,
        None => ehdr_size(arch) + phnum * phdr_size(arch),
    };
    let AssignedAddresses {
        segments,
        vaddr,
        file_data_end,
        common_sec_base,
        script_writes,
        script_syms,
        script_phdrs,
        script_regions,
        relro_addr,
        relro_offset,
        relro_size,
    } = assign_addresses(
        AddressInputs {
            script: opts.script,
            section_start: opts.section_start,
            magic: opts.magic,
            now: opts.now,
            resolution,
            order: &order,
            script_dots: &script_dots,
            script_objsyms: &script_objsyms,
            base,
            page,
            headers_size,
            relro_enabled,
        },
        &mut outsecs,
        &mut placements,
        segments,
        script_plan,
        script_data,
        script_fills,
    )?;
    // Two allocated sections on the same bytes is a mistake — nearly always
    // a script placing one by hand — and the writer would otherwise catch it
    // as an internal error about overlapping output ranges, which names
    // neither section. GNU ld makes this check by default and so does this;
    // --no-check-sections turns it off.
    validate_section_addresses(&outsecs, &order, opts.check_sections, opts.script)?;
    let got_addr = got_sec
        .map(|section| outsecs[section.index()].addr)
        .unwrap_or(0);
    // What `_GLOBAL_OFFSET_TABLE_` names: `.got.plt` on i386 when there is
    // one, `.got` otherwise.
    let got_base = if arch == Arch::X86 {
        dyn_info
            .as_ref()
            .and_then(|d| d.layout.plt.map(|plt| plt.got))
            .map(|section| outsecs[section.index()].addr)
            .unwrap_or(got_addr)
    } else {
        got_addr
    };
    let iplt_addr = ifunc_sections
        .map(|sections| outsecs[sections.iplt.index()].addr)
        .unwrap_or(0);
    let igot_addr = ifunc_sections
        .map(|sections| outsecs[sections.igot.index()].addr)
        .unwrap_or(0);
    let rela_iplt_bounds = ifunc_sections
        .and_then(|sections| sections.rela_iplt)
        .map(|section| {
            let s = &outsecs[section.index()];
            (s.addr, s.addr + s.size)
        })
        .unwrap_or((0, 0));

    let (tls, tp_addr) = tls_layout(&outsecs, arch);

    Ok(Prepared {
        layout: PreparedLayout {
            sections: PreparedSections {
                outsecs,
                placements,
                merge,
                merge_inputs,
                merge_writes,
                many_merge_frags,
                link_order_targets,
                link_warnings,
                order,
            },
            metadata,
            synthetic: PreparedSynthetic {
                got,
                iplt,
                abs64_sites,
                global_flags,
                dyn_info,
                ifunc_sections,
                eh,
                eh_sec,
                eh_hdr_sec,
                got_sec,
                got_addr,
                got_base,
                iplt_addr,
                igot_addr,
                tls,
                tp_addr,
            },
            image: PreparedImage {
                base,
                page,
                note_groups,
                one_segment,
                phnum,
                spare_program_headers,
                segments,
                file_data_end,
                relro_addr,
                relro_offset,
                relro_size,
                stack_exec,
            },
            script: PreparedScript {
                script_writes,
                script_phdrs,
                script_regions,
            },
        },
        symbols: PreparedSymbols {
            by_name,
            common_offsets,
            common_sec,
            common_sec_base,
            vaddr,
            script_syms,
            rela_iplt_bounds,
        },
        emit_reloc_secs,
    })
}

fn provided_syms(
    sc: &bald_script_sections::Sections,
    resolution: &Resolution,
) -> FxHashSet<Vec<u8>> {
    sc.symbols()
        .iter()
        .filter(|(_, provide, _)| *provide)
        .filter(|(name, _, _)| {
            resolution
                .lookup(name.as_bytes())
                .is_some_and(|g| matches!(g.def, Definition::LinkerDefined))
        })
        .map(|(name, _, _)| name.as_bytes().to_vec())
        .collect()
}

/// Runs of allocated notes that share one PT_NOTE, as index ranges into the
/// section order.
///
/// A note nobody can find is not a note: `.note.package` is read by a crash
/// handler walking the program headers of a core dump, the ABI tag by the
/// loader, and a stripped image has no section headers to look through at
/// all. ld covers them with PT_NOTE segments and so does bald. Notes that
/// disagree on alignment go in separate segments — a consumer walks a
/// segment at its `p_align`, so a run at 8 cannot be read as one at 4 —
/// which is why a glibc link comes out with two of them.
fn note_groups(outsecs: &[OutputSection], order: &[OutputSectionId]) -> Vec<(usize, usize)> {
    let mut groups: Vec<(usize, usize)> = Vec::new();
    for (pos, &i) in order.iter().enumerate() {
        let osec = &outsecs[i.index()];
        if osec.sh_type != SHT_NOTE || osec.flags & SHF_ALLOC == 0 || osec.size == 0 {
            continue;
        }
        match groups.last_mut() {
            // Adjacent in the order and equally aligned: one segment. The
            // gap between them is the alignment padding, which the note
            // walker skips the same way it skips a note's own padding.
            Some(last)
                if last.1 + 1 == pos && outsecs[order[last.1].index()].align == osec.align =>
            {
                last.1 = pos
            }
            _ => groups.push((pos, pos)),
        }
    }
    groups
}
