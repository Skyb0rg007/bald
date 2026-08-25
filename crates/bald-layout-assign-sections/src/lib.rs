//! Output-section ordering, segment construction, and address placement.

use anyhow::{Context, Result, bail};
use rustc_hash::{FxHashMap, FxHashSet};

use bald_elf::*;
use bald_input_types::FileRef;
use bald_layout_bin::Bin;
use bald_layout_dyn::DynShape;
use bald_layout_script_order::section_rank;
use bald_layout_script_pass as script;
use bald_layout_types::*;
use bald_resolve::{Definition, Resolution};

pub struct Prepared {
    pub base: u64,
    pub page: u64,
    pub outsecs: Vec<OutputSection>,
    pub by_name: FxHashMap<&'static [u8], u32>,
    pub placements: Vec<&'static mut [Placement]>,
    pub merge: Vec<FragMap>,
    pub merge_inputs: Vec<(u32, u32)>,
    pub merge_writes: Vec<MergeWriteGroup>,
    pub many_merge_frags: bool,
    pub common_offsets: Vec<(u32, u64)>,
    pub common_sec: Option<u32>,
    pub common_sec_base: Option<(u32, u64)>,
    pub link_order_targets: Vec<(u32, u32)>,
    pub gnu_properties: Vec<(u32, u32)>,
    pub gnu_property_sec: Option<u32>,
    pub riscv_attributes: Option<Vec<u8>>,
    pub riscv_attributes_sec: Option<u32>,
    pub build_id_sec: Option<u32>,
    pub package_note_sec: Option<u32>,
    pub memtag_note_sec: Option<u32>,
    pub stack_exec: bool,
    pub got: GotTable,
    pub iplt: IpltTable,
    pub abs64_sites: Vec<Vec<(u32, u32)>>,
    pub global_flags: Vec<u8>,
    pub dyn_info: Option<DynInfo>,
    pub iplt_sec: Option<u32>,
    pub igot_sec: Option<u32>,
    pub rela_iplt_sec: Option<u32>,
    pub eh: EhFrames,
    pub eh_sec: Option<u32>,
    pub eh_hdr_sec: Option<u32>,
    pub got_sec: Option<u32>,
    pub emit_reloc_secs: Vec<(u32, u32, usize)>,
    pub order: Vec<u32>,
    pub note_groups: Vec<(usize, usize)>,
    pub one_segment: bool,
    pub phnum: u64,
    pub segments: Vec<Segment>,
    pub vaddr: u64,
    pub file_data_end: u64,
    pub script_writes: Vec<ScriptWrite>,
    pub script_syms: FxHashMap<Vec<u8>, u64>,
    pub script_phdrs: Option<Vec<Phdr>>,
    pub script_regions: Vec<(String, u64, u64, u64)>,
    pub relro_addr: u64,
    pub relro_offset: u64,
    pub relro_size: u64,
    pub got_addr: u64,
    pub got_base: u64,
    pub iplt_addr: u64,
    pub igot_addr: u64,
    pub rela_iplt_bounds: (u64, u64),
    pub tls: Option<TlsInfo>,
    pub tp_addr: u64,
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

fn validate_elf_program_header_count(program_headers: u64) -> Result<()> {
    if program_headers >= u64::from(u16::MAX) {
        bail!(
            "too many program headers ({program_headers}); extended program-header numbering is not supported"
        );
    }
    Ok(())
}

pub fn prepare(
    files: &[FileRef],
    resolution: &Resolution,
    bin: Bin,
    shape: DynShape,
    opts: &Options,
    deletions: &Deletions,
) -> Result<Prepared> {
    let Options {
        arch,
        pie,
        relro,
        now,
        shared,
        page_size,
        ..
    } = *opts;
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
        mut script_data,
        mut script_fills,
        has_eh_frame: _,
        gnu_properties,
        gnu_property_sec,
        riscv_attributes,
        riscv_attributes_sec,
        build_id_sec,
        package_note_sec,
        memtag_note_sec,
        stack_exec,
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
        iplt_sec,
        igot_sec,
        rela_iplt_sec,
        eh,
        eh_sec,
        eh_hdr_sec,
        got_sec,
    } = shape;
    // --- `--emit-relocs`: one `.rela.<name>` per output section that had
    // relocated input in it. They are created here, before the ordering, so
    // they take file offsets and section headers like any other non-alloc
    // section; the entries themselves are built once the addresses and the
    // symbol table are final.
    let emit_reloc_secs: Vec<(u32, u32, usize)> = if opts.emit_relocs {
        let mut counts: FxHashMap<u32, usize> = FxHashMap::default();
        for (fi, obj) in files.iter().enumerate() {
            for (shndx, p) in placements[fi].iter().enumerate() {
                // A merged or rebuilt section (SHF_MERGE, .eh_frame) has no
                // linear map from input offset to output offset, so its
                // relocations cannot be rewritten; ld's own output for them
                // is not reproducible here either.
                if p.out_sec >= MERGE_SEC {
                    continue;
                }
                let relas = obj.relas_for(shndx)?;
                // A relocation whose instruction relaxation deleted has
                // nothing left to describe, and is not emitted; the section
                // is sized without it (see the entry loop below).
                let n = match deletions.section(fi as u32, shndx as u32) {
                    None => relas.len(),
                    Some(sd) => relas.iter().filter(|r| !sd.erased(r.r_offset)).count(),
                };
                if n != 0 {
                    *counts.entry(p.out_sec).or_default() += n;
                }
            }
        }
        let mut targets: Vec<(u32, usize)> = counts.into_iter().collect();
        targets.sort_unstable();
        targets
            .into_iter()
            .map(|(target, n)| {
                // i386 emits REL, and the name has to say so: a reader that
                // finds `.rela.text` holding eight-byte entries is being
                // lied to, and `arch/x86/tools/relocs` is exactly such a
                // reader.
                let (prefix, entsize, sh_type) = if arch.is_32bit() {
                    (b".rel".as_slice(), bald_elf::REL32_SIZE, SHT_REL)
                } else {
                    (b".rela".as_slice(), size_of::<Rela>() as u64, SHT_RELA)
                };
                let name: &'static [u8] = Box::leak(
                    [prefix, outsecs[target as usize].name]
                        .concat()
                        .into_boxed_slice(),
                );
                let idx = outsecs.len() as u32;
                outsecs.push(OutputSection {
                    name,
                    // SHF_INFO_LINK: sh_info names the section these relocate.
                    flags: SHF_INFO_LINK,
                    sh_type,
                    align: arch.word_size(),
                    size: n as u64 * entsize,
                    entsize,
                    addr: 0,
                    lma: 0,
                    offset: 0,
                    rank: 0,
                });
                (idx, target, n)
            })
            .collect()
    } else {
        Vec::new()
    };

    // --- Order sections and group into segments.
    for osec in &mut outsecs {
        osec.rank = section_rank(osec.name, osec.flags, osec.sh_type);
    }
    let mut order: Vec<u32> = (0..outsecs.len() as u32).collect();
    let mut script_anchors: Vec<i64> = Vec::new();
    match opts.script {
        // Script order, with the sections it never named slotted in by their
        // ordinary rank (see `script::order_keys`).
        Some(sc) if sc.insert().is_none() => {
            // --orphan-handling: a section this script never named. Silent by
            // default, as in ld; a build that wants its script to account for
            // the whole image asks to hear about it.
            // Under `discard` there is nothing left to report: the script
            // dropped those sections at binning, before an output section
            // could exist for them.
            if !matches!(
                opts.orphan_handling,
                bald_args_types::OrphanHandling::Place
                    | bald_args_types::OrphanHandling::Discard
            ) {
                // Only sections an input section actually landed in: the
                // rest are the linker's own (the `--emit-relocs` tables
                // among them), which no script could have named.
                let mut fed = vec![false; outsecs.len()];
                for file in placements.iter() {
                    for p in file.iter() {
                        if let Some(slot) = fed.get_mut(p.out_sec as usize) {
                            *slot = true;
                        }
                    }
                }
                let orphans = script::orphans(sc, &outsecs, &fed);
                let fatal = opts.orphan_handling == bald_args_types::OrphanHandling::Error;
                for name in &orphans {
                    let name = String::from_utf8_lossy(name);
                    // Every one of them, then the verdict: a script being
                    // brought up to date wants the whole list, not the first
                    // section that happens to sort early.
                    if fatal {
                        eprintln!(
                            "bald: error: orphan section `{name}' is not named by the script"
                        );
                    } else {
                        bald_args_diagnostics::warn(format_args!(
                            "orphan section `{name}' is not named by the script"
                        ));
                    }
                }
                if fatal && !orphans.is_empty() {
                    anyhow::bail!(
                        "{} orphan section(s) the script does not name (--orphan-handling=error)",
                        orphans.len()
                    );
                }
            }
            let keys = script::order_keys(sc, &outsecs);
            script_anchors = script::anchors(&keys);
            order.sort_by_key(|&i| keys[i as usize]);
        }
        // An INSERT script only adds sections: rank the image as usual, then
        // move the script's own sections to where its INSERT points.
        script => {
            order.sort_by_key(|&i| {
                let s = &outsecs[i as usize];
                (s.rank, s.name)
            });
            if let Some(sc) = script {
                script::insert_order(sc, &outsecs, &mut order);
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
            .find(|&&i| outsecs[i as usize].flags & SHF_TLS != 0)
    {
        let osec = &mut outsecs[first as usize];
        osec.align = osec.align.max(align);
    }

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
        + gnu_property_sec.is_some() as u64
        + relro_enabled as u64
        + match &dyn_info {
            Some(d) => 2 + d.interp_sec.is_some() as u64,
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
    let script_objsyms: FxHashMap<Vec<u8>, script::ObjSym> = match opts.script {
        None => FxHashMap::default(),
        Some(sc) => sc
            .symbol_refs()
            .into_iter()
            .filter_map(|name| {
                let g = resolution.lookup(name.as_bytes())?;
                let v = match g.def {
                    Definition::Absolute(v) => script::ObjSym::Abs(v),
                    Definition::Section(r) => {
                        let obj = &files[r.file as usize];
                        let sym = obj.symbols.get(r.sym as usize)?;
                        if sym.st_shndx == SHN_ABS {
                            script::ObjSym::Abs(sym.st_value)
                        } else {
                            let p = placements[r.file as usize].get(sym.st_shndx as usize)?;
                            if p.out_sec >= MERGE_SEC {
                                return None;
                            }
                            script::ObjSym::Sec {
                                sec: p.out_sec,
                                off: p.offset + sym.st_value,
                                file: r.file,
                                shndx: sym.st_shndx as u32,
                                val: sym.st_value,
                            }
                        }
                    }
                    _ => return None,
                };
                Some((name.as_bytes().to_vec(), v))
            })
            .collect(),
    };
    // A SECTIONS command owns the allocated image: which sections exist, in
    // what order, at what address, in which segments, and what the symbols
    // it assigns are worth.
    let script_plan = match replacing_script {
        Some(sc) => Some(script::assign(
            script::ScriptLayoutInputs {
                sections: sc,
                order: &order,
                script_dots: &script_dots,
                object_symbols: &script_objsyms,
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
        )?),
        None => None,
    };

    let mut segments: Vec<Segment> = Vec::new();
    // A replacing script built its own segments from the addresses it chose;
    // otherwise a run of sections sharing one permission set is one segment.
    // -N/-n: one segment carrying everything allocated, with the union of
    // the permissions — which is the whole point of the mode, and why ld
    // warns about the RWX result exactly as bald does.
    let one_segment = opts.magic != bald_args_types::Magic::Normal;
    if script_plan.is_none() {
        for (pos, &i) in order.iter().enumerate() {
            // Non-alloc sections (a strict suffix, by rank) join no segment.
            if outsecs[i as usize].flags & SHF_ALLOC == 0 {
                continue;
            }
            // --no-rosegment: read-only data joins the executable segment
            // rather than taking a page range of its own, which is what an
            // image counting its segments asks for.
            let perm = match outsecs[i as usize].perm() {
                PF_R if !opts.rosegment => PF_R | PF_X,
                p => p,
            };
            if one_segment {
                match segments.last_mut() {
                    Some(seg) => {
                        seg.last = pos;
                        seg.flags |= perm;
                    }
                    None => segments.push(Segment {
                        flags: perm,
                        first: pos,
                        last: pos,
                        vaddr: 0,
                        paddr: 0,
                        offset: 0,
                        filesz: 0,
                        memsz: 0,
                    }),
                }
                continue;
            }
            // A section placed by hand starts its own LOAD segment even when
            // the permissions would let it share the previous one: that is
            // what keeps the file offset compact while the address jumps,
            // instead of padding the file across the gap.
            let placed = opts
                .section_start
                .iter()
                .any(|(name, _)| name.as_bytes() == outsecs[i as usize].name);
            match segments.last_mut() {
                Some(seg) if seg.flags == perm && !placed => seg.last = pos,
                _ => segments.push(Segment {
                    flags: perm,
                    first: pos,
                    last: pos,
                    vaddr: 0,
                    paddr: 0,
                    offset: 0,
                    filesz: 0,
                    memsz: 0,
                }),
            }
        }
    }

    // --execute-only: code is executable and NOT readable, so an attacker
    // cannot read the instructions it wants to reuse. The first LOAD carries
    // the ELF and program headers, which the loader must be able to read, so
    // it keeps PF_R — and a program whose only allocated content is code
    // (nothing read-only at all) has nowhere to put the headers but there.
    if opts.execute_only {
        let mut demoted = false;
        for (i, seg) in segments.iter_mut().enumerate() {
            if i > 0 && seg.flags == PF_R | PF_X {
                seg.flags = PF_X;
                demoted = true;
            }
        }
        if !demoted {
            bald_args_diagnostics::warn(format_args!(
                "--execute-only: the only executable segment also carries the ELF headers, \
                 which the loader must read; it stays readable"
            ));
        }
    }
    let phnum = match &script_plan {
        Some(p) => p.phnum,
        None => segments.len() as u64 + extra_phdrs,
    };
    validate_elf_program_header_count(phnum)?;

    // --- Assign addresses. The ELF and program headers live at the start of
    // the first segment so the kernel maps them along with the first page.
    let headers_size = match &script_plan {
        Some(p) => p.headers_size,
        None => ehdr_size(arch) + phnum * phdr_size(arch),
    };
    let mut vaddr = base + headers_size;
    let mut off = headers_size;

    // RELRO region: the leading run of RELRO sections in the writable segment,
    // ending on a page boundary so the loader can mprotect whole pages.
    let mut relro_start: Option<u64> = None;
    let mut relro_end: u64 = 0;

    // The script path already assigned every allocated address, offset and
    // segment; the built-in path does it here, packing sections into the
    // segments built above.
    let mut script_phdrs = None;
    let mut script_regions: Vec<(String, u64, u64, u64)> = Vec::new();
    let mut script_relro: Option<(u64, u64)> = None;
    let mut common_sec_base: Option<(u32, u64)> = None;
    let script_syms: rustc_hash::FxHashMap<Vec<u8>, u64> = if let Some(p) = script_plan {
        segments = p.segments;
        off = p.file_off;
        vaddr = p.image_end;
        script_phdrs = p.phdrs;
        script_regions = p.regions;
        if let Some((addr, size)) = p.relro {
            script_relro = Some((addr, size));
        }
        // The replay at the final addresses replaces binning's provisional
        // one: same body, real offsets. (Its symbol marks were consumed by
        // the walk that produced them; only the bytes outlive it.)
        script_data = p.replayed.data;
        script_fills = p.replayed.fills;
        if let Some((sec, base)) = p.replayed.commons_base {
            common_sec_base = Some((sec, base));
        }
        p.symbols
    } else {
        for (seg_idx, seg) in segments.iter_mut().enumerate() {
            if seg_idx > 0 {
                vaddr = align_up(vaddr, page);
                off = align_up(off, page);
            }
            // A hand-placed section moves this segment's address without moving
            // its position in the file: the offset only advances to the next page
            // and then to the same page offset the address has, which is the
            // congruence the loader requires. Padding the file across the gap
            // instead would turn -Ttext=0x500000 into a megabyte of zeros.
            let placed_addr = opts.section_start.iter().find_map(|(name, addr)| {
                (name.as_bytes() == outsecs[order[seg.first] as usize].name).then_some(*addr)
            });
            if let Some(addr) = placed_addr {
                if addr < vaddr {
                    bail!(
                        "--section-start: {} at {addr:#x} would overlap the layout \
                         already assigned up to {vaddr:#x}",
                        String::from_utf8_lossy(outsecs[order[seg.first] as usize].name),
                    );
                }
                off = align_up(off, page) + (addr & (page - 1));
                vaddr = addr;
            }
            let (seg_vaddr, seg_off) = if seg_idx == 0 && placed_addr.is_none() {
                (base, 0)
            } else {
                (vaddr, off)
            };
            seg.vaddr = seg_vaddr;
            // Nothing but a script's AT can separate the two.
            seg.paddr = seg_vaddr;
            seg.offset = seg_off;
            let mut prev_relro = false;
            let mut wrote_writable = false;
            for &sec in &order[seg.first..=seg.last] {
                let idx = sec as usize;
                // -n keeps data on a page of its own even inside the single
                // segment; -N is the mode that packs it right behind the
                // text. Address and offset move together, so the file grows
                // by the same padding — which is what ld writes too.
                if opts.magic == bald_args_types::Magic::NMagic
                    && !wrote_writable
                    && outsecs[idx].flags & SHF_WRITE != 0
                {
                    wrote_writable = true;
                    let aligned = align_up(vaddr, page);
                    off += aligned - vaddr;
                    vaddr = aligned;
                }
                let this_relro = relro_enabled && is_relro(outsecs[idx].name, now);
                // Leaving the RELRO run: pad to a page so the following writable
                // sections (.got.plt under lazy binding, .data, .bss) land on
                // fresh pages the loader leaves writable.
                if prev_relro && !this_relro {
                    let aligned = align_up(vaddr, page);
                    off += aligned - vaddr;
                    vaddr = aligned;
                    relro_end = vaddr;
                }
                prev_relro = this_relro;
                let osec = &mut outsecs[idx];
                // TLS NOBITS (.tbss) occupies no runtime address space: its
                // "addresses" only define offsets within the PT_TLS template
                // image, so neither cursor advances and later sections overlap it.
                if osec.flags & SHF_TLS != 0 && osec.is_nobits() {
                    osec.addr = align_up(vaddr, osec.align);
                    osec.lma = osec.addr;
                    osec.offset = off;
                    continue;
                }
                let pad = align_up(vaddr, osec.align) - vaddr;
                vaddr += pad;
                osec.addr = vaddr;
                osec.lma = vaddr;
                if osec.is_nobits() {
                    osec.offset = off;
                } else {
                    off += pad;
                    osec.offset = off;
                    off += osec.size;
                }
                vaddr += osec.size;
                if this_relro {
                    relro_start.get_or_insert(osec.addr);
                    relro_end = vaddr;
                }
            }
            seg.filesz = off - seg_off;
            seg.memsz = vaddr - seg_vaddr;
        }
        // An INSERT script's sections were laid out by the loop above; its
        // symbols take their values from where they landed.
        match opts.script {
            Some(sc) => script::symbols(
                script::ScriptLayoutInputs {
                    sections: sc,
                    order: &order,
                    script_dots: &script_dots,
                    object_symbols: &script_objsyms,
                    provided_symbols: &provided_syms(sc, resolution),
                    base,
                    page,
                },
                &mut outsecs,
                &mut placements,
                headers_size,
            )?,
            None => Default::default(),
        }
    };
    // The bytes a script contributes itself: its data commands, evaluated
    // now that every address exists, plus the padding its fill pattern
    // covers (whose positions binning already knew).
    if let Some(sc) = opts.script {
        script_fills.extend(script::data_writes(
            sc,
            &outsecs,
            &script_syms,
            &script_objsyms,
            &script_data,
            page,
            headers_size,
        )?);
    }
    let script_writes = script_fills;
    let (relro_addr, relro_size) = match (script_relro, relro_start) {
        (Some(r), _) => r,
        (None, Some(start)) => (start, align_up(relro_end, page) - start),
        (None, None) => (0, 0),
    };
    // The file offset the region starts at. Address minus base only holds
    // when the layout is the linker's own; a script's is not.
    let relro_offset = outsecs
        .iter()
        .find(|o| {
            o.flags & SHF_ALLOC != 0
                && !o.is_nobits()
                && o.addr <= relro_addr
                && relro_addr < o.addr + o.size
        })
        .map(|o| o.offset + (relro_addr - o.addr))
        .unwrap_or(relro_addr.saturating_sub(base));
    // Non-alloc sections (.debug_*, .comment) occupy file space after the
    // loadable image and get no virtual addresses: debuggers and readers
    // find them via section headers, the loader never maps them.
    for &i in &order {
        let osec = &mut outsecs[i as usize];
        if osec.flags & SHF_ALLOC != 0 {
            continue;
        }
        if osec.is_nobits() {
            osec.offset = off;
            continue;
        }
        off = align_up(off, osec.align.max(1));
        osec.offset = off;
        off += osec.size;
    }
    let file_data_end = off;
    // Two allocated sections on the same bytes is a mistake — nearly always
    // a script placing one by hand — and the writer would otherwise catch it
    // as an internal error about overlapping output ranges, which names
    // neither section. GNU ld makes this check by default and so does this;
    // --no-check-sections turns it off.
    if opts.check_sections {
        let mut placed: Vec<u32> = order
            .iter()
            .copied()
            .filter(|&i| {
                let o = &outsecs[i as usize];
                // A TLS NOBITS section is an image of a thread's block, not
                // a range of the address space, so it shares addresses with
                // whatever follows it by design.
                o.flags & SHF_ALLOC != 0
                    && o.size != 0
                    && !(o.flags & SHF_TLS != 0 && o.is_nobits())
            })
            .collect();
        placed.sort_by_key(|&i| outsecs[i as usize].addr);
        // Members of one OVERLAY share an address on purpose: that is what
        // an overlay is.
        let overlay_of = |i: u32| -> Option<u32> {
            opts.script
                .and_then(|sc| sc.output(outsecs[i as usize].name))
                .and_then(|os| os.overlay)
        };
        for w in placed.windows(2) {
            let (a, b) = (&outsecs[w[0] as usize], &outsecs[w[1] as usize]);
            if overlay_of(w[0]).is_some() && overlay_of(w[0]) == overlay_of(w[1]) {
                continue;
            }
            if a.addr + a.size > b.addr {
                bail!(
                    "section {} VMA [{:016x},{:016x}] overlaps section {} VMA [{:016x},{:016x}]",
                    String::from_utf8_lossy(a.name),
                    a.addr,
                    a.addr + a.size - 1,
                    String::from_utf8_lossy(b.name),
                    b.addr,
                    b.addr + b.size - 1,
                );
            }
        }
    }
    let got_addr = got_sec.map(|i| outsecs[i as usize].addr).unwrap_or(0);
    // What `_GLOBAL_OFFSET_TABLE_` names: `.got.plt` on i386 when there is
    // one, `.got` otherwise.
    let got_base = if arch == Arch::X86 {
        dyn_info
            .as_ref()
            .and_then(|d| d.got_plt_sec)
            .map(|i| outsecs[i as usize].addr)
            .unwrap_or(got_addr)
    } else {
        got_addr
    };
    let iplt_addr = iplt_sec.map(|i| outsecs[i as usize].addr).unwrap_or(0);
    let igot_addr = igot_sec.map(|i| outsecs[i as usize].addr).unwrap_or(0);
    let rela_iplt_bounds = rela_iplt_sec
        .map(|i| {
            let s = &outsecs[i as usize];
            (s.addr, s.addr + s.size)
        })
        .unwrap_or((0, 0));

    // --- PT_TLS template image bounds and the thread pointer.
    let tls = if has_tls {
        let mut t = TlsInfo {
            vaddr: u64::MAX,
            offset: 0,
            filesz: 0,
            memsz: 0,
            align: 1,
        };
        let mut filesz_end = 0u64;
        let mut memsz_end = 0u64;
        for osec in outsecs.iter().filter(|s| s.flags & SHF_TLS != 0) {
            if osec.addr < t.vaddr {
                t.vaddr = osec.addr;
                t.offset = osec.offset;
            }
            t.align = t.align.max(osec.align);
            memsz_end = memsz_end.max(osec.addr + osec.size);
            if !osec.is_nobits() {
                filesz_end = filesz_end.max(osec.addr + osec.size);
            }
        }
        t.filesz = filesz_end.saturating_sub(t.vaddr);
        t.memsz = memsz_end - t.vaddr;
        Some(t)
    } else {
        None
    };
    // Thread-pointer placement differs by ABI variant. x86-64 (variant 2)
    // puts TP at the end of the TLS block, so variables sit below it at
    // negative offsets: TP = align_up(block_end, align). aarch64 (variant 1)
    // puts TP before the block with a fixed two-word (16-byte) TCB reserved
    // in between: TP = block_start - align_up(16, align). riscv64 points TP
    // directly at the start of the TLS block (its TCB sits at negative
    // offsets): TP = block_start. Either way TPREL(x) = x - tp_addr.
    let tp_addr = tls
        .map(|t| match arch {
            Arch::Aarch64 => t.vaddr - align_up(TCB_SIZE_AARCH64, t.align),
            // i386 is variant 2 as well: TP at the end of the block.
            Arch::X86_64 | Arch::X86 => align_up(t.vaddr + t.memsz, t.align),
            Arch::Riscv64 => t.vaddr,
        })
        .unwrap_or(0);

    Ok(Prepared {
        base,
        page,
        outsecs,
        by_name,
        placements,
        merge,
        merge_inputs,
        merge_writes,
        many_merge_frags,
        common_offsets,
        common_sec,
        common_sec_base,
        link_order_targets,
        gnu_properties,
        gnu_property_sec,
        riscv_attributes,
        riscv_attributes_sec,
        build_id_sec,
        package_note_sec,
        memtag_note_sec,
        stack_exec,
        got,
        iplt,
        abs64_sites,
        global_flags,
        dyn_info,
        iplt_sec,
        igot_sec,
        rela_iplt_sec,
        eh,
        eh_sec,
        eh_hdr_sec,
        got_sec,
        emit_reloc_secs,
        order,
        note_groups,
        one_segment,
        phnum,
        segments,
        vaddr,
        file_data_end,
        script_writes,
        script_syms,
        script_phdrs,
        script_regions,
        relro_addr,
        relro_offset,
        relro_size,
        got_addr,
        got_base,
        iplt_addr,
        igot_addr,
        rela_iplt_bounds,
        tls,
        tp_addr,
    })
}

fn provided_syms(sc: &bald_script::Sections, resolution: &Resolution) -> FxHashSet<Vec<u8>> {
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
fn note_groups(outsecs: &[OutputSection], order: &[u32]) -> Vec<(usize, usize)> {
    let mut groups: Vec<(usize, usize)> = Vec::new();
    for (pos, &i) in order.iter().enumerate() {
        let osec = &outsecs[i as usize];
        if osec.sh_type != SHT_NOTE || osec.flags & SHF_ALLOC == 0 || osec.size == 0 {
            continue;
        }
        match groups.last_mut() {
            // Adjacent in the order and equally aligned: one segment. The
            // gap between them is the alignment padding, which the note
            // walker skips the same way it skips a note's own padding.
            Some(last)
                if last.1 + 1 == pos && outsecs[order[last.1] as usize].align == osec.align =>
            {
                last.1 = pos
            }
            _ => groups.push((pos, pos)),
        }
    }
    groups
}
