use anyhow::{Context, Result};
use bald_args_diagnostics::Diagnostics;
use bald_args_elf::Magic;
use bald_args_elf::Magic::{NMagic, OMagic};
use bald_elf_types::{Arch, SHF_ALLOC, SHF_EXECINSTR, SHF_TLS, SHF_WRITE};
use bald_input_types::FileRef;
use bald_layout_assign_addresses::{AddressInputs, AssignedAddresses, assign_addresses};
use bald_layout_assign_state::{
    Prepared, PreparedImage, PreparedLayout, PreparedScript, PreparedSections, PreparedSymbols, PreparedSynthetic,
};
use bald_layout_bin_types::Bin;
use bald_layout_builtin_order::sort;
use bald_layout_builtin_segments::insert_data_prefix;
use bald_layout_control::{LayoutControl, SeparateCode};
use bald_layout_dyn::DynShape;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::{
    BASE_ADDR, Deletions, LldSegments, Paging, Placement, SegmentRules, ehdr_size, header_segment, phdr_size,
};
use bald_layout_script_order::rank::section_rank;
use bald_layout_script_order::{anchors, fed_sections, insert_order, order_keys};
use bald_layout_script_pass as script;
use bald_layout_script_types::{EhFrames, OutSecs};
use bald_layout_segments::{
    build_load_segments, has_phdr_header, has_property_header, has_tls_sections_in, validate_elf_program_header_count,
    validate_section_addresses,
};
use bald_layout_user_placement as user_placement;
use bald_resolve_types::Resolution;
use bald_script_early::with_dso_definitions;
use bald_script_sections::Sections;
use rustc_hash::FxHashMap;
#[derive(Clone, Copy)]
pub struct SectionOptions<'a> {
    pub noinhibit_exec: bool,
    pub no_cross_refs: bool,
    pub early_defined: Option<&'a Vec<bald_script_early::Defined>>,
    pub arch: Arch,
    pub arm_merge_exidx: bool,
    pub gc_sections: bool,
    pub lld: bool,
    pub pie: bool,
    pub relro: bool,
    pub shared: bool,
    pub page_size: u64,
    pub common_page_size: u64,
    pub image_base: Option<u64>,
    pub emit_relocs: bool,
    pub script: Option<&'a Sections>,
    pub orphan_diagnostics: bald_layout_orphan_diagnostics::Options,
    pub magic: Magic,
    pub rosegment: bool,
    pub section_start: &'a [(String, u64)],
    pub execute_only: bool,
    pub spare_program_headers: u64,
    pub s390_pgste: bool,
    pub gnu_stack: bool,
    pub headerless: bool,
    pub now: bool,
    pub check_sections: bool,
    pub control: &'a LayoutControl,
    pub incremental: (bool, bool), // --incremental, and whether it gives `.text` sections slots
}
type SectionOrder = (Vec<OutputSectionId>, Vec<i64>, Option<(OutputSectionId, u64)>);
fn order_sections(
    diagnostics: &Diagnostics,
    outsecs: &mut [OutputSection],
    placements: &[&mut [Placement]],
    merge: &[bald_layout_merge_types::FragMap<'_>],
    opts: &SectionOptions<'_>,
    input_types: &[(OutputSectionId, u32)],
    input_writable: &[OutputSectionId],
) -> Result<SectionOrder> {
    let SectionOptions { script, control, section_start, .. } = *opts;
    let text_start =
        script.is_none() && section_start.iter().any(|(name, _)| name == ".text" || !opts.lld && name == ".lrodata");
    let mut large_code = false;
    for osec in &mut *outsecs {
        large_code |= osec.flags & (0x1000_0000 | SHF_EXECINSTR) == 0x1000_0000 | SHF_EXECINSTR;
        osec.rank = user_placement::large_data_rank(control, &osec.name, text_start)
            .unwrap_or_else(|| section_rank(&osec.name, osec.flags, osec.sh_type)) as u16;
        if !opts.lld && script.is_none() && opts.arch.is_ppc64() && osec.name.as_ref() == b".got" {
            osec.align = osec.align.max(256);
        }
        if !opts.lld
            && script.is_none()
            && opts.arch.is_ppc64()
            && osec.flags & (SHF_ALLOC | SHF_WRITE) == SHF_ALLOC | SHF_WRITE
            && matches!(osec.name.as_ref(), b".opd" | b".toc1" | b".tocbss")
        {
            osec.align = osec.align.max(8);
            if osec.sh_type != bald_elf_types::SHT_NOBITS {
                osec.rank = 34;
            }
        }
        // AArch64 small-PIC loads use unsigned 15-bit Page(GOT) offsets.
        // IFUNC slots resolve at startup even for lazy PLTs; keep .igot near .got in RELRO.
        if opts.arch.is_aarch64() && matches!(osec.name.as_ref(), b".igot" | b".igot.plt") {
            osec.rank = 34;
        }
        if !opts.lld
            && opts.now
            && osec.flags & (SHF_ALLOC | SHF_WRITE) == SHF_ALLOC | SHF_WRITE
            && matches!(osec.name.as_ref(), b".igot" | b".igot.plt" | b".iplt")
        {
            osec.rank = 34;
        }
        if !opts.lld
            && osec.rank == 34
            && ((osec.name.as_ref() == b".toc" && !opts.arch.is_ppc64())
                || (osec.name.as_ref() == b".got2" && opts.arch != Arch::Ppc32))
        {
            osec.rank = 37;
        }
        if !opts.lld
            && script.is_none()
            && !osec.inputs.unique()
            && osec.flags & SHF_ALLOC != 0
            && bald_layout_builtin_segments::orphan_placement(&osec.name, section_start)
        {
            osec.rank = 99;
        }
    }
    let mut order: Vec<OutputSectionId> = (0..outsecs.len()).map(OutputSectionId::from_usize_unchecked).collect();
    let mut script_anchors = Vec::new();
    match script {
        Some(sc) if sc.insert().is_none() => {
            let fed = fed_sections(outsecs, placements);
            bald_layout_orphan_diagnostics::report(diagnostics, sc, outsecs, &fed, opts.orphan_diagnostics)?;
            let keys = order_keys(opts.arch, sc, outsecs, &fed, opts.lld, input_types, input_writable);
            script_anchors = anchors(&keys);
            order.sort_by_key(|section| keys[section.index()]);
            bald_layout_script_order::drop_absorbed(sc, outsecs, &fed, &mut order);
        }
        script => {
            if !opts.lld {
                sort(outsecs, &mut order, false, script.map(|s| s.z.now && !s.z.norelro), opts.arch.e_machine());
            }
            if opts.lld {
                bald_layout_builtin_order::sort_lld(outsecs, &mut order, opts.arch.e_machine(), opts.headerless, |s| {
                    bald_layout_builtin_segments::in_relro_for(s, opts.now, true)
                });
            }
            if opts.lld {
                bald_layout_builtin_order::sort_execute_only(outsecs, &mut order);
            }
            if opts.lld && script.is_none() && control.separate_code == Some(SeparateCode::Off) && !opts.headerless {
                bald_layout_builtin_order::sort_read_only_first(outsecs, &mut order);
            }
            if opts.lld && opts.headerless {
                order.sort_by_key(|&id| {
                    let flags = outsecs[id].flags;
                    (
                        flags & SHF_ALLOC == 0,
                        match (flags & SHF_WRITE != 0, flags & SHF_EXECINSTR != 0) {
                            (false, false) => 0,
                            (false, true) => 1,
                            (true, true) => 2,
                            (true, false) => 3,
                        },
                    )
                });
            }
            if opts.lld && opts.arch == Arch::X86_64 && (large_code || control.lrodata_after_bss) {
                bald_layout_builtin_order::sort_large(outsecs, &mut order, control.lrodata_after_bss);
            }
            if !opts.lld {
                bald_layout_gnu_notes::place(
                    outsecs,
                    &mut order,
                    opts.shared,
                    placements.iter().flat_map(|file| file.iter()).filter_map(|p| {
                        p.out_sec.output_section().or_else(|| {
                            (p.out_sec == bald_layout_placement::MERGE_SEC).then(|| merge[p.merge_map().index()].outsec)
                        })
                    }),
                );
            }
            if let Some(sc) = script {
                insert_order(sc, (opts.arch, control.script_separate_code(opts.arch)), outsecs, &mut order)?;
                if !opts.lld {
                    let fed = fed_sections(outsecs, placements);
                    bald_layout_script_order::drop_absorbed(sc, outsecs, &fed, &mut order);
                }
            }
            if !control.section_order.is_empty() {
                user_placement::order::sort(&control.section_order, outsecs, &mut order)?;
            }
            if opts.lld && script.is_none_or(|sc| sc.insert().is_some()) && !section_start.is_empty() {
                bald_layout_builtin_order::address_first(outsecs, &mut order, section_start);
            }
        }
    }
    if !opts.lld && script.is_none() && control.gnu_rosegment && control.script_separate_code(opts.arch) {
        bald_layout_builtin_order::sort_rosegment(outsecs, &mut order);
    }
    let tls_align = outsecs.iter().filter(|s| s.flags & SHF_TLS != 0).map(|s| s.align).max();
    let lld_tls = opts.lld
        && opts.magic == Magic::Normal
        && script.is_none_or(|script| {
            script.insert().is_some()
                || script.commands().iter().all(|command| command.output().is_none_or(|output| output.overwrite_orphan))
        });
    let mut restore_tls_align = None;
    if (!opts.lld || lld_tls)
        && !opts.headerless
        && let Some(align) = tls_align
        && let Some(&first) = order.iter().find(|section| outsecs[**section].flags & SHF_TLS != 0)
    {
        let osec = &mut outsecs[first];
        // LLD keeps the section's own sh_addralign; only its TLS image start
        // must meet the whole block's alignment in a paged code layout.
        restore_tls_align = lld_tls.then_some((first, osec.align));
        osec.align = osec.align.max(if lld_tls { align.min(opts.page_size) } else { align });
    }
    Ok((order, script_anchors, restore_tls_align))
}
fn ordered_layout(
    opts: &SectionOptions<'_>,
    order: &[OutputSectionId],
    outsecs: &mut [OutputSection],
    (base, page, extra_phdrs): (u64, u64, u64),
    relro_enabled: bool,
    dynamic: bool,
) -> Result<user_placement::order::OrderedLayout> {
    let arch = opts.arch;
    user_placement::order::assign(
        &user_placement::order::OrderInputs {
            tokens: &opts.control.section_order,
            order,
            base,
            page,
            separate: opts.control.separate_code(),
            rosegment: opts.rosegment,
            execute_only: opts.execute_only,
            extra_phdrs,
            headers_size: &|phnum| ehdr_size(arch) + phnum * phdr_size(arch),
            relro: &|s| relro_enabled && bald_layout_builtin_segments::in_relro_for(s, opts.now, opts.lld),
            dynamic,
        },
        outsecs,
    )
}
fn ordered_addresses(
    ordered: user_placement::order::OrderedLayout,
    outsecs: &mut [OutputSection],
    order: &[OutputSectionId],
) -> Result<AssignedAddresses> {
    let mut off = ordered.off;
    bald_layout_unloaded::lay_out(outsecs, order, &mut off)?;
    let (relro_addr, relro_size) = ordered.relro.unwrap_or((0, 0));
    let relro_offset = outsecs
        .iter()
        .find(|s| s.flags & SHF_ALLOC != 0 && !s.is_nobits() && s.addr == relro_addr)
        .map_or(0, |s| s.offset.get());
    Ok(AssignedAddresses {
        headers_addr: ordered.headers_addr,
        adjusted_phnum: None,
        unused_phdrs: 0,
        segments: ordered.segments,
        vaddr: ordered.vaddr,
        file_data_end: off,
        block_bases: Default::default(),
        script: PreparedScript::default(),
        script_syms: ordered.symbols,
        script_sym_sections: FxHashMap::default(),
        relro_addr,
        relro_offset,
        relro_size,
    })
}
pub fn prepare<'link>(
    (reuse, diagnostics): (Option<&bald_relink_reuse::Session>, &Diagnostics),
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    bin: Bin<'link>,
    shape: DynShape,
    opts: SectionOptions<'_>,
    (deletions, folded): (&Deletions, &bald_folded_sections::FoldedSections),
) -> Result<Prepared<'link>> {
    let arch = opts.arch;
    let (pie, relro, shared, page_size) = (opts.pie, opts.relro, opts.shared, opts.page_size);
    if opts.lld
        && arch.is_ppc64()
        && opts.script.is_some_and(|s| s.symbols().iter().any(|(name, provide, _)| !provide && *name == b".TOC."))
    {
        anyhow::bail!(".TOC. cannot be redefined by a linker script in ld.lld mode");
    }
    if bald_layout_script_flags::invalid_name_table(opts.script, opts.lld) {
        anyhow::bail!("discarding .shstrtab section is not allowed");
    }
    let pic = pie || shared;
    let default_base = match opts.arch {
        Arch::X86_64 | Arch::Aarch64 | Arch::Aarch64Be if opts.lld && opts.headerless => 0x20_0000,
        Arch::LoongArch64 if opts.lld => 0x1_0000,
        Arch::X86 if opts.lld => BASE_ADDR,
        Arch::X86_64 | Arch::Aarch64 | Arch::Aarch64Be if opts.lld => 0x20_0000,
        Arch::Riscv64 | Arch::Riscv64Be | Arch::Riscv32 | Arch::Riscv32Be => 0x1_0000,
        Arch::X86
        | Arch::Arm
        | Arch::ArmBe
        | Arch::LoongArch64
        | Arch::LoongArch32
        | Arch::Ppc64
        | Arch::Ppc64Be
        | Arch::Ppc64V1
        | Arch::S390x
        | Arch::Sparc64
        | Arch::M68k
        | Arch::Ppc32 => opts.arch.default_image_base(),
        Arch::X86_64 | Arch::Aarch64 | Arch::Sh4 | Arch::Aarch64Be | Arch::Sh4Be => BASE_ADDR,
    };
    let pic_base =
        pic && (opts.lld || opts.magic == Magic::Normal || opts.script.is_some_and(|script| script.insert().is_none()));
    let base: u64 = opts.image_base.unwrap_or(if pic_base { 0 } else { default_base });
    let requested_image_base = base;
    let page = page_size;
    let Bin {
        mut outsecs,
        mut placements,
        placement_candidates,
        merge,
        merge_inputs,
        merge_writes,
        many_merge_frags,
        common_offsets,
        common_sec,
        tls_common_sec,
        link_order_targets,
        mut script_plans,
        script_aux,
        script_data,
        script_fills,
        has_eh_frame: _,
        hosted,
        script_merge,
        metadata,
        stack_exec,
        link_warnings,
    } = bin;
    script::keep_empty_common(
        &mut script_plans,
        common_sec,
        !common_offsets.is_empty() && common_sec.is_some_and(|id| outsecs.secs[id].size == 0),
        opts.script,
    );
    bald_layout_default_queries::materialize(
        &mut outsecs,
        opts.script,
        opts.arch,
        opts.shared,
        opts.headerless,
        opts.magic,
    );
    let OutSecs { secs: mut outsecs, mut by_name, .. } = outsecs;
    let patched = matches!(arch, Arch::X86_64 | Arch::Aarch64 | Arch::Riscv64);
    let reserve = opts.incremental.0 && opts.script.is_none() && patched;
    bald_layout_unloaded::protected_room(reserve, arch, shape.got.size, &mut outsecs);
    if !opts.lld {
        for output in &mut outsecs {
            if output.name.as_ref() == b".text" {
                output.flags &= !bald_elf_types::SHF_WRITE;
            }
        }
    }
    for &(suffix, section) in &resolution.start_stop_renamed {
        if let Some(&id) = by_name.get(section) {
            by_name.entry(suffix.into()).or_insert(id);
        }
    }
    let DynShape {
        mut got,
        iplt,
        abs64_sites,
        auth_data_sites,
        global_flags,
        dyn_info,
        ifunc_sections,
        eh,
        eh_sec,
        eh_hdr_sec,
        got_sec,
        ..
    } = shape;
    bald_layout_script_input_order::own::append_copy_storage(
        opts.lld && by_name.contains_key(b".dynbss".as_slice()),
        &outsecs,
        &mut script_plans,
    );
    bald_layout_script_input_order::own::script_hosts(&mut outsecs, &mut script_plans);
    let (emit_reloc_secs, mut named) = bald_layout_emit_relocs::plan_sections(
        (opts.emit_relocs, opts.lld),
        arch,
        files,
        &placements,
        &mut outsecs,
        (deletions, folded, (eh_sec, &eh)),
        &script_plans,
    )?;
    user_placement::validate(
        opts.control,
        opts.script.is_some_and(|sc| sc.insert().is_none()),
        !opts.section_start.is_empty(),
        opts.magic != Magic::Normal,
    )?;
    if !opts.control.section_align.is_empty() {
        for osec in &mut outsecs {
            if let Some(align) = opts.control.section_align(&osec.name) {
                osec.align = align;
            }
        }
    }
    if script_plans.iter().any(|plan| plan.input_policy & (16 | 64) != 0) {
        let made = bald_layout_bin_script::linker_made(&outsecs);
        bald_layout_script_input_order::order(&mut script_plans, files, &made, &mut outsecs)?;
    }
    if opts.script.is_some()
        && (metadata.build_id.is_some()
            || metadata.package.is_some()
            || metadata.memtag.is_some()
            || metadata.gnu_property.is_some()
            || metadata.riscv_attributes.is_some())
    {
        let made = bald_layout_bin_script::linker_made(&outsecs);
        script::prepare_note_types(opts.script, &script_plans, &mut outsecs, &made, opts.magic == OMagic);
    }
    let input_types = if opts.script.is_some() && !opts.lld {
        bald_layout_script_order::unwind::input_types(
            &script_plans,
            &bald_layout_bin_script::linker_made(&outsecs),
            eh.input_type,
            files,
            &placements,
        )
    } else {
        Vec::new()
    };
    let input_writable = opts
        .script
        .filter(|sc| !opts.lld && sc.commands().iter().any(|c| c.output().is_some_and(|o| o.readonly)))
        .map_or_else(Vec::new, |sc| {
            bald_layout_script_order::inputs::readonly_writable(sc, files, &placements, &outsecs)
        });
    let (mut order, script_anchors, restore_tls_align) =
        order_sections(diagnostics, &mut outsecs, &placements, &merge, &opts, &input_types, &input_writable)?;
    if !opts.lld && opts.magic == Magic::OMagic {
        for output in &mut outsecs {
            if output.name.as_ref() == b".text" {
                output.flags |= SHF_WRITE;
            }
        }
    }
    if opts.lld
        && opts.headerless
        && opts.script.is_none()
        && opts.section_start.iter().any(|(name, _)| name == ".text")
        && let Some(note) = metadata.build_id.as_ref()
        && let Some(text) = order.iter().position(|id| outsecs[*id].name.as_ref() == b".text")
        && let Some(at) = order.iter().position(|id| *id == note.section)
    {
        let section = order.remove(at);
        let text = if at < text { text - 1 } else { text };
        order.insert(text + 1, section);
    }
    let mbind_phdrs = bald_layout_mbind::prepare(
        &mut outsecs,
        !opts.lld
            && opts.magic == bald_args_elf::Magic::Normal
            && opts.script.is_none_or(|script| script.phdrs().is_empty()),
        opts.common_page_size,
    );
    let has_tls = has_tls_sections_in(&outsecs, opts.lld);
    let replacing_script = opts.script.filter(|sc| bald_layout_script_order::owns_addresses(sc, &outsecs));
    let lld_relro = (replacing_script.filter(|_| opts.lld))
        .filter(|sc| relro && !sc.default_precedes && sc.phdrs().is_empty())
        .map(|_| opts.now);
    let relro_enabled = relro
        && match replacing_script {
            Some(sc) if !sc.default_precedes => sc.marks_relro_end() || lld_relro.is_some(),
            _ => dyn_info.is_some() || !opts.headerless,
        };
    let note_groups = bald_layout_segments::note_groups_for(&outsecs, &order, opts.script, opts.section_start);
    let relro_phdr = !opts.headerless
        && relro_enabled
        && (replacing_script.is_some()
            || bald_layout_builtin_segments::has_relro(&outsecs, &order, opts.now, (opts.lld, opts.script, arch)));
    let interp_phdr = bald_layout_script_types::interpreter_section(
        &outsecs,
        &by_name,
        &script_plans,
        dyn_info.as_ref().and_then(|d| d.layout.interp_phdr),
    )
    .filter(|_| !opts.lld || !(opts.headerless || opts.magic == bald_args_elf::Magic::NMagic));
    let phdr = has_phdr_header(interp_phdr.is_some(), opts.lld, opts.magic, opts.headerless);
    let attribute_phdrs = script::attribute_phdrs(&outsecs, arch);
    let fixed_extra_phdrs = mbind_phdrs
        + opts.gnu_stack as u64
        + opts.s390_pgste as u64
        + attribute_phdrs
        + has_tls as u64
        + eh_hdr_sec.is_some() as u64
        + note_groups.len() as u64
        + has_property_header(&outsecs, &order, metadata.gnu_property.is_some()) as u64
        + metadata.sframe.is_some() as u64
        + relro_phdr as u64
        + (arch.is_arm() && bald_arm_exidx::segment(&outsecs).is_some()) as u64
        + dyn_info.as_ref().is_some_and(|d| outsecs[d.layout.dynamic_sec].size > 0) as u64
        + interp_phdr.is_some() as u64
        + phdr as u64;
    let mut extra_phdrs =
        opts.spare_program_headers.checked_add(fixed_extra_phdrs).context("program-header count overflows")?;
    validate_elf_program_header_count(extra_phdrs)?;
    let mut script_objsyms =
        bald_script_object_values::object_symbols(opts.script, resolution, files, &placements, &merge, &script_merge);
    for symbol in script_objsyms.values_mut() {
        if let bald_layout_script_state::ObjSym::Sec { input, val, off, .. } = symbol {
            let relaxed = deletions.remap(*input, *val);
            *off = off.wrapping_sub(*val).wrapping_add(relaxed);
            *val = relaxed;
        }
    }
    if let Some(dynamic) = &dyn_info {
        let readonly_storage = (opts.script.is_some() && dynamic.metadata.copies.iter().any(|copy| copy.readonly))
            .then(|| {
                outsecs
                    .iter()
                    .position(|section| section.name.as_ref() == b".data.rel.ro" && section.backend_metadata.produced())
                    .map(OutputSectionId::from_usize_unchecked)
            })
            .flatten();
        let section = |name: &[u8]| {
            if name == b".data.rel.ro" {
                readonly_storage.or_else(|| by_name.get(name).copied())
            } else {
                by_name.get(name).copied()
            }
        };
        bald_layout_script_imports::add(opts.script, resolution, dynamic, section, &mut script_objsyms);
    }
    let completed = dyn_info
        .as_ref()
        .and_then(|info| with_dso_definitions(opts.early_defined, &info.metadata.script_dso_definitions));
    let early_defined = completed.as_ref().or(opts.early_defined);
    if opts.script.is_some() && (got_sec.is_some() || dyn_info.is_some()) {
        let got_base = if matches!(arch, Arch::X86 | Arch::X86_64) {
            dyn_info
                .as_ref()
                .and_then(|dynamic| dynamic.layout.plt.entries().map(|plt| plt.got).or(dynamic.layout.plt.reserved()))
                .or_else(|| by_name.get(b".got.plt".as_slice()).copied())
                .or(got_sec)
        } else {
            got_sec
        };
        bald_layout_script_state::add_backend_symbols(
            resolution,
            got_base,
            dyn_info.as_ref().map(|dynamic| dynamic.layout.dynamic_sec),
            &mut script_objsyms,
        );
        if let Some(bald_layout_script_state::ObjSym::Output(_, offset)) =
            script_objsyms.get_mut(b"_GLOBAL_OFFSET_TABLE_".as_slice())
        {
            *offset += got.ppc32_base;
        }
    }
    bald_layout_script_state::add_common_symbols(
        opts.script,
        resolution,
        common_sec,
        &common_offsets,
        &mut script_objsyms,
    );
    let (script_plan, script_objsyms) = match replacing_script {
        Some(sc) => {
            let default_snapshot = if sc.default_precedes && sc.regions().is_empty() {
                Some((
                    diagnostics,
                    bald_layout_builtin_reuse::SnapshotOptions {
                        gnu_insert: sc.inserts.iter().any(|insert| !insert.section.is_empty()).then_some(sc),
                        minimum_headers: 0,
                        lld: opts.lld,
                        arch,
                        base,
                        page,
                        extra_phdrs,
                        relro_phdr,
                        control: opts.control,
                        section_start: opts.section_start,
                        magic: opts.magic,
                        rosegment: opts.rosegment,
                        execute_only: opts.execute_only,
                        now: opts.now,
                        headerless: opts.headerless,
                        relro: opts.relro,
                        dynamic: dyn_info.is_some(),
                    },
                ))
            } else {
                None
            };
            let assigned = script::assign_refined(
                script::AssignInputs {
                    check_sections: opts.check_sections,
                    early_defined,
                    reuse,
                    default_snapshot,
                    lld: opts.lld,
                    sections: sc,
                    order: &order,
                    script_dots: script_aux.dots(),
                    object_symbols: script_objsyms,
                    provided_symbols: &bald_layout_script_imports::provided(sc, resolution, early_defined),
                    base: if opts.lld && !sc.default_precedes { opts.image_base.unwrap_or(0) } else { base },
                    page,
                    segments: SegmentRules {
                        separate_code: (opts.control).script_separate_code(arch),
                        lld: LldSegments::when(opts.lld, opts.rosegment, lld_relro)
                            .map(|s| s.with_xosegment(opts.control.xosegment)),
                        paging: Paging::of(opts.magic == NMagic, opts.magic == OMagic),
                    },
                    headerless: opts.headerless,
                    load_headers: bald_layout_script_imports::reads_headers(sc, resolution, &outsecs, early_defined)
                        || interp_phdr.is_some(),
                    relro_phdr,
                },
                &mut outsecs,
                &mut script_plans,
                &script_anchors,
                &mut placements,
                extra_phdrs,
                arch,
                (files, opts.arm_merge_exidx),
            )?;
            for message in &assigned.warnings {
                diagnostics.warn(format_args!("{message}"));
            }
            extra_phdrs = extra_phdrs - attribute_phdrs + script::attribute_phdrs(&outsecs, arch)
                - u64::from(relro_phdr && assigned.plan.relro.is_none());
            let mut plan = assigned.plan;
            let slot = phdr && (opts.lld || interp_phdr.is_none()) && plan.phdrs.is_none();
            let headers = (ehdr_size(arch), plan.headers_size);
            let unmapped = slot && header_segment(&plan.segments, headers.0, headers.1).is_none();
            plan.phnum -= u64::from(unmapped);
            extra_phdrs -= u64::from(unmapped);
            (Some(plan), assigned.object_symbols)
        }
        None => (None, script_objsyms),
    };
    let ordered = if opts.control.section_order.is_empty() {
        None
    } else {
        Some(ordered_layout(&opts, &order, &mut outsecs, (base, page, extra_phdrs), relro_enabled, dyn_info.is_some())?)
    };
    let gnu_insert = opts.script.filter(|script| !opts.lld && !script.default_precedes && script.insert().is_some());
    let (segments, one_segment) = match ordered {
        Some(_) => (Vec::new(), opts.magic != Magic::Normal),
        None => build_load_segments(
            diagnostics,
            &outsecs,
            &order,
            (opts.magic, arch, opts.headerless),
            opts.rosegment,
            page,
            opts.section_start,
            (false, opts.lld, opts.control.xosegment),
            (script_plan.is_some(), gnu_insert, opts.script.is_none_or(|script| script.default_precedes), base),
        ),
    };
    if relro_phdr
        && opts.magic == Magic::Normal
        && gnu_insert.is_some_and(|script| insert_data_prefix(script, &outsecs, &order, &segments, opts.arch))
    {
        extra_phdrs -= 1;
    }
    let headers_apart = script_plan.is_none()
        && ordered.is_none()
        && opts.magic == Magic::Normal
        && !opts.headerless
        && (opts.control).headers_off_code(arch)
        && bald_layout_builtin_segments::headers_apart(
            &segments,
            &outsecs,
            &order,
            (
                opts.section_start,
                opts.control,
                opts.rosegment,
                opts.script.is_none_or(|script| script.default_precedes),
            ),
            base,
            page,
        );
    let phdr_counted = script_plan.is_none();
    let phnum = match (&script_plan, &ordered) {
        (Some(p), _) => p.phnum,
        (None, Some(o)) => o.phnum,
        (None, None) => {
            let loads = if !opts.lld && opts.script.is_none_or(|script| script.default_precedes) {
                bald_layout_segments::mapped_load_count(
                    &segments,
                    &outsecs,
                    &order,
                    opts.magic == Magic::Normal && !opts.headerless && !headers_apart,
                )
            } else {
                segments.len()
            };
            loads as u64 + extra_phdrs + u64::from(headers_apart)
        }
    };
    let spare_program_headers = if let Some(plan) = &script_plan {
        plan.spare_phdrs(extra_phdrs - opts.spare_program_headers)
    } else {
        opts.spare_program_headers + ordered.as_ref().map_or(0, |o| o.unused_phdrs)
    };
    validate_elf_program_header_count(phnum)?;
    let headers_size = match &script_plan {
        Some(p) => p.headers_size,
        None => ehdr_size(arch) + phnum * phdr_size(arch),
    };
    let implicit_execute_only = opts.execute_only && ordered.is_none();
    let AssignedAddresses {
        headers_addr,
        adjusted_phnum,
        unused_phdrs,
        mut segments,
        vaddr,
        file_data_end,
        block_bases,
        mut script,
        mut script_syms,
        script_sym_sections,
        relro_addr,
        relro_offset,
        relro_size,
    } = match ordered {
        Some(ordered) => ordered_addresses(ordered, &mut outsecs, &order)?,
        None => assign_addresses(
            AddressInputs {
                diagnostics,
                rosegment: opts.rosegment,
                execute_only: opts.execute_only,
                reuse,
                script: opts.script,
                early_defined,
                section_start: opts.section_start,
                control: opts.control,
                magic: opts.magic,
                now: opts.now,
                resolution,
                order: &order,
                script_dots: script_aux.dots(),
                script_plans: &script_plans,
                script_objsyms: &script_objsyms,
                base,
                page,
                headers_size,
                headerless: opts.headerless,
                arch,
                separate: match (opts.headerless, opts.control.separate_code) {
                    (_, None)
                        if !opts.lld
                            && !opts.execute_only
                            && opts.script.is_some_and(|s| s.default_precedes)
                            && matches!(arch, Arch::X86_64 | Arch::X86) =>
                    {
                        SeparateCode::Code
                    }
                    (true, None) if matches!(arch, Arch::X86_64 | Arch::X86) => SeparateCode::Code,
                    (true, None) => SeparateCode::Off,
                    _ => opts.control.builtin_separate_code(arch, opts.execute_only),
                },
                headers_apart,
                ld_relro: opts.headerless
                    && !opts.lld
                    && opts.relro
                    && bald_layout_builtin_segments::has_ld_relro(&outsecs, opts.now),
                relro_enabled,
            },
            &mut outsecs,
            &mut placements,
            segments,
            script_plan,
            script_data,
            script_fills,
        )?,
    };
    if let Some((first, alignment)) = restore_tls_align {
        outsecs[first].align = alignment;
    }
    let spare_program_headers = spare_program_headers + unused_phdrs;
    let headers_size = adjusted_phnum.map_or(headers_size, |count| ehdr_size(arch) + count * phdr_size(arch));
    if implicit_execute_only && script.script_phdrs.is_none() {
        bald_layout_segments::execute_only(&mut segments, headers_size);
    }
    let phnum = adjusted_phnum.unwrap_or(phnum);
    validate_elf_program_header_count(phnum)?;
    let slack = opts.incremental.0 && opts.script.is_none();
    let file_data_end = bald_layout_unloaded::add_room(slack, reserve, &mut outsecs, &order, file_data_end);
    bald_layout_script_phdr::refresh_nonallocated(arch, opts.script, &outsecs, &order, script.script_phdrs.as_mut())?;
    let base = headers_addr.unwrap_or(base);
    if !opts.lld && opts.script.is_none() && requested_image_base != base {
        script_syms.insert(b"__executable_start".to_vec(), requested_image_base);
    }
    let unmapped_phdr = script.script_phdrs.is_none()
        && phdr_counted
        && phdr
        && (interp_phdr.is_none() || opts.lld && opts.script.is_some())
        && header_segment(&segments, ehdr_size(arch), headers_size).is_none();
    let (phdr, phnum) = (phdr && !unmapped_phdr, phnum - u64::from(unmapped_phdr));
    if let Some(physical) = opts.control.physical_image_base {
        user_placement::apply_physical_image_base(physical, page, &mut segments, &mut outsecs);
    }
    if opts.script.is_some_and(|script| script.noinhibit_exec) {
        validate_section_addresses(&mut outsecs, &order, false, arch, opts.lld, opts.script)?;
        if opts.check_sections
            && let Err(error) = validate_section_addresses(&mut outsecs, &order, true, arch, opts.lld, opts.script)
        {
            diagnostics.warn(format_args!("{error}"));
        }
    } else {
        validate_section_addresses(&mut outsecs, &order, opts.check_sections, arch, opts.lld, opts.script)?;
    }
    if arch.is_32bit()
        && let Some(sections) = opts.script
    {
        for segment in &mut segments {
            segment.paddr &= u64::from(u32::MAX);
            if !sections.lld {
                segment.vaddr &= u64::from(u32::MAX);
            }
        }
        for header in script.script_phdrs.iter_mut().flatten() {
            header.p_paddr &= u64::from(u32::MAX);
            if !sections.lld {
                header.p_vaddr &= u64::from(u32::MAX);
            }
        }
    }
    if !opts.lld && !opts.headerless && script.script_phdrs.is_none() {
        bald_layout_segments::validate_tls_adjacent_in(&outsecs, &order, opts.script.is_some(), opts.script)?;
    }
    if opts.lld
        && opts.script.is_none_or(|script| script.insert().is_some())
        && let Err(error) = bald_elf_section_contracts::validate_image_base(&outsecs, &order, requested_image_base)
    {
        bald_elf_error_policy::report(opts.noinhibit_exec.then_some(diagnostics), true, error)?;
    }
    let got_addr = got_sec
        .map(|section| {
            let prefix =
                block_bases.linker_contents.iter().find(|(id, _, _)| *id == section).map_or(0, |(_, start, _)| *start);
            outsecs[section].addr + prefix
        })
        .unwrap_or(0);
    if let Some(plan) =
        dyn_info.as_ref().and_then(|info| info.layout.tlsdesc.as_deref()).filter(|plan| plan.lazy.is_some())
    {
        bald_tlsdesc::rebase(std::sync::Arc::make_mut(&mut got), plan, &outsecs, got_addr);
    }
    let got_base = if matches!(arch, Arch::X86 | Arch::X86_64) || arch.is_sh4() {
        dyn_info
            .as_ref()
            .and_then(|d| d.layout.plt.entries().map(|plt| plt.got).or(d.layout.plt.reserved()))
            .or_else(|| by_name.get(b".got.plt".as_slice()).copied())
            .map(|section| outsecs[section].addr)
            .unwrap_or(got_addr)
    } else {
        got_addr + got.ppc32_base
    };
    let iplt_addr =
        ifunc_sections.map(|sections| outsecs[sections.iplt].addr | u64::from(metadata.arm_thumb(arch))).unwrap_or(0);
    let igot_addr = ifunc_sections.map(|sections| outsecs[sections.igot].addr).unwrap_or(0);
    let rela_iplt_bounds = ifunc_sections
        .and_then(|sections| sections.rela_iplt)
        .map(|section| {
            let s = &outsecs[section];
            (s.addr, s.addr + s.size)
        })
        .unwrap_or((0, 0));
    let (tls, tp_addr) = bald_layout_segments::tls_layout_in(&outsecs, arch, page, opts.lld);
    let mut tls = tls.filter(|_| has_tls);
    if opts.lld
        && opts.script.is_some()
        && let Some(tls) = &mut tls
        && let Some(&last) = order.iter().rfind(|&&section| outsecs[section].flags & SHF_TLS != 0)
    {
        tls.filesz =
            bald_layout_segments::tls_file_size(&outsecs, &order, last, tls.vaddr, tls.vaddr + tls.memsz, tls.offset);
    }
    let note_runs: Vec<_> =
        (note_groups.iter()).map(|&(first, last, align)| (order[first], order[last], align)).collect();
    if let Some(dynamic) = dyn_info.as_ref().filter(|d| !d.metadata.copies.is_empty()) {
        for name in [b".bss".as_slice(), b".data.rel.ro".as_slice()] {
            if let Some(&id) = by_name.get(name)
                && outsecs[id].size == 0
                && dynamic.metadata.copies.iter().any(|copy| copy.readonly == (name == b".data.rel.ro"))
            {
                named.resize(outsecs.len(), false);
                named[id.index()] = true;
            }
        }
    }
    bald_layout_segments::drop_empty_sections(
        &outsecs,
        &mut order,
        opts.script,
        &named,
        opts.lld,
        |name| resolution.active_provide(name),
        || {
            (
                fed_sections(&outsecs, &placements),
                script::kept_backend_inputs(&outsecs, arch, opts.script, &script_plans),
            )
        },
    );
    let position = |id| order.iter().position(|&o| o == id);
    if arch.is_arm() {
        script.arm_exidx_spans = bald_arm_exidx::spans(files, &placements, &script_plans);
    }
    let note_groups: Vec<_> = (note_runs.into_iter())
        .filter_map(|(first, last, align)| Some((position(first)?, position(last)?, align)))
        .collect();
    Ok(Prepared {
        layout: PreparedLayout {
            sections: PreparedSections {
                common_sec,
                outsecs,
                placements,
                placement_candidates,
                merge,
                merge_inputs,
                merge_writes,
                many_merge_frags,
                link_order_targets,
                link_warnings,
                order,
                linker_contents: hosted
                    .iter()
                    .filter(|inputs| inputs.contents != 0)
                    .map(|inputs| (inputs.section, 0, inputs.contents))
                    .chain(block_bases.linker_contents.iter().copied())
                    .collect(),
            },
            metadata,
            synthetic: PreparedSynthetic {
                got,
                iplt,
                abs64_sites,
                auth_data_sites,
                global_flags,
                dyn_info,
                ifunc_sections,
                eh: EhFrames { base: block_bases.eh_frame, ..eh },
                eh_sec,
                eh_hdr_sec,
                interp_phdr,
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
                phdr,
                phnum,
                spare_program_headers,
                segments,
                file_data_end,
                relro_addr,
                relro_offset,
                // Headerless output plans no PT_GNU_RELRO, so it emits none.
                relro_size: if relro_phdr { relro_size } else { 0 },
                stack_exec,
                filler: opts.control.filler,
                incremental: opts.incremental,
            },
            script,
        },
        symbols: PreparedSymbols {
            by_name,
            common_offsets,
            common_sec,
            tls_common_sec,
            block_bases,
            vaddr,
            script_syms,
            script_sym_sections,
            rela_iplt_bounds,
        },
        emit_reloc_secs,
    })
}
