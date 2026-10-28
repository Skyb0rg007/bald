//! Output-section ordering, segment construction, and address placement.
use anyhow::{Context, Result};
use bald_address_domains::FileOffset;
use bald_args_diagnostics::Diagnostics;
use bald_args_elf::Magic::{NMagic, OMagic};
use bald_args_elf::{Magic, OrphanHandling};
use bald_arithmetic::align_up_pow2 as align_up;
use bald_elf_types::{Arch, SHF_ALLOC, SHF_TLS};
use bald_input_types::FileRef;
use bald_layout_assign_state::{
    Prepared, PreparedImage, PreparedLayout, PreparedScript, PreparedSections, PreparedSymbols,
    PreparedSynthetic,
};
use bald_layout_bin_types::Bin;
use bald_layout_builtin_segments::BuiltinLayout;
use bald_layout_control::{LayoutControl, SeparateCode};
use bald_layout_dyn::DynShape;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::{
    BASE_ADDR, Deletions, LldSegments, Paging, Placement, Segment, SegmentRules, ehdr_size,
    header_segment, phdr_size,
};
use bald_layout_script_order::rank::section_rank;
use bald_layout_script_order::{
    Plan, anchors, fed_sections, insert_order, order_keys, report_orphans,
};
use bald_layout_script_output::data_writes;
use bald_layout_script_pass as script;
use bald_layout_script_state::{ObjSym, ScriptLayoutInputs, ScriptSymbols};
use bald_layout_script_types::{EhFrames, OutSecs, ScriptDataSite, ScriptDot, ScriptWrite};
use bald_layout_segments::{
    build_load_segments, has_phdr_header, validate_elf_program_header_count,
    validate_section_addresses, validate_tls_adjacent,
};
use bald_layout_user_placement as user_placement;
use bald_resolve_types::Resolution;
use bald_script_early::with_dso_definitions;
use bald_script_expr::eval::SymbolSection;
use bald_script_sections::Sections;
use rustc_hash::FxHashMap;
#[derive(Clone, Copy)]
pub struct SectionOptions<'a> {
    pub no_cross_refs: bool,
    pub early_defined: Option<&'a Vec<bald_script_early::Defined>>,
    pub arch: Arch,
    pub lld: bool,
    pub pie: bool,
    pub relro: bool,
    pub shared: bool,
    pub page_size: u64,
    pub image_base: Option<u64>,
    pub emit_relocs: bool,
    pub script: Option<&'a Sections>,
    pub orphan_handling: OrphanHandling,
    pub magic: Magic,
    pub rosegment: bool,
    pub section_start: &'a [(String, u64)],
    pub execute_only: bool,
    pub spare_program_headers: u64,
    pub gnu_stack: bool,
    pub headerless: bool,
    pub now: bool,
    pub check_sections: bool,
    pub control: &'a LayoutControl,
    /// `--incremental`: executable `.text` sections sit in growth slots.
    pub incremental: bool,
}
fn order_sections(
    diagnostics: &Diagnostics,
    outsecs: &mut [OutputSection],
    placements: &[&mut [Placement]],
    opts: &SectionOptions<'_>,
    input_types: &[(OutputSectionId, u32)],
) -> Result<(Vec<OutputSectionId>, Vec<i64>)> {
    let SectionOptions {
        script,
        orphan_handling,
        control,
        section_start,
        ..
    } = *opts;
    let text_start = script.is_none() && section_start.iter().any(|(name, _)| name == ".text");
    for osec in &mut *outsecs {
        osec.rank = user_placement::large_data_rank(control, &osec.name, text_start)
            .unwrap_or_else(|| section_rank(&osec.name, osec.flags, osec.sh_type));
        // Hand-placed orphans come last so they split no ordinary segment.
        if script.is_none()
            && osec.flags & SHF_ALLOC != 0
            && bald_layout_builtin_segments::orphan_placement(&osec.name, section_start)
        {
            osec.rank = 99;
        }
    }
    let mut order: Vec<OutputSectionId> = (0..outsecs.len())
        .map(OutputSectionId::from_usize_unchecked)
        .collect();
    let mut script_anchors = Vec::new();
    match script {
        Some(sc) if sc.insert().is_none() => {
            let fed = fed_sections(outsecs, placements);
            report_orphans(diagnostics, sc, outsecs, &fed, orphan_handling)?;
            let keys = order_keys(sc, outsecs, &fed, opts.lld, input_types);
            script_anchors = anchors(&keys);
            order.sort_by_key(|section| keys[section.index()]);
            bald_layout_script_order::drop_absorbed(sc, outsecs, &fed, &mut order);
        }
        // INSERT moves script sections after ordinary ranking.
        script => {
            order.sort_by_key(|id| {
                bald_layout_builtin_order::key_for(&outsecs[*id], opts.lld, opts.arch.e_machine())
            });
            if !opts.lld {
                bald_layout_gnu_notes::place(outsecs, &mut order, opts.shared);
            }
            if let Some(sc) = script {
                insert_order(sc, opts.arch, outsecs, &mut order)?;
            }
            if !control.section_order.is_empty() {
                user_placement::order::sort(&control.section_order, outsecs, &mut order)?;
            }
        }
    }
    let tls_align = outsecs
        .iter()
        .filter(|s| s.flags & SHF_TLS != 0)
        .map(|s| s.align)
        .max();
    if let Some(align) = tls_align
        && let Some(&first) = order
            .iter()
            .find(|section| outsecs[**section].flags & SHF_TLS != 0)
    {
        let osec = &mut outsecs[first];
        osec.align = osec.align.max(align);
    }
    Ok((order, script_anchors))
}
struct AddressInputs<'a, 'opts, 'link> {
    reuse: Option<&'a bald_relink_reuse::Session>,
    script: Option<&'opts Sections>,
    early_defined: Option<&'opts Vec<bald_script_early::Defined>>,
    section_start: &'opts [(String, u64)],
    control: &'opts LayoutControl,
    magic: Magic,
    now: bool,
    resolution: &'a Resolution<'link>,
    order: &'a [OutputSectionId],
    script_dots: &'a [ScriptDot],
    script_plans: &'a [bald_layout_script_types::ScriptSecPlan],
    script_objsyms: &'a FxHashMap<Vec<u8>, ObjSym>,
    base: u64,
    page: u64,
    headers_size: u64,
    headerless: bool,
    arch: Arch,
    separate: SeparateCode,
    headers_apart: bool,
    ld_relro: bool,
    relro_enabled: bool,
}
struct AssignedAddresses {
    /// Where the headers ended up, when not at the base asked for.
    headers_addr: Option<u64>,
    segments: Vec<Segment>,
    vaddr: u64,
    file_data_end: u64,
    block_bases: bald_layout_script_types::BlockBases,
    script: PreparedScript,
    script_syms: FxHashMap<Vec<u8>, u64>,
    script_sym_sections: FxHashMap<Vec<u8>, SymbolSection>,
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
        reuse,
        script,
        early_defined,
        section_start,
        control,
        magic,
        now,
        resolution,
        order,
        script_dots,
        script_plans,
        script_objsyms,
        base,
        page,
        headers_size,
        headerless,
        arch,
        separate,
        headers_apart,
        ld_relro,
        relro_enabled,
    } = inputs;
    let big_endian = arch.big_endian();
    let (inputs_base, mut base) = (base, base);
    let (mut vaddr, mut off) = if headerless {
        (base, align_up(headers_size, page))
    } else {
        (
            base.checked_add(headers_size).ok_or_else(|| {
                bald_error::invalid_invocation(
                    "image base plus ELF headers overflows the address space",
                )
            })?,
            headers_size,
        )
    };
    let mut relro_start = None;
    let mut relro_end = 0;
    let mut prepared_script = PreparedScript::default();
    let mut script_relro = None;
    let mut block_bases = Default::default();
    let mut replay_objects = None;
    let mut empty = bald_layout_script_state::EmptySections::default();
    let (script_syms, script_sym_sections) = if let Some(plan) = script_plan {
        empty = plan.replayed.empty;
        segments = plan.segments;
        let headers = |s: &&Segment| s.offset == 0 && s.filesz >= headers_size;
        base = (segments.iter().find(headers).filter(|_| !headerless)).map_or(base, |s| s.vaddr);
        off = plan.file_off;
        vaddr = plan.image_end;
        prepared_script.script_phdrs = plan.phdrs;
        prepared_script.script_regions = plan.regions;
        prepared_script.assertion_failure = plan.assertion_failure;
        script_relro = plan.relro;
        script_data = plan.replayed.data;
        script_fills = plan.replayed.fills;
        block_bases = plan.replayed.bases;
        (plan.symbols, plan.symbol_sections)
    } else {
        bald_layout_builtin_reuse::layout(
            BuiltinLayout {
                outsecs,
                order,
                segments: &mut segments,
                section_start,
                control,
                magic,
                now,
                base: &mut base,
                page,
                relro_enabled,
                headerless,
                separate,
                headers_apart,
                ld_relro,
                vaddr: &mut vaddr,
                off: &mut off,
                relro_start: &mut relro_start,
                relro_end: &mut relro_end,
            },
            reuse,
        )?;
        match script {
            Some(sc) => {
                let settled = script::symbols(
                    arch,
                    ScriptLayoutInputs {
                        sections: sc,
                        early_defined,
                        order,
                        script_dots,
                        object_symbols: script_objsyms,
                        provided_symbols: &bald_layout_script_imports::provided(sc, resolution),
                        base,
                        page,
                        segments: SegmentRules::gnu(control.script_separate_code(arch)),
                        headerless,
                        load_headers: false,
                        always_made: &[],
                    },
                    outsecs,
                    placements,
                    headers_size,
                    script_plans,
                    reuse,
                )?;
                let replayed = settled.replayed;
                empty = replayed.empty;
                replay_objects = settled.objects;
                script_data.retain(|site| !settled.replayed_sections.contains(&site.section));
                script_fills.retain(|fill| !settled.replayed_sections.contains(&fill.out_sec));
                script_data.extend(replayed.data);
                script_fills.extend(replayed.fills);
                block_bases.commons = replayed.bases.commons;
                block_bases.merged.extend(replayed.bases.merged);
                settled.symbols
            }
            None => Default::default(),
        }
    };
    if let Some(sc) = script {
        let data = script_fills.len();
        script_fills.extend(data_writes(
            sc,
            outsecs,
            ScriptSymbols {
                values: &script_syms,
                sections: &script_sym_sections,
            },
            replay_objects.as_ref().unwrap_or(script_objsyms),
            &script_data,
            (page, if headerless { 0 } else { headers_size }, &empty),
        )?);
        for write in script_fills[data..].iter_mut().filter(|_| big_endian) {
            write.pattern.reverse();
        }
    }
    let (relro_addr, relro_size) = match (script_relro, relro_start) {
        (Some(region), _) if relro_enabled => region,
        (Some(_), _) => (0, 0),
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
        .unwrap_or(FileOffset::new(relro_addr.saturating_sub(base)));
    bald_layout_unloaded::lay_out(outsecs, order, &mut off);
    if script_plans
        .first()
        .is_some_and(|plan| plan.metadata_input_available())
    {
        bald_layout_bin_names::refresh_metadata_offsets(script_plans, outsecs);
    }
    Ok(AssignedAddresses {
        headers_addr: (base != inputs_base).then_some(base),
        segments,
        vaddr,
        file_data_end: off,
        block_bases,
        script: PreparedScript {
            script_writes: script_fills,
            ..prepared_script
        },
        script_syms,
        script_sym_sections,
        relro_addr,
        relro_offset: relro_offset.get(),
        relro_size,
    })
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
            relro: &|s| {
                relro_enabled && bald_layout_builtin_segments::in_relro_for(s, opts.now, opts.lld)
            },
            dynamic,
        },
        outsecs,
    )
}
fn ordered_addresses(
    ordered: user_placement::order::OrderedLayout,
    outsecs: &mut [OutputSection],
    order: &[OutputSectionId],
) -> AssignedAddresses {
    let mut off = ordered.off;
    bald_layout_unloaded::lay_out(outsecs, order, &mut off);
    let (relro_addr, relro_size) = ordered.relro.unwrap_or((0, 0));
    let relro_offset = outsecs
        .iter()
        .find(|s| s.flags & SHF_ALLOC != 0 && !s.is_nobits() && s.addr == relro_addr)
        .map_or(0, |s| s.offset.get());
    AssignedAddresses {
        headers_addr: ordered.headers_addr,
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
    }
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
        && opts.script.is_some_and(|s| {
            s.symbols()
                .iter()
                .any(|(name, provide, _)| !provide && *name == b".TOC.")
        })
    {
        anyhow::bail!(".TOC. cannot be redefined by a linker script in ld.lld mode");
    }
    let pic = pie || shared;
    let default_base = match opts.arch {
        Arch::X86 if opts.lld => BASE_ADDR,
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
    let base: u64 = opts
        .image_base
        .unwrap_or(if pic { 0 } else { default_base });
    let page = page_size;
    let Bin {
        outsecs,
        mut placements,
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
        script_merge: _,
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
    let OutSecs {
        secs: mut outsecs,
        mut by_name,
        by_command: _,
    } = outsecs;
    // `--start-stop` markers spelled differently from their section find it under their own suffix too.
    for &(suffix, section) in &resolution.start_stop_renamed {
        if let Some(&id) = by_name.get(section) {
            by_name.entry(suffix.into()).or_insert(id);
        }
    }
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
    let (emit_reloc_secs, named) = bald_layout_emit_relocs::plan_sections(
        opts.emit_relocs,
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
    // `--section-align` replaces the alignment the inputs gave the section, lower as well as higher, as Mold does: the user is asking for it.
    if !opts.control.section_align.is_empty() {
        for osec in &mut outsecs {
            if let Some(align) = opts.control.section_align(&osec.name) {
                osec.align = align;
            }
        }
    }
    if script_plans
        .iter()
        .any(|plan| plan.input_policy & (16 | 64) != 0)
    {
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
        script::prepare_note_types(opts.script, &script_plans, &mut outsecs, &made);
    }
    let input_types = if opts.script.is_some()
        && !opts.lld
        && let Some(frag) = eh.frags.first()
    {
        let input = frag.section;
        bald_layout_script_order::unwind::input_types(
            &script_plans,
            &bald_layout_bin_script::linker_made(&outsecs),
            files[input.file().index()].sections[input.section().index()].sh_type,
        )
    } else {
        Vec::new()
    };
    let (mut order, script_anchors) =
        order_sections(diagnostics, &mut outsecs, &placements, &opts, &input_types)?;
    let has_tls = outsecs
        .iter()
        .any(|s| s.flags & SHF_TLS != 0 && (s.size != 0 || s.inputs.any()));
    let replacing_script = opts
        .script
        .filter(|sc| bald_layout_script_order::owns_addresses(sc, &outsecs));
    // lld takes a script's RELRO region from its RELRO sections.
    let lld_relro = (replacing_script.filter(|_| opts.lld))
        .filter(|sc| relro && !sc.default_precedes && sc.phdrs().is_empty())
        .map(|_| opts.now);
    let relro_enabled = relro
        && match replacing_script {
            Some(sc) if !sc.default_precedes => sc.marks_relro_end() || lld_relro.is_some(),
            _ => dyn_info.is_some() || !opts.headerless,
        };
    let note_groups =
        bald_layout_segments::note_groups_for(&outsecs, &order, opts.script.filter(|_| opts.lld));
    let relro_phdr = relro_enabled
        && (replacing_script.is_some()
            || order.iter().any(|&id| {
                let section = &outsecs[id];
                section.flags & SHF_ALLOC != 0
                    && section.size > 0
                    && bald_layout_builtin_segments::in_relro_for(section, opts.now, opts.lld)
            }));
    let interp_phdr = bald_layout_script_types::interpreter_section(
        &outsecs,
        &by_name,
        &script_plans,
        dyn_info.as_ref().and_then(|d| d.layout.interp_phdr),
    );
    let phdr = has_phdr_header(interp_phdr.is_some(), opts.lld, opts.magic, opts.headerless);
    let attribute_phdrs = script::attribute_phdrs(&outsecs, arch);
    let fixed_extra_phdrs = opts.gnu_stack as u64
        + attribute_phdrs
        + has_tls as u64
        + eh_hdr_sec.is_some() as u64
        + note_groups.len() as u64
        // ld writes PT_GNU_PROPERTY only for a section of that name.
        + metadata.gnu_property.as_ref().is_some_and(|_| order.iter().any(|id| outsecs[*id].name.as_ref() == b".note.gnu.property" && outsecs[*id].flags & SHF_ALLOC != 0)) as u64
        + metadata.sframe.is_some() as u64
        + relro_phdr as u64
        + (arch.is_arm() && bald_arm_exidx::segment(&outsecs).is_some()) as u64
        + dyn_info.as_ref().is_some_and(|d| outsecs[d.layout.dynamic_sec].size > 0) as u64 + interp_phdr.is_some() as u64 + phdr as u64;
    let mut extra_phdrs = opts
        .spare_program_headers
        .checked_add(fixed_extra_phdrs)
        .context("program-header count overflows")?;
    validate_elf_program_header_count(extra_phdrs)?;
    let mut script_objsyms =
        bald_layout_script_state::object_symbols(opts.script, resolution, files, &placements);
    if let Some(dynamic) = &dyn_info {
        let section = |name: &[u8]| by_name.get(name).copied();
        bald_layout_script_imports::add(
            opts.script,
            resolution,
            dynamic,
            section,
            &mut script_objsyms,
        );
    }
    let completed = dyn_info.as_ref().and_then(|info| {
        with_dso_definitions(opts.early_defined, &info.metadata.script_dso_definitions)
    });
    let early_defined = completed.as_ref().or(opts.early_defined);
    if opts.script.is_some() && (got_sec.is_some() || dyn_info.is_some()) {
        let got_base = if matches!(arch, Arch::X86 | Arch::X86_64) {
            dyn_info
                .as_ref()
                .and_then(|dynamic| {
                    dynamic
                        .layout
                        .plt
                        .entries()
                        .map(|plt| plt.got)
                        .or(dynamic.layout.plt.reserved())
                })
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
            let default_relro = if sc.default_precedes && sc.regions().is_empty() {
                bald_layout_builtin_reuse::positional_snapshot(
                    diagnostics,
                    &mut outsecs,
                    &order,
                    bald_layout_builtin_reuse::SnapshotOptions {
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
                )?
                .relro
            } else {
                None
            };
            let assigned = script::assign(
                script::AssignInputs {
                    early_defined,
                    reuse,
                    default_relro,
                    lld: opts.lld,
                    sections: sc,
                    order: &order,
                    script_dots: script_aux.dots(),
                    object_symbols: script_objsyms,
                    provided_symbols: &bald_layout_script_imports::provided(sc, resolution),
                    base: if opts.lld && !sc.default_precedes {
                        opts.image_base.unwrap_or(0)
                    } else {
                        base
                    },
                    page,
                    segments: SegmentRules {
                        separate_code: (opts.control).script_separate_code(arch),
                        lld: LldSegments::when(opts.lld, opts.rosegment, lld_relro),
                        paging: Paging::of(opts.magic == NMagic, opts.magic == OMagic),
                    },
                    headerless: opts.headerless,
                    load_headers: sc.reads_headers_size() || interp_phdr.is_some(),
                    relro_phdr,
                },
                &mut outsecs,
                &script_plans,
                &script_anchors,
                &mut placements,
                extra_phdrs,
                arch,
            )?;
            for message in &assigned.warnings {
                diagnostics.warn(format_args!("{message}"));
            }
            extra_phdrs = extra_phdrs - attribute_phdrs + script::attribute_phdrs(&outsecs, arch)
                - u64::from(relro_phdr && assigned.plan.relro.is_none());
            // GNU ld and lld give headers the script left out of every LOAD
            // no PT_PHDR, nor a slot for one (an interpreter needs them).
            let mut plan = assigned.plan;
            let slot = phdr && interp_phdr.is_none() && plan.phdrs.is_none();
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
        Some(ordered_layout(
            &opts,
            &order,
            &mut outsecs,
            (base, page, extra_phdrs),
            relro_enabled,
            dyn_info.is_some(),
        )?)
    };
    let (segments, one_segment) = match ordered {
        Some(_) => (Vec::new(), false),
        None => build_load_segments(
            diagnostics,
            &outsecs,
            &order,
            opts.magic,
            opts.rosegment,
            opts.section_start,
            opts.execute_only,
            script_plan.is_some(),
        ),
    };
    // GNU ld's `-z separate-code` (on for x86) keeps the headers off code,
    // as lld's read-only segment does.
    let headers_apart = script_plan.is_none()
        && ordered.is_none()
        && opts.magic == Magic::Normal
        && !opts.headerless
        && (opts.control).headers_off_code(arch)
        && bald_layout_builtin_segments::headers_apart(
            &segments,
            &outsecs,
            &order,
            (opts.section_start, opts.control, opts.rosegment),
            base,
            page,
        );
    let phdr_counted = script_plan.is_none();
    let phnum = match (&script_plan, &ordered) {
        (Some(p), _) => p.phnum,
        (None, Some(o)) => o.phnum,
        (None, None) => segments.len() as u64 + extra_phdrs + u64::from(headers_apart),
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
    let AssignedAddresses {
        headers_addr,
        mut segments,
        vaddr,
        file_data_end,
        block_bases,
        script,
        script_syms,
        script_sym_sections,
        relro_addr,
        relro_offset,
        relro_size,
    } = match ordered {
        Some(ordered) => ordered_addresses(ordered, &mut outsecs, &order),
        None => assign_addresses(
            AddressInputs {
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
                // A raw image follows GNU ld's default script: code apart
                // on x86, nothing apart elsewhere.
                separate: match (opts.headerless, opts.control.separate_code) {
                    (true, None) if matches!(arch, Arch::X86_64 | Arch::X86) => SeparateCode::Code,
                    (true, None) => SeparateCode::Off,
                    _ => opts.control.builtin_separate_code(arch, opts.execute_only),
                },
                headers_apart,
                // ld keeps RELRO when its RELRO statements match anything,
                // and the ONLY_IF_RW `.eh_frame` one matches every unwind
                // table, even one placed read-only.
                ld_relro: opts.headerless
                    && opts.relro
                    && outsecs.iter().any(|section| {
                        section.flags & SHF_ALLOC != 0
                            && section.size > 0
                            && (bald_layout_builtin_segments::is_ld_relro(
                                &section.name,
                                section.flags,
                                opts.now,
                            ) || matches!(
                                &section.name[..],
                                b".eh_frame" | b".gcc_except_table" | b".exception_ranges"
                            ))
                    }),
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
    let slack = opts.incremental && opts.script.is_none();
    let file_data_end = bald_layout_unloaded::add_room(slack, &mut outsecs, &order, file_data_end);
    let base = headers_addr.unwrap_or(base);
    let unmapped_phdr = phdr_counted
        && phdr
        && interp_phdr.is_none()
        && header_segment(&segments, ehdr_size(arch), headers_size).is_none();
    let (phdr, phnum) = (phdr && !unmapped_phdr, phnum - u64::from(unmapped_phdr));
    if let Some(physical) = opts.control.physical_image_base {
        user_placement::apply_physical_image_base(physical, page, &mut segments, &mut outsecs);
    }
    validate_section_addresses(&mut outsecs, &order, opts.check_sections, arch, opts.script)?;
    validate_tls_adjacent(&outsecs, &order)?;
    let got_addr = got_sec.map(|section| outsecs[section].addr).unwrap_or(0);
    let got_base = if matches!(arch, Arch::X86 | Arch::X86_64) {
        dyn_info
            .as_ref()
            .and_then(|d| {
                d.layout
                    .plt
                    .entries()
                    .map(|plt| plt.got)
                    .or(d.layout.plt.reserved())
            })
            .or_else(|| by_name.get(b".got.plt".as_slice()).copied())
            .map(|section| outsecs[section].addr)
            .unwrap_or(got_addr)
    } else {
        got_addr
    };
    let iplt_addr = ifunc_sections
        .map(|sections| outsecs[sections.iplt].addr)
        .unwrap_or(0);
    let igot_addr = ifunc_sections
        .map(|sections| outsecs[sections.igot].addr)
        .unwrap_or(0);
    let rela_iplt_bounds = ifunc_sections
        .and_then(|sections| sections.rela_iplt)
        .map(|section| {
            let s = &outsecs[section];
            (s.addr, s.addr + s.size)
        })
        .unwrap_or((0, 0));
    let (tls, tp_addr) = bald_layout_segments::tls_layout_in(&outsecs, arch, page, opts.lld);
    let tls = tls.filter(|_| has_tls);
    let note_runs: Vec<_> = (note_groups.iter())
        .map(|&(first, last, align)| (order[first], order[last], align))
        .collect();
    bald_layout_segments::drop_empty_sections(
        &outsecs,
        &mut order,
        opts.script,
        &named,
        opts.lld,
        || {
            (
                fed_sections(&outsecs, &placements),
                script::kept_backend_inputs(&outsecs, arch, opts.script, &script_plans),
            )
        },
    );
    let position = |id| order.iter().position(|&o| o == id);
    let note_groups: Vec<_> = (note_runs.into_iter())
        .filter_map(|(first, last, align)| Some((position(first)?, position(last)?, align)))
        .collect();
    Ok(Prepared {
        layout: PreparedLayout {
            sections: PreparedSections {
                common_sec,
                outsecs,
                placements,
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
                global_flags,
                dyn_info,
                ifunc_sections,
                eh: EhFrames {
                    base: block_bases.eh_frame,
                    ..eh
                },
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
                relro_size,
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
