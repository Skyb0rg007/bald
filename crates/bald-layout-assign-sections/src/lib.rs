//! Output-section ordering, segment construction, and address placement.
use anyhow::{Context, Result};
use bald_args_diagnostics::Diagnostics;
use bald_args_elf::{Magic, OrphanHandling};
use bald_arithmetic::align_up_pow2 as align_up;
use bald_elf_types::{Arch, SHF_ALLOC, SHF_TLS};
use bald_input_types::FileRef;
use bald_layout_assign_state::{
    Prepared, PreparedImage, PreparedLayout, PreparedScript, PreparedSections, PreparedSymbols,
    PreparedSynthetic,
};
use bald_layout_bin_types::Bin;
use bald_layout_builtin_segments::{BuiltinLayout, in_relro, is_relro};
use bald_layout_control::{LayoutControl, SeparateCode};
use bald_layout_dyn::DynShape;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::{BASE_ADDR, Deletions, Placement, Segment, ehdr_size, phdr_size};
use bald_layout_script_order::rank::section_rank;
use bald_layout_script_order::{Plan, anchors, fed_sections, insert_order, order_keys, orphans};
use bald_layout_script_output::data_writes;
use bald_layout_script_pass as script;
use bald_layout_script_state::{ObjSym, ScriptLayoutInputs, ScriptSymbols};
use bald_layout_script_types::{EhFrames, OutSecs, ScriptDataSite, ScriptDot, ScriptWrite};
use bald_layout_segments::{
    build_load_segments, note_groups, tls_layout, validate_elf_program_header_count,
    validate_section_addresses, validate_tls_adjacent,
};
use bald_layout_user_placement as user_placement;
use bald_resolve_types::{Definition, Resolution};
use bald_script_expr::eval::SymbolSection;
use bald_script_sections::Sections;
use rustc_hash::{FxHashMap, FxHashSet};
/// Section address policy.
#[derive(Clone, Copy)]
pub struct SectionOptions<'a> {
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
    /// No headers in the loaded image (a raw output format).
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
    for osec in &mut *outsecs {
        osec.rank = user_placement::large_data_rank(control, &osec.name)
            .unwrap_or_else(|| section_rank(&osec.name, osec.flags, osec.sh_type));
        // An orphan placed by hand is laid out apart from the rest, which
        // goes on as if it were not there: last, so it splits no segment.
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
        // Script order, with the sections it never named slotted in by their
        // ordinary rank (see `script::order_keys`).
        Some(sc) if sc.insert().is_none() => {
            let fed = fed_sections(outsecs, placements);
            report_orphans(diagnostics, sc, outsecs, &fed, orphan_handling)?;
            let keys = order_keys(sc, outsecs, &fed, opts.lld, input_types);
            script_anchors = anchors(&keys);
            order.sort_by_key(|section| keys[section.index()]);
            bald_layout_script_order::drop_absorbed(sc, outsecs, &fed, &mut order);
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
            if !control.section_order.is_empty() {
                user_placement::order::sort(&control.section_order, outsecs, &mut order)?;
            }
        }
    }
    // The TLS template image must start aligned to the whole segment's alignment (e.g.
    // .tbss may be more aligned than .tdata), or TP-relative offsets computed from
    // align_up(vaddr + memsz, align) would be wrong at runtime.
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
    diagnostics: &Diagnostics,
    sc: &Sections,
    outsecs: &[OutputSection],
    fed: &[bool],
    orphan_handling: OrphanHandling,
) -> Result<()> {
    if matches!(
        orphan_handling,
        OrphanHandling::Place | OrphanHandling::Discard
    ) {
        return Ok(());
    }
    let orphans = orphans(sc, outsecs, fed);
    let fatal = orphan_handling == OrphanHandling::Error;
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
struct AddressInputs<'a, 'opts, 'link> {
    reuse: Option<&'a bald_relink_reuse::Session>,
    script: Option<&'opts Sections>,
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
    // A raw image loads no headers: its first section starts at the base,
    // the file (only a staging copy) a page in to keep offsets congruent.
    let (mut vaddr, mut off) = if headerless {
        (base, align_up(headers_size, page))
    } else {
        (base + headers_size, headers_size)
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
                        order,
                        script_dots,
                        object_symbols: script_objsyms,
                        provided_symbols: &provided_syms(sc, resolution),
                        base,
                        page,
                        separate_code: false,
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
            (page, headers_size, &empty),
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
        .unwrap_or(relro_addr.saturating_sub(base));
    layout_non_allocated_sections(outsecs, order, &mut off);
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
        relro_offset,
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
            relro: &|s| relro_enabled && is_relro(&s.name, s.flags, opts.now),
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
    layout_non_allocated_sections(outsecs, order, &mut off);
    let (relro_addr, relro_size) = ordered.relro.unwrap_or((0, 0));
    let relro_offset = outsecs
        .iter()
        .find(|s| s.flags & SHF_ALLOC != 0 && !s.is_nobits() && s.addr == relro_addr)
        .map_or(0, |s| s.offset);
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
    (reuse, diagnostics): (Option<&bald_relink_reuse::Session>, &Diagnostics),
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    bin: Bin<'link>,
    shape: DynShape,
    opts: SectionOptions<'_>,
    (deletions, folded): (&Deletions, &bald_folded_sections::FoldedSections),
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
    // Default load address for a fixed-position (non-PIC) image, unless
    // -Ttext-segment overrides it. GNU ld uses a per-target default: RISC-V
    // links non-PIE executables at 0x10000, i386 at 0x08048000 and LoongArch
    // at 0x120000000, not the 0x400000 x86-64 and aarch64 use.
    let default_base = match opts.arch {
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
        _ => BASE_ADDR,
    };
    // A PIE or shared library is linked at 0 unless -Ttext-segment says
    // otherwise, which ld honours for those too: the loader still moves it.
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
        !common_offsets.is_empty()
            && common_sec.is_some_and(|id| outsecs.secs[id.index()].size == 0),
        opts.script,
    );
    let OutSecs {
        secs: mut outsecs,
        mut by_name,
        by_command: _,
    } = outsecs;
    // `--start-stop` markers spelled differently from their section find
    // it under their own suffix too.
    for &(suffix, section) in &resolution.start_stop_renamed {
        if let Some(&id) = by_name.get(section) {
            by_name.entry(suffix.to_vec()).or_insert(id);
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
    // Plan relocation sections before ordering assigns their file offsets.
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
    // `--section-align` replaces the alignment the inputs gave the section,
    // lower as well as higher, as Mold does: the user is asking for it.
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
        if opts.script.is_some()
            && (metadata.build_id.is_some()
                || metadata.package.is_some()
                || metadata.memtag.is_some()
                || metadata.gnu_property.is_some()
                || metadata.riscv_attributes.is_some())
        {
            script::prepare_note_types(opts.script, &script_plans, &mut outsecs, &made);
        }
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
        .any(|s| s.flags & SHF_TLS != 0 && (s.size != 0 || s.inputs != 0));
    // RELRO is page-granular padding the linker inserts. A replacing script owns the addresses,
    // so none is padded into existence: `DATA_SEGMENT_RELRO_END` says where one ends.
    let replacing_script = opts.script.filter(|sc| sc.insert().is_none());
    // A static image protects its region too, as in ld and lld; a raw
    // image's follows ld's script (`ld_relro`) instead.
    let relro_enabled = relro
        && match replacing_script {
            Some(sc) => sc.marks_relro_end(),
            None => dyn_info.is_some() || !opts.headerless,
        };
    // Additional headers describe loading, attributes, stack, TLS and unwinding.
    let note_groups = note_groups(&outsecs, &order);
    // The built-in layout has a RELRO region only if a section belongs in
    // it: `-z rodynamic` leaves `.dynamic` read-only, and without `-z now`
    // a library's `.got.plt` stays writable.
    let relro_phdr = relro_enabled
        && (replacing_script.is_some()
            || order.iter().any(|&id| {
                let section = &outsecs[id.index()];
                section.flags & SHF_ALLOC != 0 && section.size > 0 && in_relro(section, opts.now)
            }));
    let interp_phdr = bald_layout_script_types::interpreter_section(
        &outsecs,
        &by_name,
        &script_plans,
        dyn_info.as_ref().and_then(|d| d.layout.interp_phdr),
    );
    let attribute_phdrs = script::attribute_phdrs(&outsecs, arch);
    let fixed_extra_phdrs = opts.gnu_stack as u64
        + attribute_phdrs
        + has_tls as u64
        + eh_hdr_sec.is_some() as u64
        + note_groups.len() as u64
        // ld writes PT_GNU_PROPERTY only for a section of that name.
        + metadata.gnu_property.as_ref().is_some_and(|m| order.contains(&m.section) && outsecs[m.section.index()].flags & SHF_ALLOC != 0) as u64
        + metadata.sframe.is_some() as u64
        + relro_phdr as u64
        + (arch.is_arm() && bald_arm_exidx::segment(&outsecs).is_some()) as u64
        + if dyn_info.is_some() { 2 } else { interp_phdr.is_some() as u64 }
        + interp_phdr.is_some() as u64;
    let mut extra_phdrs = opts
        .spare_program_headers
        .checked_add(fixed_extra_phdrs)
        .context("program-header count overflows")?;
    // Replacing scripts need this count before the final LOAD count is known.
    validate_elf_program_header_count(extra_phdrs)?;
    // Capture references as (section, offset), so their values follow each layout.
    let mut script_objsyms =
        bald_layout_script_state::object_symbols(opts.script, resolution, files, &placements);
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
    // A SECTIONS command owns the allocated image: which sections exist, in
    // what order, at what address, in which segments, and what the symbols
    // it assigns are worth.
    let (script_plan, script_objsyms) = match replacing_script {
        Some(sc) => {
            let assigned = script::assign(
                script::AssignInputs {
                    reuse,
                    lld: opts.lld,
                    sections: sc,
                    order: &order,
                    script_dots: script_aux.dots(),
                    object_symbols: script_objsyms,
                    provided_symbols: &provided_syms(sc, resolution),
                    base,
                    page,
                    separate_code: opts
                        .control
                        .script_separate_code(matches!(arch, Arch::X86_64 | Arch::X86)),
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
            // The reserved PT_GNU_RELRO goes when the region holds nothing.
            extra_phdrs = extra_phdrs - attribute_phdrs + script::attribute_phdrs(&outsecs, arch)
                - u64::from(relro_phdr && assigned.plan.relro.is_none());
            (Some(assigned.plan), assigned.object_symbols)
        }
        None => (None, script_objsyms),
    };
    // `--section-order` places the allocated image, segments and all.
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
    // GNU ld's `-z separate-code` (on for x86) keeps the headers off code.
    let headers_apart = script_plan.is_none()
        && ordered.is_none()
        && opts.magic == Magic::Normal
        && !opts.headerless
        && (opts.control).script_separate_code(matches!(arch, Arch::X86_64 | Arch::X86))
        && bald_layout_builtin_segments::headers_apart(
            &segments,
            &outsecs,
            &order,
            (opts.section_start, opts.control),
            base,
            page,
        );
    let phnum = match (&script_plan, &ordered) {
        (Some(p), _) => p.phnum,
        (None, Some(o)) => o.phnum,
        (None, None) => segments.len() as u64 + extra_phdrs + u64::from(headers_apart),
    };
    // A PHDRS script owns the complete table. The ordinary synthesized table
    // reserves requested PT_NULL slots after its real entries.
    let spare_program_headers = if let Some(plan) = &script_plan {
        plan.spare_phdrs(extra_phdrs - opts.spare_program_headers)
    } else {
        opts.spare_program_headers + ordered.as_ref().map_or(0, |o| o.unused_phdrs)
    };
    validate_elf_program_header_count(phnum)?;
    // --- Assign addresses. The ELF and program headers live at the start of
    // the first segment so the kernel maps them along with the first page.
    let headers_size = match &script_plan {
        Some(p) => p.headers_size,
        None => ehdr_size(arch) + phnum * phdr_size(arch),
    };
    // With EHDR in the order, or a script loading them, the base is the headers'.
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
                    _ => opts.control.separate_code(),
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
    let base = headers_addr.unwrap_or(base);
    if let Some(physical) = opts.control.physical_image_base {
        user_placement::apply_physical_image_base(physical, page, &mut segments, &mut outsecs);
    }
    // Diagnose overlapping allocated sections here, before the writer would
    // report an internal overlap without section names. As in GNU ld,
    // --no-check-sections disables this validation.
    validate_section_addresses(&outsecs, &order, opts.check_sections, arch, opts.script)?;
    validate_tls_adjacent(&outsecs, &order)?;
    let got_addr = got_sec
        .map(|section| outsecs[section.index()].addr)
        .unwrap_or(0);
    // `_GLOBAL_OFFSET_TABLE_` names i386's `.got.plt` when present, else `.got`.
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
    let (tls, tp_addr) = tls_layout(&outsecs, arch, page);
    // Dropping empty sections shifts the note runs' positions.
    let note_runs: Vec<_> = (note_groups.iter())
        .map(|&(first, last)| (order[first], order[last]))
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
        .filter_map(|(first, last)| Some((position(first)?, position(last)?)))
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
fn provided_syms(sc: &Sections, resolution: &Resolution) -> FxHashSet<bald_script_expr::AssignId> {
    sc.effective_assignments()
        .filter(|a| a.provide)
        .filter(|a| {
            resolution
                .lookup(a.name.as_bytes())
                .is_some_and(|g| matches!(g.def, Definition::LinkerDefined))
        })
        .map(|a| a.id)
        .collect()
}
