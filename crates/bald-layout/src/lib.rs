//! Layout phase 3 and driver: order sections into segments, assign virtual
//! addresses and file offsets, place the TLS template, resolve every symbol
//! value, and assemble the final Layout.

use anyhow::Result;
use bald_error::{ErrorKind, ResultExt as _};

use bald_elf::{Arch, SHF_ALLOC, SHT_PROGBITS};
use bald_input_storage::LinkStorage;
use bald_input_types::{FileRef, SectionFold};
use bald_layout_assign::assign_addresses;
#[cfg(test)]
use bald_layout_assign_sections::validate_elf_program_header_count;
use bald_resolve_types::Resolution;

use bald_layout_merge_types::MergeRoot;
use bald_layout_options::Options;
use bald_layout_placement::Deletions;
use bald_layout_types::Layout;

use bald_layout_relax as relax;
use bald_layout_veneer as veneer;

/// Translate the root linker configuration at the orchestration boundary;
/// binning itself never receives the unrelated layout options.
pub fn bin_options<'a, 'opts>(opts: &'a Options<'opts>) -> bald_layout_bin_core::BinOptions<'a>
where
    'opts: 'a,
{
    bald_layout_bin_core::BinOptions {
        debug: bald_layout_bin_names::DebugOutput::new(
            opts.sections.strip_debug,
            opts.sections.omit_gnu_pubnames,
        ),
        execstack: opts.image.execstack,
        relocatable: opts.image.relocatable,
        script: opts.script.sections,
        unique: opts.sections.unique.as_ref(),
        unique_orphans: opts.sections.unique_orphans,
        incremental: opts.image.incremental,
        page_size: opts.target.page_size,
    }
}

pub fn bin_finish_options<'opts>(
    opts: &Options<'opts>,
) -> bald_layout_bin::BinFinishOptions<'opts> {
    bald_layout_bin::BinFinishOptions {
        relocatable: opts.image.relocatable,
        script: opts.script.sections,
        build_id: opts.image.build_id,
        symbol_order: opts.symbols.symbol_order,
        warn_symbol_ordering: opts.symbols.warn_symbol_ordering,
        balanced_order: opts.sections.balanced_order,
        call_graph_profile_sort: opts.sections.call_graph_profile_sort,
        call_graph_order: opts.sections.call_graph_order,
        print_symbol_order: opts.sections.print_symbol_order,
        section_order: opts.sections.section_order,
        gc_sections: opts.sections.gc_sections,
        force_common: opts.script.force_common,
        sort_common: opts.script.sort_common,
        package_metadata: opts.image.package_metadata,
        memtag_mode: opts.image.memtag_mode,
        memtag_heap: opts.image.memtag_heap,
        memtag_stack: opts.image.memtag_stack,
        cet: opts.image.cet,
        x86: matches!(
            opts.target.arch,
            bald_elf::Arch::X86_64 | bald_elf::Arch::X86
        ),
        elf32: opts.target.arch.is_32bit(),
    }
}

fn assign_options<'opts>(opts: &Options<'opts>) -> bald_layout_assign::AssignOptions<'opts> {
    bald_layout_assign::AssignOptions {
        sections: bald_layout_assign_sections::SectionOptions {
            arch: opts.target.arch,
            pie: opts.image.pie,
            relro: opts.dynamic.relro,
            shared: opts.image.shared,
            page_size: opts.target.page_size,
            image_base: opts.image.image_base,
            emit_relocs: opts.sections.emit_relocs,
            script: opts.script.sections,
            orphan_handling: opts.script.orphan_handling,
            magic: opts.image.magic,
            rosegment: opts.image.rosegment,
            section_start: opts.script.section_start,
            execute_only: opts.image.execute_only,
            spare_program_headers: opts.image.spare_program_headers,
            now: opts.dynamic.now,
            check_sections: opts.image.check_sections,
        },
        finish: bald_layout_assign_finish::FinishOptions {
            arch: opts.target.arch,
            entry: opts.image.entry,
            pie: opts.image.pie,
            shared: opts.image.shared,
            e_flags: opts.target.e_flags,
            gnu_osabi: opts.target.gnu_osabi,
            no_section_headers: opts.image.no_section_headers,
            stack_size: opts.image.stack_size,
            android_relr_tags: opts.dynamic.android_relr_tags,
            gnu_unique: opts.symbols.gnu_unique,
        },
        relax_gp: opts.target.relax_gp,
        strip_all: opts.sections.strip_all,
        emit_relocs: opts.sections.emit_relocs,
        discard_locals: opts.sections.discard_locals,
        retain_symbols: opts.symbols.retain_symbols,
    }
}

fn dynamic_options<'a, 'opts>(
    opts: &'a Options<'opts>,
    scan: bald_layout_dyn_scan::ScanOptions<'a>,
) -> bald_layout_dyn::DynamicOptions<'a>
where
    'opts: 'a,
{
    bald_layout_dyn::DynamicOptions {
        scan,
        selection: bald_layout_dyn_select::SelectionOptions {
            order: bald_layout_dyn_select::InputOrder {
                positional: opts.dynamic.positional_input_order,
                file_positions: opts.dynamic.file_input_indices,
                dso_positions: opts.dynamic.dso_input_indices,
            },
            unresolved: bald_layout_dyn_select::UnresolvedPolicy {
                shared: opts.image.shared,
                no_undefined: opts.dynamic.no_undefined,
                unresolved: opts.dynamic.unresolved,
                allow_shlib_undefined: opts.dynamic.allow_shlib_undefined,
            },
        },
        info: bald_layout_dyn_info::DynInfoOptions {
            arch: opts.target.arch,
            shared: opts.image.shared,
            export_dynamic: opts.dynamic.export_dynamic,
            hash_style: opts.dynamic.hash_style,
            soname: opts.dynamic.soname,
            output_basename: opts.dynamic.output_basename,
            rpath: opts.dynamic.rpath,
            legacy_rpath: opts.dynamic.legacy_rpath,
            audit: opts.dynamic.audit.as_deref(),
            depaudit: opts.dynamic.depaudit.as_deref(),
            filter: opts.dynamic.filter,
            auxiliary: opts.dynamic.auxiliary,
            version_script: opts.symbols.version_script,
        },
        output: bald_layout_dyn::DynamicOutputOptions {
            arch: opts.target.arch,
            shared: opts.image.shared,
            pie: opts.image.pie,
            interp: opts.dynamic.interp,
            hash_style: opts.dynamic.hash_style,
            android_relr_tags: opts.dynamic.android_relr_tags,
            init: opts.dynamic.init,
            fini: opts.dynamic.fini,
            bind_now: opts.dynamic.now && opts.dynamic.relro,
            symbolic: opts.image.shared
                && opts.symbols.bsymbolic == bald_args_elf::Bsymbolic::All
                && opts.symbols.dynamic_list.is_none(),
            dt_flags_1: opts.dynamic.dt_flags_1,
            dt_flags: opts.dynamic.dt_flags,
            text: opts.dynamic.text,
            ibt_plt: opts.image.cet.ibt_plt,
            spare_dynamic_tags: opts.dynamic.spare_dynamic_tags,
        },
        script: opts.script.sections,
        pack_relative_relocs: opts.dynamic.pack_relative_relocs,
    }
}

struct BuildOptions<'a> {
    bin_core: bald_layout_bin_core::BinOptions<'a>,
    bin_finish: bald_layout_bin::BinFinishOptions<'a>,
    scan: bald_layout_dyn_scan::ScanOptions<'a>,
    dynamic: bald_layout_dyn::DynamicOptions<'a>,
    assign: bald_layout_assign::AssignOptions<'a>,
    eh_frame_hdr: bool,
}

fn build_options<'a, 'opts>(opts: &'a Options<'opts>) -> BuildOptions<'a>
where
    'opts: 'a,
{
    let scan = bald_layout_dyn_scan::ScanOptions {
        arch: opts.target.arch,
        pie: opts.image.pie,
        prepare: bald_layout_dyn_scan::ScanPrepareOptions {
            shared: opts.image.shared,
            export_dynamic: opts.dynamic.export_dynamic,
            version_script: opts.symbols.version_script,
            dynamic_list: opts.symbols.dynamic_list,
            dynamic_list_symbolic: opts.symbols.dynamic_list_symbolic,
            dynamic_data: opts.symbols.dynamic_data,
            no_undefined_version: opts.symbols.no_undefined_version,
            bsymbolic: opts.symbols.bsymbolic,
            exclude_libs: opts.symbols.exclude_libs,
            excluded_lto_symbols: opts.symbols.excluded_lto_symbols,
        },
    };
    BuildOptions {
        bin_core: bin_options(opts),
        bin_finish: bin_finish_options(opts),
        scan,
        dynamic: dynamic_options(opts, scan),
        assign: assign_options(opts),
        eh_frame_hdr: opts.sections.eh_frame_hdr,
    }
}

fn relax_state<'a, 'link>(layout: &'a Layout<'link>) -> relax::RelaxLayout<'a, 'link> {
    relax::RelaxLayout {
        outsecs: &layout.sections.outsecs,
        placements: &layout.sections.placements,
        values: &layout.symbols.values,
        gp_addr: layout.synthetic.gp_addr,
        tp_addr: layout.synthetic.tp_addr,
    }
}

/// Immutable inputs shared by every pass of one layout computation.
#[derive(Clone, Copy)]
pub struct LayoutInputs<'a, 'opts, 'link> {
    pub storage: &'link LinkStorage,
    pub output_transaction: &'a bald_output_io::OutputTransaction,
    pub files: &'a [FileRef<'link>],
    pub dsos: &'a [bald_dynamic::SharedObject<'link>],
    pub discarded: &'a [Option<Vec<bool>>],
    pub options: &'a Options<'opts>,
    pub merge_roots: Option<&'a [MergeRoot]>,
    pub folds: &'a [SectionFold],
}

#[derive(Clone, Copy)]
struct BuildInputs<'a, 'link> {
    storage: &'link LinkStorage,
    output_transaction: &'a bald_output_io::OutputTransaction,
    files: &'a [FileRef<'link>],
    dsos: &'a [bald_dynamic::SharedObject<'link>],
    discarded: &'a [Option<Vec<bool>>],
    merge_roots: Option<&'a [MergeRoot]>,
    folds: &'a [SectionFold],
}

#[derive(Clone, Copy)]
struct RetryOptions {
    arch: Arch,
    relax: bool,
    /// LoongArch always plans (R_LARCH_ALIGN is mandatory) except in a
    /// relocatable link, and keeps --emit-relocs records exact by planning
    /// only that.
    loongarch: Option<bool>,
    optimize_bb_jumps: bool,
    aarch64_branch_range: i64,
}

struct LayoutPlan<'a, 'link> {
    build_inputs: BuildInputs<'a, 'link>,
    build_options: BuildOptions<'a>,
    retry: RetryOptions,
}

fn layout_plan<'a, 'opts, 'link>(inputs: LayoutInputs<'a, 'opts, 'link>) -> LayoutPlan<'a, 'link>
where
    'opts: 'a,
{
    LayoutPlan {
        build_inputs: BuildInputs {
            storage: inputs.storage,
            output_transaction: inputs.output_transaction,
            files: inputs.files,
            dsos: inputs.dsos,
            discarded: inputs.discarded,
            merge_roots: inputs.merge_roots,
            folds: inputs.folds,
        },
        build_options: build_options(inputs.options),
        retry: RetryOptions {
            arch: inputs.options.target.arch,
            relax: inputs.options.target.relax,
            loongarch: (inputs.options.target.arch == Arch::LoongArch64
                && !inputs.options.image.relocatable)
                .then_some(inputs.options.target.relax && !inputs.options.sections.emit_relocs),
            optimize_bb_jumps: inputs.options.target.optimize_bb_jumps
                && !inputs.options.image.relocatable,
            aarch64_branch_range: inputs.options.target.aarch64_branch_range,
        },
    }
}

/// Layout entry. When `-z pack-relative-relocs` is set, relative dynamic
/// relocations pack into `.relr.dyn` — whose encoded size depends on the
/// addresses it encodes, which its own size shifts (it precedes every
/// relative-reloc target in the one RW segment). That circularity resolves
/// by a two-pass: `.relr.dyn` sized 0 for pass 1 gives the correct encoded
/// WORD COUNT (invariant under the uniform shift its real size imposes),
/// then pass 2 sizes it exactly and re-lays-out. The non-RELR path is a
/// single `compute_inner` call. The size hint is explicit pass state rather
/// than mutable configuration, so the shared `LayoutInputs` remains immutable
/// and independent layout computations cannot interfere with one another.
pub fn compute<'link>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    cache: bald_input_cache_state::CacheRecorder<'link>,
    inputs: LayoutInputs<'_, '_, 'link>,
    resolution: &mut Resolution<'link>,
    pre: Option<bald_layout_bin_types::PreLayout<'link>>,
) -> bald_error::Result<Layout<'link>> {
    let branch_to_branch =
        inputs.options.target.branch_to_branch && !inputs.options.image.relocatable;
    let files = inputs.files;
    let mut layout = compute_impl(diagnostics, cache, inputs, resolution, pre)
        .with_kind(ErrorKind::MalformedInput)?;
    if branch_to_branch || !layout.relocations.x86_jump_flips.is_empty() {
        bald_branch_chain::optimize(files, resolution, &mut layout, branch_to_branch)
            .with_kind(ErrorKind::MalformedInput)?;
    }
    Ok(layout)
}

fn compute_impl<'link>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    cache: bald_input_cache_state::CacheRecorder<'link>,
    inputs: LayoutInputs<'_, '_, 'link>,
    resolution: &mut Resolution<'link>,
    pre: Option<bald_layout_bin_types::PreLayout<'link>>,
) -> Result<Layout<'link>> {
    let pack_relative_relocs = inputs.options.dynamic.pack_relative_relocs;
    let plan = layout_plan(inputs);
    let l0 = compute_inner(diagnostics, cache, &plan, resolution, pre, 0)?;
    let Some(dynamic) = &l0.dynamic.info else {
        return Ok(l0);
    };
    if !pack_relative_relocs || dynamic.layout.relr_dyn_sec.is_none() {
        return Ok(l0);
    }
    let mut addrs = bald_reloc::relr_addresses(
        plan.build_inputs.files,
        resolution,
        bald_reloc::RelrLayout {
            outsecs: &l0.sections.outsecs,
            placements: &l0.sections.placements,
            got: &l0.synthetic.got,
            got_addr: l0.synthetic.got_addr,
            abs64_sites: &l0.relocations.abs64_sites,
            global_flags: &l0.relocations.global_flags,
            glob_dat: &dynamic.metadata.glob_dat,
            pie: l0.image.pie,
        },
    )?;
    let relr_bytes = bald_elf_relr::encode_relr(&mut addrs).len() as u64 * 8;
    // Pass 2: size `.relr.dyn` exactly (shift-invariant word count from pass
    // 1) and re-lay-out. `pre` was consumed by pass 1, so rebuild from scratch.
    compute_inner(diagnostics, cache, &plan, resolution, None, relr_bytes)
}

fn compute_inner<'link>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    cache: bald_input_cache_state::CacheRecorder<'link>,
    plan: &LayoutPlan<'_, 'link>,
    resolution: &mut Resolution<'link>,
    pre: Option<bald_layout_bin_types::PreLayout<'link>>,
    relr_size_hint: u64,
) -> Result<Layout<'link>> {
    let files = plan.build_inputs.files;
    let retry = plan.retry;
    // Fast path: lay out once, with no relaxation or range-extension thunks.
    // The vast majority of links (and every x86-64 link) end here. Only this
    // first pass may consume precomputed layout work (built concurrently
    // with resolution in main) — relax/thunk re-layouts change its inputs.
    let prepared = prepare(
        diagnostics,
        cache,
        &plan.build_inputs,
        &plan.build_options,
        resolution,
        &Deletions::default(),
        pre,
        relr_size_hint,
    )?;
    // Thunk retries reuse binning and shape. Only an image at least half a
    // branch range long can contain an out-of-range call.
    let mut retained = (retry.arch == Arch::Aarch64
        && prepared
            .bin
            .outsecs
            .secs
            .iter()
            .filter(|section| section.flags & SHF_ALLOC != 0)
            .map(|section| section.size)
            .sum::<u64>()
            .saturating_mul(2)
            >= retry.aarch64_branch_range.unsigned_abs())
    .then(|| prepared.duplicate(plan.build_inputs.storage));
    // A layout retained for thunk planning only needs addresses; the
    // thunked (or, without out-of-range calls, repeated) build emits the
    // symbol tables.
    let assign = bald_layout_assign::AssignOptions {
        strip_all: plan.build_options.assign.strip_all || retained.is_some(),
        ..plan.build_options.assign
    };
    let mut layout = finish(
        diagnostics,
        cache,
        &plan.build_inputs,
        assign,
        resolution,
        prepared,
        None,
        Deletions::default(),
    )?;
    if retry.arch == Arch::X86_64 && retry.optimize_bb_jumps {
        return relax_basic_blocks(diagnostics, cache, plan, resolution, layout, relr_size_hint);
    }
    if retry.arch == Arch::Riscv64 {
        if !retry.relax {
            return Ok(layout);
        }
        let mut planner = relax::Planner::new(files);
        return relax_layout(
            diagnostics,
            cache,
            &plan.build_inputs,
            &plan.build_options,
            resolution,
            layout,
            relr_size_hint,
            |layout, _| planner.plan(relax_state(layout)),
        );
    }
    if let Some(relax) = retry.loongarch {
        return relax_layout(
            diagnostics,
            cache,
            &plan.build_inputs,
            &plan.build_options,
            resolution,
            layout,
            relr_size_hint,
            |layout, resolution| {
                bald_layout_relax_loongarch64::plan_layout(files, resolution, layout, relax)
            },
        );
    }
    if retry.arch != Arch::Aarch64 {
        return Ok(layout);
    }
    let range = retry.aarch64_branch_range;
    // This layout is only a planning input now. Duplicates carry no merge
    // write plan; move the real one into the retained state, which the
    // thunked build consumes: copying every placement again for the rare
    // shrink retry cost more than preparing that retry from scratch.
    if let Some(base) = retained.as_mut() {
        base.bin.merge_writes = std::mem::take(&mut layout.sections.merge_writes);
    }
    // Plan every executable output section with a single forward scan. Calls
    // whose final destination is not known at the scan cursor reserve a slot
    // pessimistically, making the first thunked build grow-only and safe.
    // Branches far inside the range are left out; should one still leave it,
    // routing says so and every branch is planned instead.
    let planning = layout;
    let mut skip_near = true;
    let (veneer_plan, mut islands, mut layout, mut route) = loop {
        let Some(veneer_plan) = veneer::plan(files, veneer_view(&planning), range, skip_near)?
        else {
            // Every branch reaches: finish the stripped planning layout for real.
            if retained.is_none() {
                return Ok(planning);
            }
            let islands = veneer::Islands::default();
            return island_build(
                diagnostics,
                cache,
                plan,
                resolution,
                &mut retained,
                &islands,
                relr_size_hint,
            );
        };
        let islands = veneer_plan.islands().clone();
        let layout = island_build(
            diagnostics,
            cache,
            plan,
            resolution,
            &mut retained,
            &islands,
            relr_size_hint,
        )?;
        if let Some(route) = veneer::route(files, veneer_view(&layout), range, &veneer_plan)? {
            break (veneer_plan, islands, layout, route);
        }
        skip_near = false;
    };
    drop(planning);

    // Now that every address is known, discard pessimistic entries and
    // recompute layout once. Shrinking cannot make any displacement longer.
    if let Some(shrunk) = islands.shrink_to(&route)?
        && !islands.slack_is_negligible(&route, &layout.sections.outsecs)
    {
        islands = shrunk;
        layout = island_build(
            diagnostics,
            cache,
            plan,
            resolution,
            &mut retained,
            &islands,
            relr_size_hint,
        )?;
        route = veneer::route(files, veneer_view(&layout), range, &veneer_plan)?
            .ok_or_else(|| bald_error::internal("shrinking aarch64 thunks lengthened a branch"))?;
    }
    veneer::finalize(
        &layout.sections.outsecs,
        &mut layout.relocations.veneers,
        &mut layout.relocations.veneer_route,
        &islands,
        &route,
        range,
    )?;
    Ok(layout)
}

fn veneer_view<'view, 'link>(layout: &'view Layout<'link>) -> veneer::VeneerLayout<'view, 'link> {
    veneer::VeneerLayout {
        outsecs: &layout.sections.outsecs,
        placements: &layout.sections.placements,
        values: &layout.symbols.values,
    }
}

/// Lay out again with thunk islands, consuming the retained binning and
/// shape when available.
fn island_build<'link>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    cache: bald_input_cache_state::CacheRecorder<'link>,
    plan: &LayoutPlan<'_, 'link>,
    resolution: &mut Resolution<'link>,
    retained: &mut Option<Prepared<'link>>,
    islands: &veneer::Islands,
    relr_size_hint: u64,
) -> Result<Layout<'link>> {
    let prepared = match retained.take() {
        Some(prepared) => prepared,
        None => prepare(
            diagnostics,
            cache,
            &plan.build_inputs,
            &plan.build_options,
            resolution,
            &Deletions::default(),
            None,
            relr_size_hint,
        )?,
    };
    finish(
        diagnostics,
        cache,
        &plan.build_inputs,
        plan.build_options.assign,
        resolution,
        prepared,
        Some(islands),
        Deletions::default(),
    )
}

fn relax_basic_blocks<'link>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    cache: bald_input_cache_state::CacheRecorder<'link>,
    plan: &LayoutPlan<'_, 'link>,
    resolution: &mut Resolution<'link>,
    mut layout: Layout<'link>,
    relr_size_hint: u64,
) -> Result<Layout<'link>> {
    let mut cycle = RelaxationCycle::new(layout.relocations.deletions.clone());
    loop {
        let next = bald_bb_jumps::plan(
            plan.build_inputs.files,
            resolution,
            &layout,
            plan.build_inputs.folds,
        )?;
        if next.deletions == layout.relocations.deletions {
            layout.relocations.x86_jump_flips = next.flips;
            return Ok(layout);
        }
        anyhow::ensure!(
            !cycle.repeats(&next.deletions),
            "basic-block relaxation does not converge"
        );
        layout = build(
            diagnostics,
            cache,
            &plan.build_inputs,
            &plan.build_options,
            resolution,
            None,
            next.deletions,
            None,
            relr_size_hint,
        )?;
    }
}

/// riscv64 and LoongArch: relax the layout by deleting now-unnecessary
/// instruction bytes, re-laying-out until the deletion set stops growing.
/// Monotonic (relaxation only removes bytes, which can only enable more), so
/// it converges quickly; the fast path already produced a correct unrelaxed
/// layout, returned as-is when nothing relaxes.
#[expect(
    clippy::too_many_arguments,
    reason = "the layout phase boundary keeps independent retry state explicit"
)]
fn relax_layout<'link>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    cache: bald_input_cache_state::CacheRecorder<'link>,
    inputs: &BuildInputs<'_, 'link>,
    options: &BuildOptions<'_>,
    resolution: &mut Resolution<'link>,
    unrelaxed: Layout<'link>,
    relr_size_hint: u64,
    mut plan: impl FnMut(&Layout<'link>, &Resolution<'link>) -> Result<Deletions>,
) -> Result<Layout<'link>> {
    let mut dels = plan(&unrelaxed, resolution)?;
    if dels.is_empty() {
        return Ok(unrelaxed);
    }
    let mut cycle = RelaxationCycle::new(dels.clone());
    loop {
        let layout = build(
            diagnostics,
            cache,
            inputs,
            options,
            resolution,
            None,
            dels,
            None,
            relr_size_hint,
        )?;
        let next = plan(&layout, resolution)?;
        if next == layout.relocations.deletions {
            return Ok(layout);
        }
        anyhow::ensure!(
            !cycle.repeats(&next),
            "relaxation does not converge: deletion plans form a cycle"
        );
        dels = next;
    }
}

// Brent's cycle detection retains one exact plan, avoiding a growing history
// of section maps. Alignment padding can change without changing the number
// of deletions; neither that count nor a pass limit establishes convergence.
struct RelaxationCycle<T> {
    checkpoint: T,
    distance: usize,
    window: usize,
}

impl<T: Clone + Eq> RelaxationCycle<T> {
    fn new(checkpoint: T) -> Self {
        Self {
            checkpoint,
            distance: 0,
            window: 1,
        }
    }

    fn repeats(&mut self, next: &T) -> bool {
        self.distance += 1;
        if *next == self.checkpoint {
            return true;
        }
        if self.distance == self.window {
            self.checkpoint.clone_from(next);
            self.window = self.window.saturating_mul(2);
            self.distance = 0;
        }
        false
    }
}

/// Everything layout decides before addresses: binning, the relocation
/// scan's dynamic shape and the rebuilt `.eh_frame`. aarch64 thunk islands
/// only shift executable placements, so retries can reuse this state.
struct Prepared<'link> {
    bin: bald_layout_bin_types::Bin<'link>,
    shape: bald_layout_dyn::DynShape,
}

impl<'link> Prepared<'link> {
    fn duplicate(&self, storage: &'link bald_input_storage::LinkStorage) -> Self {
        Self {
            bin: self.bin.duplicate(storage),
            shape: self.shape.clone(),
        }
    }
}

/// Lay out once: bin, shape, then assign addresses. `islands` inserts
/// range-extension thunk slots into executable sections at the given
/// per-boundary slot counts (present only while resolving out-of-range
/// branches; the fast path passes None and adds none).
#[expect(
    clippy::too_many_arguments,
    reason = "the layout phase boundary keeps independent retry state explicit"
)]
fn build<'link>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    cache: bald_input_cache_state::CacheRecorder<'link>,
    inputs: &BuildInputs<'_, 'link>,
    options: &BuildOptions<'_>,
    resolution: &mut Resolution<'link>,
    islands: Option<&veneer::Islands>,
    deletions: Deletions,
    pre: Option<bald_layout_bin_types::PreLayout<'link>>,
    relr_size_hint: u64,
) -> Result<Layout<'link>> {
    let prepared = prepare(
        diagnostics,
        cache,
        inputs,
        options,
        resolution,
        &deletions,
        pre,
        relr_size_hint,
    )?;
    finish(
        diagnostics,
        cache,
        inputs,
        options.assign,
        resolution,
        prepared,
        islands,
        deletions,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "the layout phase boundary keeps independent retry state explicit"
)]
fn prepare<'link>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    cache: bald_input_cache_state::CacheRecorder<'link>,
    inputs: &BuildInputs<'_, 'link>,
    options: &BuildOptions<'_>,
    resolution: &Resolution<'link>,
    deletions: &Deletions,
    pre: Option<bald_layout_bin_types::PreLayout<'link>>,
    relr_size_hint: u64,
) -> Result<Prepared<'link>> {
    let BuildInputs {
        storage,
        output_transaction,
        files,
        dsos,
        discarded,
        merge_roots,
        folds: _,
    } = *inputs;
    let bin_core = options.bin_core;
    let bin_finish = options.bin_finish;
    let scan_options = options.scan;
    let mut dynamic_options = options.dynamic;
    let eh_frame_hdr = options.eh_frame_hdr;
    let bin_inputs = bald_layout_bin::BinInputs {
        storage,
        output_transaction,
        diagnostics,
        cache,
        files,
        resolution,
        core_options: bin_core,
        finish_options: bin_finish,
        deletions,
        merge_roots,
    };
    // The relocation scan reads only each placement's `out_sec` and the
    // output sections' flags — binning's serial tail (ctor re-sort, merge
    // dedup, common allocation) mutates offsets/sizes and APPENDS sections,
    // never those fields of existing ones. Snapshot the flags, hand the scan
    // raw views of the placement slices (arena-backed, so the addresses are
    // stable across the move into the other arm), and run both concurrently.
    // Dynamic symbol preparation needs final resolution but no section
    // placement. Run it with bin_core so the later scan arm contains only
    // the live-section relocation walk, shortening the placement-dependent
    // critical path.
    let (core, scan_prepare) = rayon::join(
        || match pre {
            Some(bald_layout_bin_types::PreLayout::Core(c)) => Ok(*c),
            Some(bald_layout_bin_types::PreLayout::Pre(pre)) => {
                let bald_layout_bin_types::PreLayoutPrescan { class, merge } = *pre;
                bald_layout_bin_core::bin_core(
                    storage,
                    cache,
                    files,
                    discarded,
                    bin_core,
                    deletions,
                    Some(class),
                    Some(bald_layout_bin_core::MergePreparation::Deduplicated(merge)),
                )
            }
            None => bald_layout_bin_core::bin_core(
                storage, cache, files, discarded, bin_core, deletions, None, None,
            ),
        },
        || bald_layout_dyn_scan::scan_prepare(files, dsos, resolution, scan_options.prepare),
    );
    let core = core?;
    let scan_prepare = scan_prepare?;
    let flags: Vec<u64> = core.outsecs.secs.iter().map(|s| s.flags).collect();
    let views: Vec<(usize, usize)> = core
        .placements
        .iter()
        .map(|p| (p.as_ptr() as usize, p.len()))
        .collect();
    let (bin_res, scan_res) = rayon::join(
        || bald_layout_bin::bin_finish(bin_inputs, core),
        || {
            bald_layout_dyn_scan::scan_pre(
                files,
                dsos,
                resolution,
                &views,
                &flags,
                scan_options,
                Some(scan_prepare),
            )
        },
    );
    let mut bin = bin_res?;
    dynamic_options.output.ibt_plt |= bin.metadata.x86_ibt;
    let shape_pre = Some(scan_res?);
    // Dynamic-shape construction and .eh_frame reconstruction share no
    // mutable state: the former appends output sections, while the latter
    // only reads the already-final placements. They used to run one after
    // the other, leaving the pool under-filled through a serial-heavy shape
    // block. Run them together, then attach the rebuilt unwind sections in
    // the deterministic tail below.
    let has_eh_frame = bin.has_eh_frame;
    let (shape, eh) = rayon::join(
        || {
            bald_layout_dyn::build_dynamic_shape(
                files,
                dsos,
                resolution,
                &mut bin.outsecs,
                &bin.placements,
                dynamic_options,
                relr_size_hint,
                shape_pre,
            )
        },
        || {
            if has_eh_frame {
                bald_eh_frame::collect(files, resolution, &bin.placements)
            } else {
                Ok(Default::default())
            }
        },
    );
    let mut shape = shape?;
    let eh = eh?;
    if !eh.frags.is_empty() {
        let sec = bin.outsecs.get_sec(b".eh_frame", SHF_ALLOC, SHT_PROGBITS);
        let osec = &mut bin.outsecs.secs[sec.index()];
        osec.align = osec.align.max(8);
        osec.size = eh.size;
        shape.eh_sec = Some(sec);
        // --no-eh-frame-hdr drops the search table and the PT_GNU_EH_FRAME
        // segment that points at it, leaving .eh_frame itself in place: an
        // image that supplies its own unwinder does not need the index, and
        // the phdr count below is keyed on the same Option.
        if eh_frame_hdr {
            let hdr = bin
                .outsecs
                .get_sec(b".eh_frame_hdr", SHF_ALLOC, SHT_PROGBITS);
            let osec = &mut bin.outsecs.secs[hdr.index()];
            osec.align = 4;
            // version/enc bytes (4) + eh_frame_ptr (4) + fde_count (4) + table.
            osec.size = 12 + eh.fde_count as u64 * 8;
            shape.eh_hdr_sec = Some(hdr);
        }
    }
    shape.eh = eh;
    Ok(Prepared { bin, shape })
}

#[expect(
    clippy::too_many_arguments,
    reason = "the layout phase boundary keeps independent retry state explicit"
)]
fn finish<'link>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    cache: bald_input_cache_state::CacheRecorder<'link>,
    inputs: &BuildInputs<'_, 'link>,
    assign: bald_layout_assign::AssignOptions<'_>,
    resolution: &mut Resolution<'link>,
    prepared: Prepared<'link>,
    islands: Option<&veneer::Islands>,
    deletions: Deletions,
) -> Result<Layout<'link>> {
    let Prepared { mut bin, shape } = prepared;
    if let Some(isl) = islands {
        isl.apply(&mut bin);
    }
    // --icf: every phase so far treated folded sections as discarded (no
    // copy jobs, no GOT/PLT demands, duplicate FDEs dropped). From here on
    // their symbols must resolve INTO the representative: overwrite each
    // folded placement with its representative's, so address assignment,
    // symbol values, and the symtab writers need no fold awareness at all.
    // Representatives are never themselves folded, so order is free.
    for fold in inputs.folds {
        let removed = fold.removed();
        let representative = fold.representative();
        let rep = bin.placements[representative.file().index()][representative.section().index()];
        bin.placements[removed.file().index()][removed.section().index()] = rep;
    }
    assign_addresses(
        bald_layout_assign::AssignInputs {
            storage: inputs.storage,
            diagnostics,
            files: inputs.files,
            options: assign,
            deletions,
            folds: inputs.folds,
            incremental_recording: bald_input_cache_state::incremental_enabled(cache.read()),
        },
        resolution,
        bin,
        shape,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relaxation_can_change_equal_sized_plans_beyond_sixteen_passes() {
        let mut cycle = RelaxationCycle::new(vec![(0, 4)]);
        for offset in 1..128 {
            assert!(!cycle.repeats(&vec![(offset, 4)]));
        }
    }

    #[test]
    fn relaxation_detects_cycles_after_a_nonrepeating_prefix() {
        for period in 2..32 {
            let mut cycle = RelaxationCycle::new(0);
            for state in 1..100 {
                assert!(!cycle.repeats(&state));
            }
            assert!((0..256).any(|step| cycle.repeats(&(100 + step % period))));
        }
    }

    #[test]
    fn final_elf_program_header_count_stops_before_pn_xnum() {
        assert!(validate_elf_program_header_count(u64::from(u16::MAX) - 1).is_ok());
        assert!(validate_elf_program_header_count(u64::from(u16::MAX)).is_err());
    }
}
