use anyhow::Result;
use bald_args_diagnostics::Diagnostics;
use bald_elf_types::{Arch, SHF_ALLOC};
use bald_error::{ErrorKind, ResultExt as _};
use bald_input_cache_state::CacheRecorder;
use bald_input_storage::LinkStorage;
use bald_input_types::{FileRef, SectionFold};
use bald_layout_assign::assign_addresses;
use bald_layout_bin::rebin::{CodeRebin, RelaxationCycle};
use bald_layout_bin_types::{PreLayout, PreLayoutPrescan};
use bald_layout_build_options::retry::RetryOptions;
use bald_layout_build_options::{BuildOptions, build_options};
use bald_layout_errata as errata;
use bald_layout_errata::ErrataLayout;
use bald_layout_merge_types::OutputSectionId;
use bald_layout_options::Options;
use bald_layout_placement::Deletions;
use bald_layout_relax as relax;
use bald_layout_retain::{Prepared, Retained};
use bald_layout_settle::SizeHints as Hints;
use bald_layout_types::Layout;
use bald_layout_unwind::attach_eh_frame;
use bald_layout_veneer as veneer;
use bald_resolve_types::Resolution;
#[derive(Clone, Copy)]
pub struct LayoutInputs<'a, 'opts, 'link> {
    pub storage: &'link LinkStorage,
    pub output_transaction: &'a bald_output_io::OutputTransaction,
    pub files: &'a [FileRef<'link>],
    pub dsos: &'a [bald_dynamic::SharedObject<'link>],
    pub discarded: &'a [Option<Vec<bool>>],
    pub options: &'a Options<'opts>,
    pub merge_roots: Option<&'a [bald_gc_edges::merge::MergeRoot]>,
    pub folds: &'a [SectionFold],
}
/// The binning of a first x86-64 layout that may reach past rel32 GOT
/// relaxation: the far-target relayout only rescans relocations, so it bins
/// from a copy of this instead of from scratch.
type KeptBin<'link> = std::sync::Mutex<Option<bald_layout_bin_types::Bin<'link>>>;
#[derive(Clone, Copy)]
struct BuildInputs<'a, 'link> {
    kept_bin: Option<&'a KeptBin<'link>>,
    storage: &'link LinkStorage,
    output_transaction: &'a bald_output_io::OutputTransaction,
    files: &'a [FileRef<'link>],
    dsos: &'a [bald_dynamic::SharedObject<'link>],
    discarded: &'a [Option<Vec<bool>>],
    merge_roots: Option<&'a [bald_gc_edges::merge::MergeRoot]>,
    folds: &'a [SectionFold],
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
            kept_bin: None,
            storage: inputs.storage,
            output_transaction: inputs.output_transaction,
            files: inputs.files,
            dsos: inputs.dsos,
            discarded: inputs.discarded,
            merge_roots: inputs.merge_roots,
            folds: inputs.folds,
        },
        build_options: build_options(inputs.options),
        retry: bald_layout_build_options::retry::options(inputs.options),
    }
}
pub fn compute<'link>(
    diagnostics: &Diagnostics,
    cache: CacheRecorder<'link>,
    inputs: LayoutInputs<'_, '_, 'link>,
    resolution: &mut Resolution<'link>,
    pre: Option<PreLayout<'link>>,
) -> bald_error::Result<Layout<'link>> {
    let branch_to_branch = inputs.options.target.branch_to_branch && !inputs.options.image.relocatable;
    let (files, relax) = (inputs.files, inputs.options.target.relax);
    let malformed = ErrorKind::MalformedInput;
    let kept = KeptBin::default();
    let mut layout = compute_impl(diagnostics, cache, inputs, resolution, pre, (None, &kept)).with_kind(malformed)?;
    let mut far = rustc_hash::FxHashSet::default();
    while bald_got_reach::extend_far_targets(files, resolution, &layout, relax, &mut far).with_kind(malformed)? {
        drop(layout);
        layout =
            compute_impl(diagnostics, cache, inputs, resolution, None, (Some(&far), &kept)).with_kind(malformed)?;
    }
    if inputs.options.image.noinhibit_exec {
        bald_reloc_recovery::preflight::discarded(
            diagnostics,
            inputs.options.dynamic.lld_exports,
            inputs.storage,
            files,
            &mut layout,
        )
        .with_kind(malformed)?;
    }
    if branch_to_branch || !layout.relocations.x86_jump_flips.is_empty() {
        bald_branch_chain::optimize(files, resolution, &mut layout, branch_to_branch)
            .with_kind(ErrorKind::MalformedInput)?;
    }
    if inputs.options.target.arch.is_riscv()
        && !inputs.options.script.sections.is_some_and(|script| script.noinhibit_exec && !script.lld)
    {
        bald_layout_script_regions::check_spent(&layout.script.script_regions)
            .with_kind(ErrorKind::InvalidInvocation)?;
    }
    Ok(layout)
}
fn compute_impl<'link>(
    diagnostics: &Diagnostics,
    cache: CacheRecorder<'link>,
    inputs: LayoutInputs<'_, '_, 'link>,
    resolution: &mut Resolution<'link>,
    mut pre: Option<PreLayout<'link>>,
    far: (Option<&rustc_hash::FxHashSet<bald_got_types::GotTarget>>, &KeptBin<'link>),
) -> Result<Layout<'link>> {
    bald_script_type_choices::settle(
        inputs.options.script.sections,
        resolution,
        inputs.files,
        |resolution, before| {
            bald_layout_build_options::binding_policy(inputs.options).script_types_change_scan(
                inputs.files,
                resolution,
                before,
            )
        },
        |resolution| compute_untyped(diagnostics, cache, inputs, resolution, pre.take(), far),
    )
}
fn compute_untyped<'link>(
    diagnostics: &Diagnostics,
    cache: CacheRecorder<'link>,
    inputs: LayoutInputs<'_, '_, 'link>,
    resolution: &mut Resolution<'link>,
    pre: Option<PreLayout<'link>>,
    (far_got, kept): (Option<&rustc_hash::FxHashSet<bald_got_types::GotTarget>>, &KeptBin<'link>),
) -> Result<Layout<'link>> {
    let pack_relative_relocs = inputs.options.dynamic.pack_relative_relocs;
    let mut plan = layout_plan(inputs);
    plan.build_options.scan.x86_far_got = far_got;
    plan.build_inputs.kept_bin = Some(kept);
    let retry = plan.retry;
    if pack_relative_relocs
        && !retry.arch.calls_need_thunks()
        && !retry.arch.is_riscv()
        && retry.loongarch.is_none()
        && !(retry.arch == Arch::X86_64 && retry.optimize_bb_jumps)
    {
        let (b, o, d) = (&plan.build_inputs, &plan.build_options, Deletions::default);
        let mut prepared = prepare(diagnostics, cache, b, o, resolution, &d(), pre, Hints::NONE)?;
        let relr = (prepared.shape.dyn_info.as_ref()).and_then(|d| d.layout.relr_dyn_sec);
        let finish_with = |prepared, strip, res: &mut Resolution<'link>| {
            finish(diagnostics, cache, b, assign_options(&plan, strip), res, prepared, None, d())
        };
        let Some(relr) = relr else {
            let layout = finish_with(prepared, false, resolution)?;
            return settle(diagnostics, cache, &plan, resolution, layout, None);
        };
        let planning = finish_with(prepared.duplicate(b.storage), true, resolution)?;
        let size = bald_reloc::relr_size(b.files, resolution, &planning, retry.arch.word_size())?;
        prepared.bin.outsecs.secs[relr].size = size;
        prepared.bin.outsecs.secs[relr].set_generated_alignment(retry.arch.word_size());
        let layout = finish_with(prepared, false, resolution)?;
        return settle(diagnostics, cache, &plan, resolution, layout, Some(relr));
    }
    let mut reuse = None;
    let l0 = compute_inner(diagnostics, cache, &plan, resolution, pre, Hints::NONE, &mut reuse)?;
    let relr = (l0.dynamic.info.as_ref()).and_then(|d| d.layout.relr_dyn_sec);
    let relr = relr.filter(|_| pack_relative_relocs);
    let (files, word) = (plan.build_inputs.files, plan.retry.arch.word_size());
    bald_layout_settle::settle(files, resolution, l0, (relr, word), |res, hints| {
        compute_inner(diagnostics, cache, &plan, res, None, hints, &mut reuse)
    })
}
fn settle<'link>(
    diagnostics: &Diagnostics,
    cache: CacheRecorder<'link>,
    plan: &LayoutPlan<'_, 'link>,
    resolution: &mut Resolution<'link>,
    layout: Layout<'link>,
    relr: Option<OutputSectionId>,
) -> Result<Layout<'link>> {
    let (files, word) = (plan.build_inputs.files, plan.retry.arch.word_size());
    bald_layout_settle::settle(files, resolution, layout, (relr, word), |res, hints| {
        compute_inner(diagnostics, cache, plan, res, None, hints, &mut None)
    })
}
/// A copy of the state `prepare_base` produced under these hints, kept when
/// settling may recount the `.eh_frame_hdr` rows.
type Reuse<'link> = Option<(Hints, Prepared<'link>)>;

fn compute_inner<'link>(
    diagnostics: &Diagnostics,
    cache: CacheRecorder<'link>,
    plan: &LayoutPlan<'_, 'link>,
    resolution: &mut Resolution<'link>,
    pre: Option<PreLayout<'link>>,
    hints: Hints,
    reuse: &mut Reuse<'link>,
) -> Result<Layout<'link>> {
    let retry = plan.retry;
    let direct = !retry.arch.calls_need_thunks()
        && !retry.arch.is_riscv()
        && retry.loongarch.is_none()
        && !(retry.arch == Arch::X86_64 && retry.optimize_bb_jumps);
    let (inputs, options) = (&plan.build_inputs, &plan.build_options);
    // Only the row count feeds `prepare_tail`; with every other hint
    // unchanged, a relayout replays the tail on a copy of the earlier base.
    let same_base = |old: &Hints| Hints { eh_count: None, ..*old } == Hints { eh_count: None, ..hints };
    let prepared = match reuse.as_ref().filter(|(old, _)| direct && same_base(old)) {
        Some((_, base)) => {
            let base = replayable_copy(base, inputs.storage);
            prepare_tail(diagnostics, inputs, options, resolution, base, hints.eh_count)?
        }
        None => {
            *reuse = None;
            let deletions = Deletions::default();
            let base = prepare_base(diagnostics, cache, inputs, options, resolution, &deletions, pre, hints)?;
            // Incremental recording observes each pass; keep it on the full path.
            if direct && !bald_input_cache_state::incremental_enabled(cache.read()) && may_recount(&base) {
                *reuse = Some((hints, replayable_copy(&base, inputs.storage)));
            }
            prepare_tail(diagnostics, inputs, options, resolution, base, hints.eh_count)?
        }
    };
    if direct {
        return finish(
            diagnostics,
            cache,
            &plan.build_inputs,
            assign_options(plan, false),
            resolution,
            prepared,
            None,
            Deletions::default(),
        );
    }
    compute_retry(diagnostics, cache, plan, resolution, prepared, hints)
}
/// A copy `finish` can turn into the output: `duplicate` leaves out the
/// merged-section write plan, which only the output needs.
fn replayable_copy<'link>(base: &Prepared<'link>, storage: &'link bald_input_storage::LinkStorage) -> Prepared<'link> {
    let mut copy = base.duplicate(storage);
    copy.bin.merge_writes = base.bin.merge_writes.clone();
    copy
}
/// Whether settling may recount the `.eh_frame_hdr` rows from final
/// addresses: a table with ambiguous rows, or one recounted exactly.
fn may_recount(base: &Prepared<'_>) -> bool {
    let eh = &base.shape.eh;
    eh.table != bald_eh_frame_policy::Table::Omit
        && (eh.table == bald_eh_frame_policy::Table::Unique
            || eh.header_proof.as_ref().is_some_and(|proof| proof.exact || !proof.spans.is_empty()))
}
#[inline(never)]
fn compute_retry<'link>(
    diagnostics: &Diagnostics,
    cache: CacheRecorder<'link>,
    plan: &LayoutPlan<'_, 'link>,
    resolution: &mut Resolution<'link>,
    prepared: Prepared<'link>,
    hints: Hints,
) -> Result<Layout<'link>> {
    let files = plan.build_inputs.files;
    let retry = plan.retry;
    let long = retry.arch.calls_need_thunks()
        && prepared
            .bin
            .outsecs
            .secs
            .iter()
            .filter(|section| section.flags & SHF_ALLOC != 0)
            .map(|section| section.size)
            .sum::<u64>()
            .saturating_mul(2)
            >= retry.aarch64_branch_range.unsigned_abs();
    let errata = errata::selected((retry.arch, plan.build_inputs.dsos, resolution), retry.errata, retry.cortex_a8);
    let rebin = ((retry.arch.is_riscv() && retry.relax) || retry.loongarch.is_some())
        .then(|| {
            let b = &plan.build_inputs;
            let o = &plan.build_options;
            CodeRebin::new(b.storage, cache, files, b.discarded, o.bin_core, &o.bin_finish)
        })
        .flatten();
    let mut retained = Retained {
        prepared: (long || rebin.is_some()).then(|| prepared.duplicate(plan.build_inputs.storage)),
        keep: errata.any(),
    };
    let layout = finish(
        diagnostics,
        cache,
        &plan.build_inputs,
        assign_options(plan, long),
        resolution,
        prepared,
        None,
        Deletions::default(),
    )?;
    if retry.arch == Arch::X86_64 && retry.optimize_bb_jumps {
        return relax_basic_blocks(diagnostics, cache, plan, resolution, layout, hints);
    }
    if retry.arch.is_riscv() {
        return relax_layout(
            diagnostics,
            cache,
            &plan.build_inputs,
            &plan.build_options,
            resolution,
            layout,
            hints,
            retained.prepared.take().zip(rebin),
            |layout, resolution| {
                let plt = bald_veneer_calls::SharedPlt::of(resolution, layout);
                let entry = plt.map(|plt| move |file, global| plt.entry(&layout.sections.outsecs, file, global));
                let entry = entry.as_ref().map(|entry| entry as &(dyn Fn(_, _) -> _ + Sync));
                relax::plan_layout(
                    (files, resolution),
                    layout,
                    (retry.pinned, retry.relax),
                    entry,
                    plan.build_inputs.folds,
                )
            },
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
            hints,
            retained.prepared.take().zip(rebin),
            |layout, resolution| {
                bald_layout_relax_loongarch64::plan_layout(files, resolution, layout, relax, retry.pinned)
            },
        );
    }
    if !retry.arch.calls_need_thunks() {
        return Ok(layout);
    }
    let relr = layout.dynamic.info.as_ref().and_then(|d| d.layout.relr_dyn_sec);
    if let (Some(relr), Some(prepared), 0) = (relr, retained.prepared.as_mut(), hints.relr) {
        let word = retry.arch.word_size();
        prepared.bin.outsecs.secs[relr].size =
            bald_reloc::relr_size(plan.build_inputs.files, resolution, &layout, word)?;
        prepared.bin.outsecs.secs[relr].set_generated_alignment(word);
    }
    let mut patches = errata::Patches::default();
    let mut layout =
        thunk_layout(diagnostics, cache, plan, resolution, (layout, long), &mut retained, &patches, hints)?;
    let errata = errata::settled(errata, retry.cortex_a8, layout.target.arm_v7a);
    if !errata.any() {
        bald_arm_mapping::map_stubs(
            &mut layout,
            plan.build_inputs.storage,
            (files, resolution),
            !plan.build_options.assign.strip_all || plan.build_options.assign.emit_relocs,
        );
        return Ok(layout);
    }
    while patches.scan(files, ErrataLayout::of(&layout, resolution), errata)? {
        let prepared = match retained.take(&mut layout, plan.build_inputs.storage) {
            Some(prepared) => prepared,
            None => prepare(
                diagnostics,
                cache,
                &plan.build_inputs,
                &plan.build_options,
                resolution,
                &Deletions::default(),
                None,
                hints,
            )?,
        };
        let range = errata::stub_range(errata, retry.aarch64_branch_range);
        let view = ErrataLayout::of(&layout, resolution);
        patches.plan(files, view, &prepared.bin, range)?;
        let stubs = Stubs {
            islands: &veneer::Islands::default(),
            patches: &patches,
            unwind: plan.build_options.plt_unwind.then_some((
                hints.plt_unwind,
                hints.eh_count,
                plan.build_options.eh_frame_hdr,
            )),
        };
        let planning = island_build(diagnostics, cache, plan, resolution, Some(prepared), stubs, long, hints)?;
        layout = thunk_layout(diagnostics, cache, plan, resolution, (planning, long), &mut retained, &patches, hints)?;
    }
    let view = ErrataLayout::of(&layout, resolution);
    layout.relocations.erratum_patches = patches.resolve(files, view, errata.a53_843419_adr)?;
    bald_arm_mapping::map_stubs(
        &mut layout,
        plan.build_inputs.storage,
        (files, resolution),
        !plan.build_options.assign.strip_all || plan.build_options.assign.emit_relocs,
    );
    Ok(layout)
}
/// Add range-extension thunks and `patches` to the possibly stripped planning layout.
/// Which thunk plan `thunk_layout` is trying to route.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ThunkAttempt {
    /// Plan only branches that are not comfortably in range.
    SkipNear,
    /// Plan every branch; the last attempt.
    Full,
}
#[expect(clippy::too_many_arguments, reason = "Independent layout phase inputs")]
fn thunk_layout<'link>(
    diagnostics: &Diagnostics,
    cache: CacheRecorder<'link>,
    plan: &LayoutPlan<'_, 'link>,
    resolution: &mut Resolution<'link>,
    (mut planning, stripped): (Layout<'link>, bool),
    retained: &mut Retained<'link>,
    patches: &errata::Patches,
    hints: Hints,
) -> Result<Layout<'link>> {
    let files = plan.build_inputs.files;
    let storage = plan.build_inputs.storage;
    let range = if planning.target.arch.is_arm() && !bald_elf_arm::branch::has_j1j2(planning.target.arm_cpu_arch) {
        plan.retry.aarch64_branch_range.min((1 << 22) - 32)
    } else {
        plan.retry.aarch64_branch_range
    };
    // Planning first skips branches that are comfortably in range; if routing
    // that plan fails, one retry plans every branch. The inputs are unchanged
    // between attempts, so a second failure would repeat forever.
    let mut attempt = ThunkAttempt::SkipNear;
    let (veneer_plan, mut islands, mut layout, mut route) = loop {
        let skip_near = attempt == ThunkAttempt::SkipNear;
        let stub_ends = patches.stub_ends(files, &planning.sections.placements);
        let Some(veneer_plan) =
            veneer::plan(files, bald_layout_veneer_view::of(&planning, resolution), range, skip_near, &stub_ends)?
        else {
            if !stripped {
                return Ok(planning);
            }
            let stubs = Stubs {
                islands: &veneer::Islands::default(),
                patches,
                unwind: plan.build_options.plt_unwind.then_some((
                    hints.plt_unwind,
                    hints.eh_count,
                    plan.build_options.eh_frame_hdr,
                )),
            };
            let prepared = retained.take(&mut planning, storage);
            return island_build(diagnostics, cache, plan, resolution, prepared, stubs, false, hints);
        };
        let islands = veneer_plan.islands().clone();
        let stubs = Stubs {
            islands: &islands,
            patches,
            unwind: plan.build_options.plt_unwind.then_some((
                hints.plt_unwind,
                hints.eh_count,
                plan.build_options.eh_frame_hdr,
            )),
        };
        let prepared = retained.take(&mut planning, storage);
        let layout = island_build(diagnostics, cache, plan, resolution, prepared, stubs, false, hints)?;
        let view = bald_layout_veneer_view::of(&layout, resolution);
        if let Some(route) = veneer::route(files, view, range, &veneer_plan, &islands)? {
            break (veneer_plan, islands, layout, route);
        }
        attempt = match attempt {
            ThunkAttempt::SkipNear => ThunkAttempt::Full,
            ThunkAttempt::Full => {
                return Err(bald_error::internal("aarch64 thunks could not route a plan covering every branch"));
            }
        };
    };
    drop(planning);
    if let Some(shrunk) = islands.shrink_to(&route)?
        && !islands.slack_is_negligible(&route, &layout.sections.outsecs)
    {
        islands = shrunk;
        let stubs = Stubs {
            islands: &islands,
            patches,
            unwind: plan.build_options.plt_unwind.then_some((
                hints.plt_unwind,
                hints.eh_count,
                plan.build_options.eh_frame_hdr,
            )),
        };
        let prepared = retained.take(&mut layout, storage);
        layout = island_build(diagnostics, cache, plan, resolution, prepared, stubs, false, hints)?;
        let view = bald_layout_veneer_view::of(&layout, resolution);
        route = veneer::route(files, view, range, &veneer_plan, &islands)?
            .ok_or_else(|| bald_error::internal("shrinking aarch64 thunks lengthened a branch"))?;
    }
    veneer::finalize(
        &layout.sections.outsecs,
        &layout.sections.placements,
        &mut layout.relocations.veneers,
        &mut layout.relocations.veneer_route,
        &islands,
        &route,
        range,
    )?;
    if plan.build_options.plt_unwind && !islands.unwind().is_empty() {
        bald_plt_unwind::ppc64_stubs::bind(&mut layout, islands.unwind().len(), hints.eh_count)?;
    }
    Ok(layout)
}
/// Insert erratum stub groups into executable binning before thunk islands.
#[derive(Clone, Copy)]
struct Stubs<'a> {
    islands: &'a veneer::Islands,
    patches: &'a errata::Patches,
    unwind: Option<(bald_plt_unwind_types::Hints, Option<usize>, bool)>,
}
/// Lay out with `stubs` and prepared state; `strip` omits planning symbol tables.
#[expect(clippy::too_many_arguments, reason = "Independent layout phase inputs")]
fn island_build<'link>(
    diagnostics: &Diagnostics,
    cache: CacheRecorder<'link>,
    plan: &LayoutPlan<'_, 'link>,
    resolution: &mut Resolution<'link>,
    prepared: Option<Prepared<'link>>,
    stubs: Stubs<'_>,
    strip: bool,
    hints: Hints,
) -> Result<Layout<'link>> {
    let prepared = match prepared {
        Some(prepared) => prepared,
        None => prepare(
            diagnostics,
            cache,
            &plan.build_inputs,
            &plan.build_options,
            resolution,
            &Deletions::default(),
            None,
            hints,
        )?,
    };
    finish(
        diagnostics,
        cache,
        &plan.build_inputs,
        assign_options(plan, strip),
        resolution,
        prepared,
        Some(stubs),
        Deletions::default(),
    )
}
/// A layout only planned from needs no symbol tables.
fn assign_options<'a>(plan: &LayoutPlan<'a, '_>, strip: bool) -> bald_layout_assign::AssignOptions<'a> {
    bald_layout_assign::AssignOptions {
        // AArch64 thunk planning asks only branch targets' local values.
        lazy_local_values: strip && plan.retry.arch.is_aarch64(),
        strip_all: plan.build_options.assign.strip_all || strip,
        ..plan.build_options.assign
    }
}
fn relax_basic_blocks<'link>(
    diagnostics: &Diagnostics,
    cache: CacheRecorder<'link>,
    plan: &LayoutPlan<'_, 'link>,
    resolution: &mut Resolution<'link>,
    mut layout: Layout<'link>,
    hints: Hints,
) -> Result<Layout<'link>> {
    let mut cycle = RelaxationCycle::new(layout.relocations.deletions.clone());
    loop {
        let next = bald_bb_jumps::plan(plan.build_inputs.files, resolution, &layout, plan.build_inputs.folds)?;
        if next.deletions == layout.relocations.deletions {
            layout.relocations.x86_jump_flips = next.flips;
            return Ok(layout);
        }
        anyhow::ensure!(!cycle.repeats(&next.deletions), "basic-block relaxation does not converge");
        layout = build(
            diagnostics,
            cache,
            &plan.build_inputs,
            &plan.build_options,
            resolution,
            next.deletions,
            None,
            hints,
        )?;
    }
}
/// RISC-V and LoongArch plan deletions once, accounting for drift
/// (bald-layout-relax-drift), then apply them in one further layout.
#[expect(clippy::too_many_arguments, reason = "Independent layout phase inputs")]
fn relax_layout<'link>(
    diagnostics: &Diagnostics,
    cache: CacheRecorder<'link>,
    inputs: &BuildInputs<'_, 'link>,
    options: &BuildOptions<'_>,
    resolution: &mut Resolution<'link>,
    mut unrelaxed: Layout<'link>,
    hints: Hints,
    rebin: Option<(Prepared<'link>, CodeRebin<'_, 'link>)>,
    plan: impl FnOnce(&Layout<'link>, &Resolution<'link>) -> Result<Deletions>,
) -> Result<Layout<'link>> {
    let dels = plan(&unrelaxed, resolution)?;
    if dels.is_empty() {
        return Ok(unrelaxed);
    }
    if !dels.changes_size() {
        unrelaxed.relocations.deletions = dels;
        return Ok(unrelaxed);
    }
    let prepared = match rebin {
        Some((first, rebin)) if first.shape.can_rebin(inputs.files, &dels, options.scan.arch.word_size())? => rebin
            .rebin(&dels, first.bin, &mut unrelaxed.sections.merge_writes)?
            .map(|bin| Prepared { bin, shape: first.shape, jump_sites: first.jump_sites }),
        _ => None,
    };
    drop(unrelaxed);
    build(diagnostics, cache, inputs, options, resolution, dels, prepared, hints)
}
/// Lay out once: bin, shape, then assign addresses, with no stubs.
#[expect(clippy::too_many_arguments, reason = "Independent layout phase inputs")]
fn build<'link>(
    diagnostics: &Diagnostics,
    cache: CacheRecorder<'link>,
    inputs: &BuildInputs<'_, 'link>,
    options: &BuildOptions<'_>,
    resolution: &mut Resolution<'link>,
    deletions: Deletions,
    prepared: Option<Prepared<'link>>,
    hints: Hints,
) -> Result<Layout<'link>> {
    let prepared = match prepared {
        Some(prepared) => prepared,
        None => prepare(diagnostics, cache, inputs, options, resolution, &deletions, None, hints)?,
    };
    finish(diagnostics, cache, inputs, options.assign, resolution, prepared, None, deletions)
}
#[expect(clippy::too_many_arguments, reason = "Independent layout phase inputs")]
fn prepare<'link>(
    diagnostics: &Diagnostics,
    cache: CacheRecorder<'link>,
    inputs: &BuildInputs<'_, 'link>,
    options: &BuildOptions<'_>,
    resolution: &mut Resolution<'link>,
    deletions: &Deletions,
    pre: Option<PreLayout<'link>>,
    hints: Hints,
) -> Result<Prepared<'link>> {
    let base = prepare_base(diagnostics, cache, inputs, options, resolution, deletions, pre, hints)?;
    prepare_tail(diagnostics, inputs, options, resolution, base, hints.eh_count)
}
/// `prepare` up to the `.eh_frame_hdr` row count, which it leaves unapplied.
#[expect(clippy::too_many_arguments, reason = "Independent layout phase inputs")]
fn prepare_base<'link>(
    diagnostics: &Diagnostics,
    cache: CacheRecorder<'link>,
    inputs: &BuildInputs<'_, 'link>,
    options: &BuildOptions<'_>,
    resolution: &mut Resolution<'link>,
    deletions: &Deletions,
    pre: Option<PreLayout<'link>>,
    hints: Hints,
) -> Result<Prepared<'link>> {
    bald_layout_dyn_version_nodes::reset(resolution);
    let BuildInputs { kept_bin, storage, output_transaction, files, dsos, discarded, merge_roots, .. } = *inputs;
    let bin_core = options.bin_core;
    let bin_finish = options.bin_finish;
    let mut scan_options = options.scan;
    scan_options.prepare.diagnostics = Some(diagnostics);
    let dynamic_options = options.dynamic;
    bald_layout_dyn_inputs::weak::settle_dropped(
        files,
        dsos,
        resolution,
        dynamic_options.selection,
        scan_options.prepare.dynamic_undefined_weak,
    )?;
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
    let serial = rayon::current_num_threads() == 1;
    // A far-target relayout bins exactly as the first layout did.
    let reuse = |kept: &KeptBin<'link>| {
        let kept = kept.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        kept.as_ref().map(|bin| {
            let mut copy = bin.duplicate(storage);
            copy.merge_writes = bin.merge_writes.clone();
            copy
        })
    };
    if let Some(bin) = kept_bin.filter(|_| options.scan.x86_far_got.is_some()).and_then(reuse) {
        let scan_prepare = bald_layout_dyn_scan::scan_prepare(files, dsos, resolution, scan_options.prepare);
        let mut scan_prepare = scan_prepare?;
        bald_layout_build_options::exports::check(
            &mut scan_prepare,
            (files, dsos),
            resolution,
            (discarded, inputs.folds),
            (bin_finish.gc_sections, &dynamic_options),
        )?;
        let flags: Vec<u64> = bin.outsecs.secs.iter().map(|s| s.flags).collect();
        let views: Vec<(usize, usize)> = bin.placements.iter().map(|p| (p.as_ptr() as usize, p.len())).collect();
        let scanned =
            bald_layout_dyn_scan::scan_pre(files, dsos, resolution, &views, &flags, scan_options, Some(scan_prepare));
        return prepare_shape(
            diagnostics,
            inputs,
            options,
            resolution,
            deletions,
            hints,
            (bin, scanned?),
            dynamic_options,
        );
    }
    let (core, scan_prepare) = bald_join::join(
        serial,
        || match pre {
            Some(PreLayout::Core(c)) => Ok(*c),
            Some(PreLayout::Pre(pre)) => {
                let PreLayoutPrescan { class, merge } = *pre;
                bald_layout_bin_core::bin_core(
                    storage,
                    cache,
                    files,
                    discarded,
                    bin_core,
                    deletions,
                    Some(class),
                    Some(bald_layout_bin_core::MergePreparation::Deduplicated(
                        merge,
                        (options.bin_finish.gc_sections)
                            .then_some(bald_layout_bin_core::MergeGc { resolution, merge_roots }),
                    )),
                )
            }
            None => bald_layout_bin_core::bin_core(storage, cache, files, discarded, bin_core, deletions, None, None),
        },
        || bald_layout_dyn_scan::scan_prepare(files, dsos, resolution, scan_options.prepare),
    );
    let core = core?;
    let mut scan_prepare = scan_prepare?;
    bald_layout_build_options::exports::check(
        &mut scan_prepare,
        (files, dsos),
        resolution,
        (discarded, inputs.folds),
        (bin_finish.gc_sections, &dynamic_options),
    )?;
    let flags: Vec<u64> = core.outsecs.secs.iter().map(|s| s.flags).collect();
    let views: Vec<(usize, usize)> = core.placements.iter().map(|p| (p.as_ptr() as usize, p.len())).collect();
    let scan_order = bald_layout_script_merge::scan_order(
        bin_finish.script.is_some(),
        bin_finish.sframe_relocation.is_some() && core.outsecs.by_name.contains_key(&b".sframe"[..]),
        files.iter().zip(&core.placements).flat_map(|(object, places)| {
            object
                .sections
                .iter()
                .zip(places.iter())
                .map(|(header, place)| (header.sh_flags, place.out_sec.output_section().is_some()))
        }),
    );
    let (bin_res, scan_res) = bald_join::ordered(
        serial,
        scan_order,
        || bald_layout_bin::bin_finish(bin_inputs, core),
        || bald_layout_dyn_scan::scan_pre(files, dsos, resolution, &views, &flags, scan_options, Some(scan_prepare)),
    );
    let bin = bin_res?;
    // The far-target check (`bald_got_reach`) walks relocations only for an
    // image spanning most of rel32's reach or holding a large symbol value:
    // one parse found, or a label deep in a giant (debug) section.
    let large = bald_input_types::symbol_flags::SMALL_ADDRESS_LIMIT;
    if let Some(kept) = kept_bin
        && options.scan.x86_far_got.is_none()
        && options.scan.arch == Arch::X86_64
        && (files.iter().any(|file| file.symbol_features.has_large_offset())
            || bin.outsecs.secs.iter().any(|s| s.size >= large)
            || (bin.outsecs.secs.iter()).filter(|s| s.flags & SHF_ALLOC != 0).map(|s| s.size).sum::<u64>() >= 7 << 28)
    {
        let mut copy = bin.duplicate(storage);
        copy.merge_writes = bin.merge_writes.clone();
        *kept.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(copy);
    }
    prepare_shape(diagnostics, inputs, options, resolution, deletions, hints, (bin, scan_res?), dynamic_options)
}
/// `prepare_base` past binning and the relocation scan.
#[expect(clippy::too_many_arguments, reason = "Independent layout phase inputs")]
fn prepare_shape<'d, 'link>(
    diagnostics: &'d Diagnostics,
    inputs: &BuildInputs<'_, 'link>,
    options: &BuildOptions<'_>,
    resolution: &mut Resolution<'link>,
    deletions: &Deletions,
    hints: Hints,
    (mut bin, scanned): (bald_layout_bin_types::Bin<'link>, bald_layout_dyn_scan::ScanPre),
    mut dynamic_options: bald_layout_dyn_options::DynamicOptions<'d>,
) -> Result<Prepared<'link>> {
    let BuildInputs { storage, files, dsos, folds, .. } = *inputs;
    let serial = rayon::current_num_threads() == 1;
    let bin_finish = options.bin_finish;
    let scan_options = options.scan;
    let eh_frame_hdr = options.eh_frame_hdr;
    dynamic_options.output.ibt_plt |= bin.metadata.landing_pads;
    dynamic_options.output.arm_thumb = bin.metadata.arm_thumb(dynamic_options.output.arch);
    dynamic_options.info.diagnostics = Some(diagnostics);
    let shape_pre = Some(scanned);
    let scans = |state: &Resolution| {
        bald_layout_settle::scans::collect(
            diagnostics,
            files,
            state,
            &bin.placements,
            bald_eh_frame_policy::Policy {
                lld: dynamic_options.output.lld,
                pic: dynamic_options.output.pie || dynamic_options.output.shared,
                header: eh_frame_hdr,
            },
            (options.scan.arch, options.branch_sites, bin.has_eh_frame, serial),
        )
    };
    let shape_for = |access| {
        bald_layout_dyn::build_dynamic_shape(
            files,
            dsos,
            access,
            &mut bin.outsecs,
            &mut bin.script_plans,
            (&bin.placements, folds),
            dynamic_options,
            hints.relr,
            hints.auth_relr,
            shape_pre,
            deletions,
        )
    };
    let needed = &scan_options.prepare.needed.libraries;
    let inherited_nodes = !dynamic_options.output.lld
        && !dynamic_options.output.shared
        && bald_layout_dyn_version_nodes::needed(dsos, needed, resolution);
    let (shape, (eh, jump_sites)) = if inherited_nodes {
        let shape = shape_for(bald_layout_dyn_version_nodes::ResolutionAccess::Mutable(storage, resolution));
        (shape, scans(resolution))
    } else {
        bald_join::join(
            serial,
            || shape_for(bald_layout_dyn_version_nodes::ResolutionAccess::ReadOnly(resolution)),
            || scans(resolution),
        )
    };
    let mut shape = shape?;
    shape.settle_provides(resolution);
    if dynamic_options.output.arm_thumb
        && bin.metadata.arm_attributes.is_some_and(|a| !bald_elf_arm::branch::has_thumb2(a.cpu_arch))
        && (!shape.iplt.keys.is_empty()
            || shape.dyn_info.as_ref().is_some_and(|info| info.layout.plt.entries().is_some()))
    {
        return Err(bald_error::unsupported("Thumb-1 PLT/IPLT generation is not supported"));
    }
    if shape.dyn_info.as_ref().is_some_and(|info| info.layout.input_relocations.is_some()) {
        bald_layout_dyn_claims::refresh(&bin.script_plans, &mut bin.outsecs, &mut bin.placements)?;
    }
    if !dynamic_options.output.lld
        && let (Some(note), Some(info)) = (&mut bin.metadata.gnu_property, &shape.dyn_info)
    {
        bald_gnu_properties::finish_bindings(
            &mut note.value,
            bin_finish.cet.indirect_extern_access,
            !info.metadata.copies.is_empty() || info.metadata.canonical_plts.iter().next().is_some(),
        );
    }
    if scan_options.prepare.dynamic_undefined_weak == Some(false) {
        bald_layout_dyn_inputs::weak::settle(resolution, &shape.global_flags);
    }
    let mut eh = eh?;
    eh.wide_hdr = hints.wide_eh_frame_hdr;
    if options.plt_unwind {
        bald_plt_unwind::prepare(
            &mut eh,
            shape.dyn_info.as_ref(),
            files,
            &bin.outsecs.secs,
            (options.scan.arch, hints.plt_unwind),
            options.assign.finish.ppc64_power10_stubs,
        )?;
    }
    let jump_sites = jump_sites?;
    shape.eh = eh;
    Ok(Prepared { bin, shape, jump_sites })
}
/// The rest of `prepare` from the `.eh_frame_hdr` row count on: the only
/// part a settled count changes, so a relayout can replay it on a copy.
fn prepare_tail<'link>(
    diagnostics: &Diagnostics,
    inputs: &BuildInputs<'_, 'link>,
    options: &BuildOptions<'_>,
    resolution: &Resolution<'link>,
    prepared: Prepared<'link>,
    eh_count: Option<usize>,
) -> Result<Prepared<'link>> {
    let Prepared { mut bin, mut shape, jump_sites } = prepared;
    let files = inputs.files;
    let mut eh = std::mem::take(&mut shape.eh);
    (shape.eh_sec, shape.eh_hdr_sec) =
        attach_eh_frame(&mut bin.outsecs, &mut eh, options.eh_frame_hdr, resolution, eh_count);
    bald_eh_dynamic::trim(&mut shape, &mut bin.outsecs, &eh, files, &bin.placements, diagnostics)?;
    let plt = (shape.dyn_info.as_ref()).and_then(|info| info.layout.plt.entries().filter(|plt| !plt.retpoline));
    if let (Some(sframe), Some(plt)) = (bin.metadata.sframe.as_mut(), plt)
        && options.scan.arch == bald_elf_types::Arch::X86_64
    {
        if let Some(lazy) = plt.lazy {
            (sframe.value).add_x86_64_ibt_lazy(lazy, bin.outsecs.secs[lazy].size);
        }
        let size = bin.outsecs.secs[plt.code].size;
        (sframe.value).add_x86_64_plt(plt.code, size, plt.header_size, plt.entry_size, plt.ibt);
        bin.outsecs.secs[sframe.section].size = sframe.value.size();
    }
    bald_layout_bin::hosted::place_after(&mut bin);
    shape.eh = eh;
    Ok(Prepared { bin, shape, jump_sites })
}
#[expect(clippy::too_many_arguments, reason = "Independent layout phase inputs")]
fn finish<'link>(
    diagnostics: &Diagnostics,
    cache: CacheRecorder<'link>,
    inputs: &BuildInputs<'_, 'link>,
    assign: bald_layout_assign::AssignOptions<'_>,
    resolution: &mut Resolution<'link>,
    prepared: Prepared<'link>,
    stubs: Option<Stubs<'_>>,
    deletions: Deletions,
) -> Result<Layout<'link>> {
    let Prepared { mut bin, mut shape, jump_sites } = prepared;
    if let Some(stubs) = stubs {
        if let Some(proof) = &mut shape.eh.header_proof {
            proof.exact = true;
        }
        stubs.patches.apply(inputs.files, &mut bin);
        let mut groups = stubs.islands.groups();
        groups.extend(stubs.patches.stub_starts(inputs.files, &bin.placements));
        bald_arm_exidx::reserve_thunks(inputs.files, &mut bin, &groups);
        stubs.islands.apply(&mut bin);
        if let Some((hints, exact_count, header)) = stubs.unwind
            && !stubs.islands.unwind().is_empty()
        {
            bald_plt_unwind::ppc64_stubs::reserve(
                &mut shape.eh,
                stubs.islands.unwind(),
                assign.finish.ppc64_power10_stubs,
                assign.finish.arch.big_endian(),
                hints,
            )?;
            if let Some(count) = exact_count {
                shape.eh.fde_count = count;
            }
            (shape.eh_sec, shape.eh_hdr_sec) =
                attach_eh_frame(&mut bin.outsecs, &mut shape.eh, header, resolution, None);
        }
    }
    bald_layout_placement::apply_folds(&mut bin.placements, inputs.folds);
    let lazy_locals = assign.lazy_local_values && deletions.is_empty();
    let assign = bald_layout_assign::AssignOptions { lazy_local_values: lazy_locals, ..assign };
    let mut layout = assign_addresses(
        bald_layout_assign::AssignInputs {
            cache: cache.read(),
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
    )?;
    layout.relocations.jump_sites = jump_sites;
    layout.symbols.lazy_locals = lazy_locals;
    Ok(layout)
}
