//! Order sections into segments, assign addresses and file offsets, place TLS,
//! resolve symbol values, and assemble the final Layout.
use anyhow::Result;
use bald_aarch64_errata_types::Errata;
use bald_args_diagnostics::Diagnostics;
use bald_elf_types::{Arch, SHF_ALLOC};
use bald_error::{ErrorKind, ResultExt as _};
use bald_input_cache_state::CacheRecorder;
use bald_input_storage::LinkStorage;
use bald_input_types::{FileRef, SectionFold};
use bald_layout_assign::assign_addresses;
use bald_layout_bin::rebin::{CodeRebin, RelaxationCycle};
use bald_layout_bin_types::{PreLayout, PreLayoutPrescan};
use bald_layout_build_options::{BuildOptions, build_options};
use bald_layout_errata as errata;
use bald_layout_errata::ErrataLayout;
use bald_layout_merge_types::{MergeRoot, OutputSectionId};
use bald_layout_options::Options;
use bald_layout_placement::Deletions;
use bald_layout_relax as relax;
use bald_layout_retain::{Prepared, Retained};
use bald_layout_settle::SizeHints as Hints;
use bald_layout_types::Layout;
use bald_layout_veneer as veneer;
use bald_resolve_types::Resolution;
use rayon::prelude::*;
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
    /// A script or an address option fixes where some sections go, so code
    /// shrinking need not move what follows it (see bald-layout-relax-drift).
    pinned: bool,
    optimize_bb_jumps: bool,
    aarch64_branch_range: i64,
    /// Errata to fix, and ARM's `--[no-]fix-cortex-a8` (None: by arch).
    errata: Errata,
    cortex_a8: Option<bool>,
}
struct LayoutPlan<'a, 'link> {
    build_inputs: BuildInputs<'a, 'link>,
    build_options: BuildOptions<'a>,
    retry: RetryOptions,
}
#[expect(clippy::wildcard_enum_match_arm)]
fn layout_plan<'a, 'opts, 'link>(inputs: LayoutInputs<'a, 'opts, 'link>) -> LayoutPlan<'a, 'link>
where
    'opts: 'a,
{
    let (relocatable, target) = (inputs.options.image.relocatable, &inputs.options.target);
    let (errata, cortex_a8) =
        errata::requested(relocatable, target.errata, target.arm.fix_cortex_a8);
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
            loongarch: (inputs.options.target.arch.is_loongarch()
                && !inputs.options.image.relocatable)
                .then_some(inputs.options.target.relax && !inputs.options.sections.emit_relocs),
            pinned: inputs.options.script.sections.is_some()
                || !inputs.options.script.section_start.is_empty()
                || inputs.options.image.control.rodata_segment.is_some()
                || inputs.options.image.control.ldata_segment.is_some(),
            optimize_bb_jumps: inputs.options.target.optimize_bb_jumps
                && !inputs.options.image.relocatable,
            aarch64_branch_range: match inputs.options.target.arch {
                Arch::Arm | Arch::ArmBe => inputs
                    .options
                    .target
                    .aarch64_branch_range
                    .min(bald_elf_arm::branch::THUNK_RANGE),
                // A PowerPC `bl` reaches ±32 MiB.
                arch if arch.is_ppc64() || arch == Arch::Ppc32 => {
                    inputs.options.target.aarch64_branch_range.min(1 << 25)
                }
                _ => inputs.options.target.aarch64_branch_range,
            },
            errata,
            cortex_a8,
        },
    }
}
/// Layout entry. With `-z pack-relative-relocs`, relative dynamic relocations
/// pack into `.relr.dyn`, whose encoded size depends on the addresses its own
/// size shifts. Pass 1 sizes it 0; later passes lay out again until the
/// encoding fits. Aligned sections absorb the shift unevenly, so the count can
/// change and even oscillate: as in lld, the section only grows and the writer
/// pads it with no-op bitmap words. The size hint is explicit pass state, so
/// the shared `LayoutInputs` stays immutable and independent layout
/// computations cannot interfere. Without RELR it is one `compute_inner` call.
pub fn compute<'link>(
    diagnostics: &Diagnostics,
    cache: CacheRecorder<'link>,
    inputs: LayoutInputs<'_, '_, 'link>,
    resolution: &mut Resolution<'link>,
    pre: Option<PreLayout<'link>>,
) -> bald_error::Result<Layout<'link>> {
    let branch_to_branch =
        inputs.options.target.branch_to_branch && !inputs.options.image.relocatable;
    let (files, relax) = (inputs.files, inputs.options.target.relax);
    let malformed = ErrorKind::MalformedInput;
    let mut layout =
        compute_impl(diagnostics, cache, inputs, resolution, pre, None).with_kind(malformed)?;
    // GOT loads relaxed out of reach keep their slots after all.
    let mut far = rustc_hash::FxHashSet::default();
    while bald_got_reach::extend_far_targets(files, resolution, &layout, relax, &mut far)
        .with_kind(malformed)?
    {
        drop(layout);
        layout = compute_impl(diagnostics, cache, inputs, resolution, None, Some(&far))
            .with_kind(malformed)?;
    }
    if branch_to_branch || !layout.relocations.x86_jump_flips.is_empty() {
        bald_branch_chain::optimize(files, resolution, &mut layout, branch_to_branch)
            .with_kind(ErrorKind::MalformedInput)?;
    }
    if inputs.options.target.arch.is_riscv() {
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
    pre: Option<PreLayout<'link>>,
    far_got: Option<&rustc_hash::FxHashSet<bald_got_types::GotTarget>>,
) -> Result<Layout<'link>> {
    let pack_relative_relocs = inputs.options.dynamic.pack_relative_relocs;
    let mut plan = layout_plan(inputs);
    plan.build_options.scan.x86_far_got = far_got;
    let retry = plan.retry;
    if pack_relative_relocs
        && !retry.arch.calls_need_thunks()
        && !retry.arch.is_riscv()
        && retry.loongarch.is_none()
        && !(retry.arch == Arch::X86_64 && retry.optimize_bb_jumps)
    {
        // Single-pass targets: only `.relr.dyn`'s size differs between the
        // passes, and nothing before address assignment reads it, so pass 2
        // reuses pass 1's binning and shape (it re-binned from scratch).
        let (b, o, d) = (&plan.build_inputs, &plan.build_options, Deletions::default);
        let mut prepared = prepare(diagnostics, cache, b, o, resolution, &d(), pre, Hints::NONE)?;
        let relr = (prepared.shape.dyn_info.as_ref()).and_then(|d| d.layout.relr_dyn_sec);
        let finish_with = |prepared, strip, res: &mut Resolution<'link>| {
            finish(
                diagnostics,
                cache,
                b,
                assign_options(&plan, strip),
                res,
                prepared,
                None,
                d(),
            )
        };
        let Some(relr) = relr else {
            let layout = finish_with(prepared, false, resolution)?;
            return settle(diagnostics, cache, &plan, resolution, layout, None);
        };
        let planning = finish_with(prepared.duplicate(b.storage), true, resolution)?;
        let size = bald_reloc::relr_size(b.files, resolution, &planning, retry.arch.word_size())?;
        prepared.bin.outsecs.secs[relr].size = size;
        let layout = finish_with(prepared, false, resolution)?;
        return settle(diagnostics, cache, &plan, resolution, layout, Some(relr));
    }
    let l0 = compute_inner(diagnostics, cache, &plan, resolution, pre, Hints::NONE)?;
    let relr = (l0.dynamic.info.as_ref()).and_then(|d| d.layout.relr_dyn_sec);
    let relr = relr.filter(|_| pack_relative_relocs);
    settle(diagnostics, cache, &plan, resolution, l0, relr)
}
/// Size `.relr.dyn` and `.eh_frame_hdr` from `layout`'s addresses, laying
/// out again (from scratch: pass 1 consumed `pre`) until they fit.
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
        compute_inner(diagnostics, cache, plan, res, None, hints)
    })
}
fn compute_inner<'link>(
    diagnostics: &Diagnostics,
    cache: CacheRecorder<'link>,
    plan: &LayoutPlan<'_, 'link>,
    resolution: &mut Resolution<'link>,
    pre: Option<PreLayout<'link>>,
    hints: Hints,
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
        hints,
    )?;
    // Thunk retries reuse binning and shape. Only an image at least half a
    // branch range long can contain an out-of-range call.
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
    // Erratum stubs take another build whenever a site exists, and possibly
    // several, so a long link keeps its copy of the binning and copies it
    // each time. A short one bins again only once a scan finds a site: most
    // find none, and copying for them cost more than the scan.
    let errata = errata::selected(retry.arch, retry.errata, retry.cortex_a8);
    // The relaxed layout re-bins only code, into a copy of this binning.
    let rebin = ((retry.arch.is_riscv() && retry.relax) || retry.loongarch.is_some())
        .then(|| {
            let b = &plan.build_inputs;
            let o = &plan.build_options;
            CodeRebin::new(
                b.storage,
                cache,
                files,
                b.discarded,
                o.bin_core,
                &o.bin_finish,
            )
        })
        .flatten();
    let mut retained = Retained {
        prepared: (long || rebin.is_some()).then(|| prepared.duplicate(plan.build_inputs.storage)),
        keep: errata.any(),
    };
    // A layout retained for thunk planning only needs addresses; the
    // thunked (or, without out-of-range calls, repeated) build emits the
    // symbol tables.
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
    // R_RISCV_ALIGN padding shrinks even under --no-relax, as in GNU ld and
    // lld; only the optional relaxations are off then.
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
                let entry = plt.map(|plt| {
                    move |file, global| plt.entry(&layout.sections.outsecs, file, global)
                });
                let entry = entry
                    .as_ref()
                    .map(|entry| entry as &(dyn Fn(_, _) -> _ + Sync));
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
                bald_layout_relax_loongarch64::plan_layout(
                    files,
                    resolution,
                    layout,
                    relax,
                    retry.pinned,
                )
            },
        );
    }
    if !retry.arch.calls_need_thunks() {
        return Ok(layout);
    }
    // Island builds start from the retained binning: size `.relr.dyn` there
    // from this layout. `settle_relr` grows it if the islands' shift needs.
    let relr = layout
        .dynamic
        .info
        .as_ref()
        .and_then(|d| d.layout.relr_dyn_sec);
    if let (Some(relr), Some(prepared), 0) = (relr, retained.prepared.as_mut(), hints.relr) {
        let word = retry.arch.word_size();
        prepared.bin.outsecs.secs[relr].size =
            bald_reloc::relr_size(plan.build_inputs.files, resolution, &layout, word)?;
    }
    let mut patches = errata::Patches::default();
    let mut layout = thunk_layout(
        diagnostics,
        cache,
        plan,
        resolution,
        (layout, long),
        &mut retained,
        &patches,
        hints,
    )?;
    let errata = errata::settled(errata, retry.cortex_a8, layout.target.arm_v7a);
    if !errata.any() {
        bald_arm_mapping::map_stubs(
            &mut layout,
            plan.build_inputs.storage,
            plan.build_options.assign.discard_locals,
        );
        return Ok(layout);
    }
    // Stubs move the code after them, which can make new erratum 843419
    // sequences: lay out again until a scan finds no new site.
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
        };
        let planning = island_build(
            diagnostics,
            cache,
            plan,
            resolution,
            Some(prepared),
            stubs,
            long,
            hints,
        )?;
        layout = thunk_layout(
            diagnostics,
            cache,
            plan,
            resolution,
            (planning, long),
            &mut retained,
            &patches,
            hints,
        )?;
    }
    let view = ErrataLayout::of(&layout, resolution);
    layout.relocations.erratum_patches = patches.resolve(files, view, errata.a53_843419_adr)?;
    let discard = plan.build_options.assign.discard_locals;
    bald_arm_mapping::map_stubs(&mut layout, plan.build_inputs.storage, discard);
    Ok(layout)
}
/// Add range-extension thunks to `planning` (stripped when the flag says
/// so), whose stubs are `patches`.
#[expect(
    clippy::too_many_arguments,
    reason = "the layout phase boundary keeps independent retry state explicit"
)]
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
    let range = if planning.target.arch.is_arm()
        && !bald_elf_arm::branch::has_j1j2(planning.target.arm_cpu_arch)
    {
        plan.retry.aarch64_branch_range.min((1 << 22) - 32)
    } else {
        plan.retry.aarch64_branch_range
    };
    // Plan every executable output section with a single forward scan. Calls
    // whose final destination is not known at the scan cursor reserve a slot
    // pessimistically, making the first thunked build grow-only and safe.
    // Branches far inside the range are left out; should one still leave it,
    // routing says so and every branch is planned instead.
    let mut skip_near = true;
    let (veneer_plan, mut islands, mut layout, mut route) = loop {
        let stub_ends = patches.stub_ends(files, &planning.sections.placements);
        let Some(veneer_plan) = veneer::plan(
            files,
            bald_layout_veneer_view::of(&planning, resolution),
            range,
            skip_near,
            &stub_ends,
        )?
        else {
            // Every branch reaches: finish the stripped planning layout for real.
            if !stripped {
                return Ok(planning);
            }
            let stubs = Stubs {
                islands: &veneer::Islands::default(),
                patches,
            };
            let prepared = retained.take(&mut planning, storage);
            return island_build(
                diagnostics,
                cache,
                plan,
                resolution,
                prepared,
                stubs,
                false,
                hints,
            );
        };
        let islands = veneer_plan.islands().clone();
        let stubs = Stubs {
            islands: &islands,
            patches,
        };
        let prepared = retained.take(&mut planning, storage);
        let layout = island_build(
            diagnostics,
            cache,
            plan,
            resolution,
            prepared,
            stubs,
            false,
            hints,
        )?;
        let view = bald_layout_veneer_view::of(&layout, resolution);
        if let Some(route) = veneer::route(files, view, range, &veneer_plan, &islands)? {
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
        let stubs = Stubs {
            islands: &islands,
            patches,
        };
        let prepared = retained.take(&mut layout, storage);
        layout = island_build(
            diagnostics,
            cache,
            plan,
            resolution,
            prepared,
            stubs,
            false,
            hints,
        )?;
        let view = bald_layout_veneer_view::of(&layout, resolution);
        route = veneer::route(files, view, range, &veneer_plan, &islands)?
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
/// What a build inserts into executable output sections: erratum stub
/// groups into the binning, then thunk islands.
#[derive(Clone, Copy)]
struct Stubs<'a> {
    islands: &'a veneer::Islands,
    patches: &'a errata::Patches,
}
/// Lay out again with `stubs`, from `prepared` binning and shape when
/// available. `strip` omits the symbol tables of a planning layout.
#[expect(
    clippy::too_many_arguments,
    reason = "the layout phase boundary keeps independent retry state explicit"
)]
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
fn assign_options<'a>(
    plan: &LayoutPlan<'a, '_>,
    strip: bool,
) -> bald_layout_assign::AssignOptions<'a> {
    bald_layout_assign::AssignOptions {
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
            next.deletions,
            None,
            hints,
        )?;
    }
}
/// RISC-V and LoongArch plan deletions once, accounting for drift
/// (bald-layout-relax-drift), then apply them in one further layout.
#[expect(
    clippy::too_many_arguments,
    reason = "the layout phase boundary keeps independent retry state explicit"
)]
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
        Some((first, rebin))
            if first
                .shape
                .can_rebin(inputs.files, &dels, options.scan.arch.word_size())? =>
        {
            rebin
                .rebin(&dels, first.bin, &mut unrelaxed.sections.merge_writes)?
                .map(|bin| Prepared {
                    bin,
                    shape: first.shape,
                    jump_sites: first.jump_sites,
                })
        }
        _ => None,
    };
    drop(unrelaxed);
    build(
        diagnostics,
        cache,
        inputs,
        options,
        resolution,
        dels,
        prepared,
        hints,
    )
}
/// Lay out once: bin, shape, then assign addresses, with no stubs.
#[expect(
    clippy::too_many_arguments,
    reason = "the layout phase boundary keeps independent retry state explicit"
)]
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
        None => prepare(
            diagnostics,
            cache,
            inputs,
            options,
            resolution,
            &deletions,
            None,
            hints,
        )?,
    };
    finish(
        diagnostics,
        cache,
        inputs,
        options.assign,
        resolution,
        prepared,
        None,
        deletions,
    )
}
#[expect(
    clippy::too_many_arguments,
    reason = "the layout phase boundary keeps independent retry state explicit"
)]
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
    let mut scan_options = options.scan;
    scan_options.prepare.diagnostics = Some(diagnostics);
    let mut dynamic_options = options.dynamic;
    let eh_frame_hdr = options.eh_frame_hdr;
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
    // The relocation scan reads only each placement's `out_sec` and the
    // output flags; binning's tail changes offsets/sizes and appends sections,
    // never those fields of existing ones. Snapshot the flags, hand the scan
    // arena-stable placement views to run both concurrently.
    // Prepare dynamic symbols with binning; only the relocation walk waits for placements.
    let serial = rayon::current_num_threads() == 1;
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
                        (options.bin_finish.gc_sections).then_some(bald_layout_bin_core::MergeGc {
                            resolution,
                            merge_roots,
                        }),
                    )),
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
    if bin_finish.gc_sections
        && !scan_options.prepare.shared
        && !scan_options.prepare.export_dynamic
    {
        scan_prepare.check_collected_exports(files, resolution, discarded, inputs.folds)?;
    }
    let flags: Vec<u64> = core.outsecs.secs.iter().map(|s| s.flags).collect();
    let views: Vec<(usize, usize)> = core
        .placements
        .iter()
        .map(|p| (p.as_ptr() as usize, p.len()))
        .collect();
    let (bin_res, scan_res) = bald_join::join(
        serial,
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
    dynamic_options.output.ibt_plt |= bin.metadata.landing_pads;
    dynamic_options.output.arm_thumb = bin.metadata.arm_thumb(dynamic_options.output.arch);
    dynamic_options.info.diagnostics = Some(diagnostics);
    let shape_pre = Some(scan_res?);
    // Dynamic sizing and read-only unwind/jump scans run in parallel.
    // Publish local weak bindings only after those readers join.
    let has_eh_frame = bin.has_eh_frame;
    let (shape, (eh, jump_sites)) = bald_join::join(
        serial,
        || {
            bald_layout_dyn::build_dynamic_shape(
                files,
                dsos,
                resolution,
                &mut bin.outsecs,
                &bin.placements,
                dynamic_options,
                hints.relr,
                shape_pre,
                deletions,
            )
        },
        || {
            bald_join::join(
                serial,
                || {
                    if has_eh_frame {
                        bald_eh_frame::collect(diagnostics, files, resolution, &bin.placements)
                    } else {
                        Ok(Default::default())
                    }
                },
                || -> Result<Vec<_>> {
                    let arch = options.scan.arch;
                    let targets = || {
                        (files.par_iter().zip(&bin.placements))
                            .map(|(obj, placements)| {
                                bald_reloc::has_jump_target(arch, obj, placements)
                            })
                            .try_reduce(|| false, |a, b| Ok(a || b))
                    };
                    if !options.branch_sites || !targets()? {
                        return Ok(Vec::new());
                    }
                    (files.par_iter().zip(&bin.placements))
                        .map(|(obj, placements)| {
                            bald_reloc::jump_sites(options.scan.arch, obj, placements)
                        })
                        .collect()
                },
            )
        },
    );
    let mut shape = shape?;
    if !dynamic_options.output.lld
        && let (Some(note), Some(info)) = (&mut bin.metadata.gnu_property, &shape.dyn_info)
    {
        bald_gnu_properties::finish_bindings(
            &mut note.value,
            bin_finish.cet.indirect_extern_access,
            !info.metadata.copies.is_empty()
                || info.metadata.canonical_plts.iter().next().is_some(),
        );
    }
    if scan_options.prepare.dynamic_undefined_weak == Some(false) {
        bald_layout_dyn_inputs::weak::settle(resolution, &shape.global_flags);
    }
    let mut eh = eh?;
    eh.wide_hdr = hints.wide_eh_frame_hdr;
    let jump_sites = jump_sites?;
    (shape.eh_sec, shape.eh_hdr_sec) =
        bald_layout_dyn::attach_eh_frame(&mut bin.outsecs, &eh, eh_frame_hdr);
    // GNU ld describes the x86-64 PLT it writes in `.sframe`; none writes
    // a retpoline one.
    let plt = (shape.dyn_info.as_ref())
        .and_then(|info| info.layout.plt.entries().filter(|plt| !plt.retpoline));
    if let (Some(sframe), Some(plt)) = (bin.metadata.sframe.as_mut(), plt)
        && options.scan.arch == bald_elf_types::Arch::X86_64
    {
        let size = bin.outsecs.secs[plt.code].size;
        (sframe.value).add_x86_64_plt(plt.code, size, plt.header_size, plt.entry_size, plt.ibt);
        bin.outsecs.secs[sframe.section].size = sframe.value.size();
    }
    // Every linker-made section is sized now: inputs of the same name go
    // after its contents.
    bald_layout_bin::hosted::place_after(&mut bin);
    shape.eh = eh;
    Ok(Prepared {
        bin,
        shape,
        jump_sites,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "the layout phase boundary keeps independent retry state explicit"
)]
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
    let Prepared {
        mut bin,
        shape,
        jump_sites,
    } = prepared;
    if let Some(stubs) = stubs {
        stubs.patches.apply(inputs.files, &mut bin);
        // Before the islands go in: their positions are island-free.
        let mut groups = stubs.islands.groups();
        groups.extend(stubs.patches.stub_starts(inputs.files, &bin.placements));
        bald_arm_exidx::reserve_thunks(inputs.files, &mut bin, &groups);
        stubs.islands.apply(&mut bin);
    }
    // --icf: every phase so far treated folded sections as discarded (no
    // copy jobs, no GOT/PLT demands, duplicate FDEs dropped). From here on
    // their symbols must resolve INTO the representative: overwrite each
    // folded placement with its representative's, so address assignment,
    // symbol values, and the symtab writers need no fold awareness at all.
    // Representatives are never themselves folded, so order is free.
    bald_layout_placement::apply_folds(&mut bin.placements, inputs.folds);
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
    Ok(layout)
}
