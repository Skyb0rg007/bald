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

use bald_layout_errata as errata;
use bald_layout_errata::ErrataLayout;
use bald_layout_relax as relax;
use bald_layout_veneer as veneer;
use bald_reloc_scan_ppc32::calls::Calls;

use bald_aarch64_errata::Errata;

use bald_layout_bin::rebin::{CodeRebin, RelaxationCycle};
use bald_layout_build_options::{BuildOptions, build_options};

fn relax_state<'a, 'link>(
    layout: &'a Layout<'link>,
    plt: Option<&'a (dyn Fn(usize, usize) -> Option<u64> + Sync)>,
) -> relax::RelaxLayout<'a, 'link> {
    relax::RelaxLayout {
        outsecs: &layout.sections.outsecs,
        placements: &layout.sections.placements,
        values: &layout.symbols.values,
        gp_addr: layout.synthetic.gp_addr,
        tp_addr: layout.synthetic.tp_addr,
        plt,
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
    /// Cortex-A53 errata to fix; none in a relocatable link.
    errata: Errata,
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
            loongarch: (inputs.options.target.arch.is_loongarch()
                && !inputs.options.image.relocatable)
                .then_some(inputs.options.target.relax && !inputs.options.sections.emit_relocs),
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
            errata: match inputs.options.image.relocatable {
                true => Errata::default(),
                false => inputs.options.target.errata,
            },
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
    let word = plan.retry.arch.word_size();
    let relr_bytes = bald_elf_relr::encode_relr_words(&mut addrs, word).len() as u64 * word;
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
    let long = thunked(retry.arch)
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
    let errata = match retry.arch {
        Arch::Aarch64 | Arch::Aarch64Be => retry.errata,
        _ => Errata::default(),
    };
    // Relaxation passes re-bin only code, into a copy of this binning.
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
        return relax_basic_blocks(diagnostics, cache, plan, resolution, layout, relr_size_hint);
    }
    if retry.arch.is_riscv() {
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
            retained.prepared.take().zip(rebin),
            |layout, resolution| {
                let plt = veneer::SharedPlt::of(&resolution.file_globals, layout);
                let entry = plt.map(|plt| {
                    move |file, global| plt.entry(&layout.sections.outsecs, file, global)
                });
                let entry = entry
                    .as_ref()
                    .map(|entry| entry as &(dyn Fn(_, _) -> _ + Sync));
                planner.plan(relax_state(layout, entry))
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
            relr_size_hint,
            retained.prepared.take().zip(rebin),
            |layout, resolution| {
                bald_layout_relax_loongarch64::plan_layout(files, resolution, layout, relax)
            },
        );
    }
    if !thunked(retry.arch) {
        return Ok(layout);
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
        relr_size_hint,
    )?;
    if !errata.any() {
        return Ok(layout);
    }
    // Stubs move the code after them, which can make new erratum 843419
    // sequences: lay out again until a scan finds no new site.
    while patches.scan(files, ErrataLayout::of(&layout), errata)? {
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
                relr_size_hint,
            )?,
        };
        let range = retry.aarch64_branch_range;
        patches.plan(files, ErrataLayout::of(&layout), &prepared.bin, range)?;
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
            relr_size_hint,
        )?;
        layout = thunk_layout(
            diagnostics,
            cache,
            plan,
            resolution,
            (planning, long),
            &mut retained,
            &patches,
            relr_size_hint,
        )?;
    }
    layout.relocations.erratum_patches = patches.resolve(files, ErrataLayout::of(&layout))?;
    Ok(layout)
}

/// Add range-extension thunks to `planning` (stripped when the flag says
/// so), whose stubs are `patches`.
#[expect(
    clippy::too_many_arguments,
    reason = "the layout phase boundary keeps independent retry state explicit"
)]
fn thunk_layout<'link>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    cache: bald_input_cache_state::CacheRecorder<'link>,
    plan: &LayoutPlan<'_, 'link>,
    resolution: &mut Resolution<'link>,
    (mut planning, stripped): (Layout<'link>, bool),
    retained: &mut Retained<'link>,
    patches: &errata::Patches,
    relr_size_hint: u64,
) -> Result<Layout<'link>> {
    let files = plan.build_inputs.files;
    let storage = plan.build_inputs.storage;
    let range = plan.retry.aarch64_branch_range;
    // Plan every executable output section with a single forward scan. Calls
    // whose final destination is not known at the scan cursor reserve a slot
    // pessimistically, making the first thunked build grow-only and safe.
    // Branches far inside the range are left out; should one still leave it,
    // routing says so and every branch is planned instead.
    let mut skip_near = true;
    let (veneer_plan, mut islands, mut layout, mut route) = loop {
        let Some(veneer_plan) =
            veneer::plan(files, veneer_view(&planning, resolution), range, skip_near)?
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
                relr_size_hint,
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
            relr_size_hint,
        )?;
        if let Some(route) =
            veneer::route(files, veneer_view(&layout, resolution), range, &veneer_plan)?
        {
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
            relr_size_hint,
        )?;
        route = veneer::route(files, veneer_view(&layout, resolution), range, &veneer_plan)?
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
    // A ppc64 thunk that saves r2 then branches must reach with that branch,
    // and a Power10 thunk's prefixed `pla` may not cross 64 bytes.
    let unwritable = |v: &&bald_layout_types::Veneer| match v.target & 3 {
        1 => v.address % 64 == 60,
        2 => ((v.target & !(1 << 63 | 3)) as i64 - (v.address + 4) as i64).abs() >= 1 << 25,
        _ => false,
    };
    if layout.target.arch.is_ppc64()
        && let Some(bad) = layout.relocations.veneers.iter().find(unwritable)
    {
        return Err(bald_error::unsupported(format!(
            "cannot write the ppc64 thunk at {:#x} (to {:#x})",
            bad.address, bad.target
        )));
    }
    Ok(layout)
}

/// Targets whose calls may need range-extension thunks.
fn thunked(arch: Arch) -> bool {
    arch.is_aarch64() || arch.is_arm() || arch.is_ppc64() || arch == Arch::Ppc32
}

fn veneer_view<'view, 'link>(
    layout: &'view Layout<'link>,
    resolution: &'view Resolution<'link>,
) -> veneer::VeneerLayout<'view, 'link> {
    let (dynamic, arch) = (layout.dynamic.info.as_ref(), layout.target.arch);
    veneer::VeneerLayout {
        outsecs: &layout.sections.outsecs,
        placements: &layout.sections.placements,
        values: &layout.symbols.values,
        arm: arch.is_arm().then(|| bald_elf_arm::branch::BranchContext {
            plt: (layout.dynamic.info.as_ref())
                .and_then(|dynamic| dynamic.layout.plt)
                .map(|plt| &layout.sections.outsecs[plt.code.index()])
                .map_or((0, 0), |plt| (plt.addr, plt.addr + plt.size)),
            shared: layout.dynamic.shared,
        }),
        ppc32: (arch == Arch::Ppc32).then(|| Calls::of(resolution, layout)),
        shared_plt: veneer::SharedPlt::of(&resolution.file_globals, layout),
        ppc64: arch.is_ppc64().then(|| {
            bald_ppc64_calls::Calls::new(
                resolution,
                &layout.symbols.values,
                &layout.relocations.global_flags,
                layout.dynamic.shared,
                &layout.sections.outsecs,
                dynamic.and_then(|dynamic| {
                    let plt = dynamic.layout.plt?;
                    let code = &layout.sections.outsecs[plt.code.index()];
                    Some((code.addr + plt.header_size, &dynamic.metadata.plt_map))
                }),
                layout.target.arch == Arch::Ppc64V1,
            )
        }),
    }
}

/// Binning and shape kept for aarch64 retries.
struct Retained<'link> {
    prepared: Option<Prepared<'link>>,
    /// Erratum passes may need it again: hand out copies.
    keep: bool,
}

impl<'link> Retained<'link> {
    /// The state for the build replacing `replaced`, if still retained.
    /// Copies carry no merge write plan, so the replaced layout's moves in:
    /// copying every placement again for the rare shrink retry of a thunked
    /// link cost more than preparing that retry from scratch.
    fn take(
        &mut self,
        replaced: &mut Layout<'link>,
        storage: &'link LinkStorage,
    ) -> Option<Prepared<'link>> {
        let mut prepared = match self.keep {
            true => self.prepared.as_ref()?.duplicate(storage),
            false => self.prepared.take()?,
        };
        prepared.bin.merge_writes = std::mem::take(&mut replaced.sections.merge_writes);
        Some(prepared)
    }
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
    diagnostics: &bald_args_diagnostics::Diagnostics,
    cache: bald_input_cache_state::CacheRecorder<'link>,
    plan: &LayoutPlan<'_, 'link>,
    resolution: &mut Resolution<'link>,
    prepared: Option<Prepared<'link>>,
    stubs: Stubs<'_>,
    strip: bool,
    relr_size_hint: u64,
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
            relr_size_hint,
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
    rebin: Option<(Prepared<'link>, CodeRebin<'_, 'link>)>,
    mut plan: impl FnMut(&Layout<'link>, &Resolution<'link>) -> Result<Deletions>,
) -> Result<Layout<'link>> {
    let mut dels = plan(&unrelaxed, resolution)?;
    if dels.is_empty() {
        return Ok(unrelaxed);
    }
    let mut fingerprint = dels.fingerprint();
    let mut cycle = RelaxationCycle::new(fingerprint);
    let mut previous = unrelaxed;
    loop {
        let prepared = match &rebin {
            Some((first, rebin)) => rebin
                .rebin(&dels, &first.bin, &mut previous.sections.merge_writes)?
                .map(|bin| Prepared {
                    bin,
                    shape: first.shape.clone(),
                }),
            None => None,
        };
        let layout = build(
            diagnostics,
            cache,
            inputs,
            options,
            resolution,
            dels,
            prepared,
            relr_size_hint,
        )?;
        let next = plan(&layout, resolution)?;
        let next_fingerprint = next.fingerprint();
        if next_fingerprint == fingerprint && next == layout.relocations.deletions {
            return Ok(layout);
        }
        previous = layout;
        anyhow::ensure!(
            !cycle.repeats(&next_fingerprint),
            "relaxation does not converge: deletion plans form a cycle"
        );
        (dels, fingerprint) = (next, next_fingerprint);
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

/// Lay out once: bin, shape, then assign addresses, with no stubs.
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
    deletions: Deletions,
    prepared: Option<Prepared<'link>>,
    relr_size_hint: u64,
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
            relr_size_hint,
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
    stubs: Option<Stubs<'_>>,
    deletions: Deletions,
) -> Result<Layout<'link>> {
    let Prepared { mut bin, shape } = prepared;
    if let Some(stubs) = stubs {
        stubs.patches.apply(inputs.files, &mut bin);
        stubs.islands.apply(&mut bin);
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
    fn final_elf_program_header_count_stops_before_pn_xnum() {
        assert!(validate_elf_program_header_count(u64::from(u16::MAX) - 1).is_ok());
        assert!(validate_elf_program_header_count(u64::from(u16::MAX)).is_err());
    }
}
