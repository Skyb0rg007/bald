//! ELF linker-driver orchestration and shared backend dispatch.

use anyhow::Result;
use bald_args_common::IcfArg;
use bald_args_elf::LinkArgs;
use bald_elf_driver_inputs::{append_dependent_libraries, expand_undefined_globs};
use bald_elf_driver_state::{PreparedLink, TwoStagePlan};
use bald_elf_estimate::{InputEstimate, input_bytes_estimate};
#[cfg(test)]
use bald_elf_estimate::{
    SMALL_DYNAMIC_MAX_DIRECT_BYTES, archive_rescue_estimate, is_small_dynamic_link,
};
use bald_elf_finish::finish_link_expanded;
use bald_elf_memory::{build_primed_route_pool, compact_wide_arena, start_layout_prepopulate};
#[cfg(test)]
use bald_elf_memory::{
    compact_archive_prepopulate_mib, compact_gc_prepopulate_mib, early_sparse_prepopulate_mib,
    late_sparse_prepopulate_mib, layout_prepopulate_input_bytes, layout_prepopulate_mib,
    layout_prepopulate_mib_for_shape, moderate_gc_prepopulate_mib_for_shape,
};
use bald_elf_reports::{
    ExtractionReports, loaded_unit_name, raw_unit_name, write_extraction_reports,
};
use bald_fast_relink::complete_fast_relink;
use bald_fast_relink_cache::recent_fast_relink;
use bald_fast_relink_probe::cached_fast_relink;
use bald_input as input;
use bald_input_cache_state as input_cache;
use bald_input_load::InputContext;
use bald_input_materialize as input_materialize;
use bald_input_types as input_types;
use bald_link_lto as lto;
use bald_output_io::{LayoutPrepopulate, OutputTransaction};
use bald_pool as pool;
use bald_resolve_extract as resolve;
use bald_route as route;
use bald_timing::Timer;
use rayon::prelude::*;

fn two_stage_plan(
    requested_threads: Option<usize>,
    runtime: LinkRuntime<'_>,
    forced_bootstrap_workers: Option<usize>,
    automatic_route: Option<pool::AutomaticRoute>,
) -> Result<Option<TwoStagePlan>> {
    if let Some(bootstrap_workers) = forced_bootstrap_workers {
        return Ok(Some(TwoStagePlan {
            bootstrap_workers,
            post_workers: pool::threads(runtime.workers, requested_threads),
            lifecycle: runtime.route.pool_lifecycle()?,
            late_post: None,
        }));
    }
    Ok(automatic_route.map(|plan| TwoStagePlan {
        bootstrap_workers: plan.bootstrap_workers,
        post_workers: plan.post_workers,
        lifecycle: if pool::allows_automatic_route(runtime.workers, requested_threads) {
            route::PoolLifecycle::Precreated
        } else {
            route::PoolLifecycle::Fresh
        },
        late_post: plan.late_post,
    }))
}

/// Invocation-level values used by worker and workload-routing decisions.
#[derive(Clone, Copy)]
pub struct LinkRuntime<'a> {
    pub workers: bald_env::WorkerConfig,
    pub route: &'a route::Config,
}

/// Decisions made before the ELF driver takes ownership of execution.
#[derive(Clone, Copy)]
pub struct LinkExecution<'a> {
    pub runtime: LinkRuntime<'a>,
    pub layout_tuning: bald_layout_options::Tuning,
    pub defer_pool: bool,
    pub input_estimate: Option<InputEstimate>,
    pub route_bootstrap_workers: Option<usize>,
    pub automatic_route: Option<pool::AutomaticRoute>,
}

pub fn link<'arg: 'link, 'link>(
    input_context: &InputContext<'link>,
    diagnostics: &bald_args_diagnostics::Diagnostics,
    output_transaction: &OutputTransaction,
    args: &LinkArgs<'_, 'arg>,
    timer: &mut Timer,
    execution: LinkExecution<'_>,
) -> Result<()> {
    let LinkExecution {
        runtime,
        layout_tuning,
        defer_pool,
        input_estimate,
        route_bootstrap_workers,
        automatic_route,
    } = execution;
    let automatic_route_deferred = input_estimate.is_none();
    // Warm-relink hash cache: load the previous link's parse-derived name
    // hashes (validated per file — see bald_input::cache) so unchanged
    // inputs skip the biggest single CPU block of the link. The refreshed
    // cache is written by the teardown child after the parent is released.
    input_cache::set_incremental(
        input_context.cache(),
        args.incremental && !args.common.relocatable && args.common.icf == IcfArg::None,
    );

    // Side outputs make an invocation the null path can't reproduce by
    // doing nothing; a link that produces them never stores a null key.
    if args.common.map_file.is_some()
        || args.print_map
        || args.separate_debug_file.is_some()
        || args.gdb_index
    {
        input_cache::veto_null(input_context.cache());
    }

    // After one successful warm relink, a cached automatic route uses its
    // retained post pool for the parallel stat proof and defers the four-worker
    // expansion pool until a `Full` verdict. Repeated null/patch links then
    // avoid an unused pool; every full link clears the hint so ordinary
    // edit-and-relink work retains its established ordering. Missing caches,
    // first warm checks, and forced experiments also retain that ordering.
    if let Some(estimate) = input_estimate
        && let Some(plan) = two_stage_plan(
            args.common.threads,
            runtime,
            route_bootstrap_workers,
            automatic_route,
        )?
    {
        let defer_bootstrap = automatic_route.is_some()
            && route_bootstrap_workers.is_none()
            && pool::allows_automatic_route(runtime.workers, args.common.threads)
            && recent_fast_relink(input_context.cache());
        let fast_relink_check = if defer_bootstrap {
            FastRelinkCheck::PrecreatedPostPool
        } else {
            FastRelinkCheck::BootstrapPool
        };
        return link_full_two_stage(
            input_context,
            diagnostics,
            output_transaction,
            args,
            timer,
            TwoStageExecution {
                runtime,
                layout_tuning,
                input_estimate: estimate,
                compact_wide_arena: compact_wide_arena(
                    args.common.inputs.len(),
                    estimate,
                    plan.bootstrap_workers,
                ),
                plan,
                fast_relink_check,
            },
        );
    }

    // The fast-relink check: a null link when nothing changed (stat sweep +
    // content re-verification of timestamp churn), or a shape-preserving
    // patch when changed objects drifted only in relocation-free bytes.
    // Both cost milliseconds where the full link costs tens to hundreds;
    // a patch that fails midway falls through to the full link, which
    // rewrites the output from scratch.
    if let Some(result) = complete_fast_relink(
        input_context.cache(),
        cached_fast_relink(input_context.cache(), &args.common.inputs),
        &args.common.output,
        output_transaction,
        args.common.stats,
        timer,
    ) {
        return result;
    }
    // The fast path declined, so the link is real: the pool is worth its
    // cost from here on.
    let input_estimate = input_estimate.unwrap_or_else(|| {
        input_bytes_estimate(
            &args.common.inputs,
            route_bootstrap_workers.is_none()
                && pool::allows_automatic_route(runtime.workers, args.common.threads),
        )
    });
    let automatic_route = if automatic_route_deferred
        && route_bootstrap_workers.is_none()
        && !input_estimate.small_dynamic_link
    {
        pool::automatic_route(
            runtime.workers,
            args.common.threads,
            args.common.inputs.len(),
            input_estimate.bytes,
        )
    } else {
        automatic_route
    };
    if let Some(plan) = two_stage_plan(
        args.common.threads,
        runtime,
        route_bootstrap_workers,
        automatic_route,
    )? {
        return link_full_two_stage(
            input_context,
            diagnostics,
            output_transaction,
            args,
            timer,
            TwoStageExecution {
                runtime,
                layout_tuning,
                input_estimate,
                compact_wide_arena: compact_wide_arena(
                    args.common.inputs.len(),
                    input_estimate,
                    plan.bootstrap_workers,
                ),
                plan,
                fast_relink_check: FastRelinkCheck::AlreadyCompleted,
            },
        );
    }
    if defer_pool {
        let executor = pool::build_sized(
            runtime.workers,
            args.common.threads,
            args.common.inputs.len(),
            input_estimate.bytes,
            input_estimate.two_direct_files,
            input_estimate.small_dynamic_link,
        )?;
        let compact_wide_arena = compact_wide_arena(
            args.common.inputs.len(),
            input_estimate,
            executor.current_num_threads(),
        );
        return pool::install_one_shot(executor, || {
            link_full_scoped(
                input_context,
                diagnostics,
                output_transaction,
                args,
                FullLinkExecution {
                    runtime,
                    input_estimate,
                    layout_tuning,
                    compact_wide_arena,
                },
                timer,
            )
        });
    }
    let compact_wide_arena = compact_wide_arena(
        args.common.inputs.len(),
        input_estimate,
        rayon::current_num_threads(),
    );

    link_full_scoped(
        input_context,
        diagnostics,
        output_transaction,
        args,
        FullLinkExecution {
            runtime,
            input_estimate,
            layout_tuning,
            compact_wide_arena,
        },
        timer,
    )
}

#[derive(Clone, Copy)]
struct FullLinkExecution<'a> {
    runtime: LinkRuntime<'a>,
    input_estimate: InputEstimate,
    layout_tuning: bald_layout_options::Tuning,
    compact_wide_arena: bool,
}

fn link_full_scoped<'arg: 'link, 'link>(
    input_context: &InputContext<'link>,
    diagnostics: &bald_args_diagnostics::Diagnostics,
    output_transaction: &OutputTransaction,
    args: &LinkArgs<'_, 'arg>,
    execution: FullLinkExecution<'_>,
    timer: &mut Timer,
) -> Result<()> {
    // Keep the full link in one pool execution context. No jobs are spawned
    // into this outer scope; it is Rayon's public enter-the-pool operation.
    // Nested parallel operations can then enqueue directly from a worker
    // instead of injecting a fresh top-level job and blocking the main thread
    // at every phase.
    rayon::scope(|_| {
        link_full(
            input_context,
            diagnostics,
            output_transaction,
            args,
            execution,
            timer,
        )
    })
}

fn link_full<'arg: 'link, 'link>(
    input_context: &InputContext<'link>,
    diagnostics: &bald_args_diagnostics::Diagnostics,
    output_transaction: &OutputTransaction,
    args: &LinkArgs<'_, 'arg>,
    execution: FullLinkExecution<'_>,
    timer: &mut Timer,
) -> Result<()> {
    let FullLinkExecution {
        runtime,
        input_estimate,
        layout_tuning,
        compact_wide_arena,
    } = execution;
    // Phase 1: mmap and expand inputs; run LTO if any input is IR and a
    // plugin is available (splicing the plugin's machine-code objects back
    // into the input list); then parse everything in parallel.
    timer.phase("startup");
    let _compact_arena = compact_wide_arena
        .then(|| bald_input_storage::CompactArena::install_current_pool(input_context.storage()))
        .flatten();
    let workers = rayon::current_num_threads();
    let (layout_prepopulate, random_mmap_input) = start_layout_prepopulate(
        &args.common.inputs,
        &args.common.output,
        args.common.relocatable,
        args.gc_sections,
        workers,
    )?;
    input_context.set_random_mmap_input(random_mmap_input);
    let expanded = if input_estimate.prefer_known_len {
        input::expand_inputs_known_lengths_with_stats(
            input_context,
            &args.common.inputs,
            &args.common.lib_dirs,
            args.static_mode,
        )?
    } else {
        input::expand_inputs_with_stats(
            input_context,
            &args.common.inputs,
            &args.common.lib_dirs,
            args.static_mode,
        )?
    };
    timer.phase("expand");
    let mut raw = expanded.units;
    append_dependent_libraries(
        input_context,
        args.dependent_libraries,
        &args.common.inputs,
        args.static_mode,
        args.verbose,
        &args.common.lib_dirs,
        &mut raw,
    )?;
    if let Some(post_workers) = pool::expanded_refinement_workers(
        runtime.workers,
        args.common.threads,
        workers,
        args.common.inputs.len(),
        raw.len(),
        expanded.object_bytes,
    ) {
        let pool = build_primed_route_pool(post_workers)?;
        let result = pool.install(|| {
            let mut prepared = prepare_link_expanded(
                input_context,
                output_transaction,
                args,
                timer,
                raw,
                PrepareLinkPlan {
                    runtime,
                    input_estimate,
                    pool_lifecycle: route::PoolLifecycle::Fresh,
                    bootstrap_workers: workers,
                    workers: post_workers,
                    layout_prepopulate,
                },
            )?;
            if let Some(record) = &mut prepared.route_record {
                timer.exclude(|| record.observe_pool_refinement("expanded", Some(workers)));
            }
            finish_link_expanded(
                input_context,
                diagnostics,
                output_transaction,
                args,
                timer,
                layout_tuning,
                prepared,
            )
        });
        std::mem::forget(pool);
        result
    } else {
        let prepared = prepare_link_expanded(
            input_context,
            output_transaction,
            args,
            timer,
            raw,
            PrepareLinkPlan {
                runtime,
                input_estimate,
                pool_lifecycle: route::PoolLifecycle::Single,
                bootstrap_workers: workers,
                workers,
                layout_prepopulate,
            },
        )?;
        finish_link_expanded(
            input_context,
            diagnostics,
            output_transaction,
            args,
            timer,
            layout_tuning,
            prepared,
        )
    }
}

/// Two-stage ELF execution for the normal automatic router and forced sweeps.
///
/// The bootstrap pool is dropped before post-expand work begins when the
/// route changes width. A route whose bootstrap and post widths match retains
/// that pool instead of rebuilding an identical executor. Automatic links use
/// a retained precreated post pool. Forced measurement sweeps may additionally
/// select fresh or prewarmed controls. Every lifecycle prices its construction
/// in total time. The active post pool is leaked after the write, matching
/// Bald's one-shot global-pool lifecycle and keeping teardown off the critical
/// path.
#[derive(Clone, Copy)]
enum FastRelinkCheck {
    PrecreatedPostPool,
    BootstrapPool,
    AlreadyCompleted,
}

#[derive(Clone, Copy)]
struct TwoStageExecution<'a> {
    runtime: LinkRuntime<'a>,
    layout_tuning: bald_layout_options::Tuning,
    input_estimate: InputEstimate,
    compact_wide_arena: bool,
    plan: TwoStagePlan,
    fast_relink_check: FastRelinkCheck,
}

fn link_full_two_stage<'arg: 'link, 'link>(
    input_context: &InputContext<'link>,
    diagnostics: &bald_args_diagnostics::Diagnostics,
    output_transaction: &OutputTransaction,
    args: &LinkArgs<'_, 'arg>,
    timer: &mut Timer,
    execution: TwoStageExecution<'_>,
) -> Result<()> {
    let TwoStageExecution {
        runtime,
        layout_tuning,
        input_estimate,
        compact_wide_arena,
        plan,
        fast_relink_check,
    } = execution;
    // Construction and priming happen before expansion, then the post pool is
    // left idle while the fixed bootstrap pool expands inputs. An automatic
    // repeated-warm link can first use this pool for its stat proof and delay
    // only bootstrap construction until full work is known to be needed.
    let mut precreated_post_pool = match plan.lifecycle {
        route::PoolLifecycle::Precreated => Some(build_primed_route_pool(plan.post_workers)?),
        route::PoolLifecycle::Prewarmed => {
            drop(build_primed_route_pool(plan.post_workers)?);
            None
        }
        route::PoolLifecycle::Fresh => None,
        route::PoolLifecycle::Single => {
            anyhow::bail!("two-stage execution cannot start with a single-pool lifecycle")
        }
    };
    timer.phase("startup");
    if matches!(fast_relink_check, FastRelinkCheck::PrecreatedPostPool) {
        let Some(post_pool) = precreated_post_pool.as_ref() else {
            anyhow::bail!("deferred bootstrap requires a precreated post pool")
        };
        let verdict =
            post_pool.install(|| cached_fast_relink(input_context.cache(), &args.common.inputs));
        if let Some(result) = complete_fast_relink(
            input_context.cache(),
            verdict,
            &args.common.output,
            output_transaction,
            args.common.stats,
            timer,
        ) {
            if let Some(post_pool) = precreated_post_pool.take() {
                std::mem::forget(post_pool);
            }
            return result;
        }
        timer.phase("fast-relink");
    }
    let bootstrap_pool = build_primed_route_pool(plan.bootstrap_workers)?;
    let bootstrap_workers = bootstrap_pool.current_num_threads();
    // Keep bootstrap construction out of the expansion sample. In the
    // historical post-first order this also prevents Rayon's one-time process
    // initialisation from masquerading as faster expansion.
    timer.phase("bootstrap-pool");
    if matches!(fast_relink_check, FastRelinkCheck::BootstrapPool) {
        let verdict = bootstrap_pool
            .install(|| cached_fast_relink(input_context.cache(), &args.common.inputs));
        if let Some(result) = complete_fast_relink(
            input_context.cache(),
            verdict,
            &args.common.output,
            output_transaction,
            args.common.stats,
            timer,
        ) {
            // These are one-shot process resources. Teardown before the main
            // process notifies its caller would put an executor implementation
            // detail back on the null/patch critical path.
            std::mem::forget(bootstrap_pool);
            if let Some(post_pool) = precreated_post_pool.take() {
                std::mem::forget(post_pool);
            }
            return result;
        }
        timer.phase("fast-relink");
    }
    let (layout_prepopulate, random_mmap_input) = start_layout_prepopulate(
        &args.common.inputs,
        &args.common.output,
        args.common.relocatable,
        args.gc_sections,
        plan.post_workers,
    )?;
    input_context.set_random_mmap_input(random_mmap_input);
    let (_compact_arena, expanded) = bootstrap_pool.install(|| {
        let compact_arena = compact_wide_arena
            .then(|| {
                bald_input_storage::CompactArena::install_current_pool(input_context.storage())
            })
            .flatten();
        let expanded = if input_estimate.prefer_known_len {
            input::expand_inputs_known_lengths_with_stats(
                input_context,
                &args.common.inputs,
                &args.common.lib_dirs,
                args.static_mode,
            )
        } else {
            input::expand_inputs_with_stats(
                input_context,
                &args.common.inputs,
                &args.common.lib_dirs,
                args.static_mode,
            )
        };
        (compact_arena, expanded)
    });
    let expanded = expanded?;
    // Measure the fixed-width expansion itself before dropping its executor.
    // The following `expand` boundary preserves the routing objective: it is
    // still after bootstrap teardown, while this sample can diagnose whether
    // idle precreated post workers interfere with the actual input work.
    timer.phase("expand-work");
    let retain_bootstrap = plan.bootstrap_workers == plan.post_workers
        && precreated_post_pool.is_none()
        && plan.late_post.is_none();
    let retained_bootstrap_pool = if retain_bootstrap {
        Some(bootstrap_pool)
    } else {
        drop(bootstrap_pool);
        None
    };
    timer.phase("expand");

    let raw = expanded.units;
    let (post_pool, pool_lifecycle, intermediate_workers, refinement_phase) = if let Some(late) =
        plan.late_post
            .filter(|late| late.applies(args.common.inputs.len(), raw.len(), expanded.object_bytes))
    {
        let Some(speculative_pool) = precreated_post_pool.take() else {
            anyhow::bail!("late post routing requires a precreated post pool")
        };
        let speculative_workers = speculative_pool.current_num_threads();
        drop(speculative_pool);
        (
            build_primed_route_pool(late.workers)?,
            route::PoolLifecycle::Fresh,
            Some(speculative_workers),
            Some("expanded"),
        )
    } else {
        let (post_pool, pool_lifecycle) = match retained_bootstrap_pool {
            Some(pool) => (pool, route::PoolLifecycle::Single),
            None => {
                let post_pool = match precreated_post_pool.take() {
                    Some(pool) => pool,
                    None => build_primed_route_pool(plan.post_workers)?,
                };
                (post_pool, plan.lifecycle)
            }
        };
        (post_pool, pool_lifecycle, None, None)
    };
    let post_workers = post_pool.current_num_threads();
    timer.phase("route-pool");
    let result = post_pool.install(|| {
        let mut prepared = prepare_link_expanded(
            input_context,
            output_transaction,
            args,
            timer,
            raw,
            PrepareLinkPlan {
                runtime,
                input_estimate,
                pool_lifecycle,
                bootstrap_workers,
                workers: post_workers,
                layout_prepopulate,
            },
        )?;
        if let Some(record) = &mut prepared.route_record
            && let Some(phase) = refinement_phase
        {
            timer.exclude(|| record.observe_pool_refinement(phase, intermediate_workers));
        }
        finish_link_expanded(
            input_context,
            diagnostics,
            output_transaction,
            args,
            timer,
            layout_tuning,
            prepared,
        )
    });
    std::mem::forget(post_pool);
    result
}

#[expect(
    clippy::too_many_arguments,
    reason = "large-archive preparation keeps independent phase inputs explicit"
)]
fn prepare_large_raw_archive<'link>(
    storage: &'link bald_input_storage::LinkStorage,
    cache: input_cache::CacheRef<'link>,
    output_transaction: &OutputTransaction,
    options: ArchivePreparationOptions<'_>,
    timer: &mut Timer,
    raw: Vec<input_types::RawInput<'link>>,
    lto: Option<bald_lto::LtoPlugin<'link>>,
    mut route_record: Option<route::WorkloadRecord>,
    layout_prepopulate: Option<LayoutPrepopulate>,
) -> Result<PreparedLink<'link>> {
    let lazy_bytes: usize = raw
        .iter()
        .filter_map(|unit| match unit {
            input_types::RawInput::Member(member) => Some(member.data.len()),
            _ => None,
        })
        .sum();
    let (pre, merge_pipeline, gc_pipeline) =
        parse_pipelines(raw.len(), lazy_bytes, options.pipelines);
    let analyze = |idx: usize, obj: &'link input_types::ObjectFile<'link>| {
        if let Some(mp) = merge_pipeline.as_ref() {
            mp.fill(storage, cache, idx, obj);
        }
        if let Some(gp) = gc_pipeline.as_ref() {
            gp.fill(storage, cache, idx, obj);
        }
    };
    let mut why_records: Vec<resolve::WhyExtract> = Vec::new();
    let mut why = options
        .reports
        .why_extract
        .is_some()
        .then_some(&mut why_records as &mut Vec<resolve::WhyExtract>);
    // `take` so the closure captures a mutable slot rather than the borrow
    // itself: the pipelines beside it are borrowed by the same closure and a
    // `move` would swallow them too.
    let undefined = expand_undefined_globs(
        options.roots.undefined,
        options.roots.undefined_glob,
        raw.iter().filter_map(|u| match u {
            input_types::RawInput::Member(m) => Some(m.syms),
            input_types::RawInput::Lto(u) => u.syms,
            _ => None,
        }),
    );
    let mut select = || {
        resolve::select_live_raw_pipelined(
            storage,
            &raw,
            &undefined,
            options.roots.wrap,
            pre.as_ref(),
            (merge_pipeline.is_some() || gc_pipeline.is_some()).then_some(
                &analyze as &(dyn Fn(usize, &'link input_types::ObjectFile<'link>) + Sync),
            ),
            why.take(),
        )
    };
    let live = if let Some(gp) = gc_pipeline.as_ref() {
        rayon::join(select, || {
            raw.par_iter().enumerate().for_each(|(idx, unit)| {
                if let input_types::RawInput::Object(obj) = unit {
                    gp.fill(storage, cache, idx, obj);
                }
            })
        })
        .0?
    } else {
        select()?
    };
    if let Some(record) = &mut route_record {
        timer.exclude(|| record.observe_raw_extraction(&raw, &live));
    }
    let archive_counts = timer.exclude(|| -> Result<Vec<(String, usize, usize)>> {
        let name_of = |i: u32| raw_unit_name(&raw[i as usize]);
        write_extraction_reports(
            options.reports,
            output_transaction,
            &live,
            &why_records,
            raw.len(),
            &name_of,
        )
    })?;
    timer.phase("extract");
    let input_materialize::MaterializedInputs {
        files,
        dsos,
        file_indices,
        dso_indices,
    } = input_materialize::materialize_selected_raw(storage, raw, &live, pre.as_ref())?;
    if let Some(record) = &mut route_record {
        timer.exclude(|| record.observe_live(&files, &dsos));
    }
    Ok(PreparedLink {
        undefined,
        archive_counts,
        excluded_lto_symbols: Default::default(),
        files,
        file_indices,
        dsos,
        dso_indices,
        merge_pipeline,
        gc_pipeline,
        lto,
        route_record,
        layout_prepopulate,
    })
}

#[derive(Clone, Copy)]
struct ParsePipelineOptions {
    merge: bool,
    strip_debug: bool,
    gc: bool,
}

#[derive(Clone, Copy)]
struct ExtractionRoots<'a> {
    undefined: &'a [String],
    undefined_glob: &'a [String],
    wrap: &'a [String],
}

#[derive(Clone, Copy)]
struct ArchivePreparationOptions<'a> {
    pipelines: ParsePipelineOptions,
    roots: ExtractionRoots<'a>,
    reports: ExtractionReports<'a>,
}

fn parse_pipelines<'link>(
    units: usize,
    lazy_bytes: usize,
    options: ParsePipelineOptions,
) -> (
    Option<input_materialize::PreParsed<'link>>,
    Option<bald_layout_bin_merge_scan::MergePipeline<'link>>,
    Option<bald_gc_pre::GcPipeline<'link>>,
) {
    let pre = (lazy_bytes >= (8 << 20)).then(|| input_materialize::PreParsed::new(units));
    let merge = (pre.is_some() && options.merge)
        .then(|| bald_layout_bin_merge_scan::MergePipeline::new(units, options.strip_debug));
    let gc = (pre.is_some() && options.gc && rayon::current_num_threads() >= 8)
        .then(|| bald_gc_pre::GcPipeline::new(units));
    (pre, merge, gc)
}

struct PrepareLinkPlan<'a> {
    runtime: LinkRuntime<'a>,
    input_estimate: InputEstimate,
    pool_lifecycle: route::PoolLifecycle,
    bootstrap_workers: usize,
    workers: usize,
    layout_prepopulate: Option<LayoutPrepopulate>,
}

fn prepare_link_expanded<'link>(
    input_context: &InputContext<'link>,
    output_transaction: &OutputTransaction,
    args: &LinkArgs<'_, '_>,
    timer: &mut Timer,
    raw: Vec<input_types::RawInput<'link>>,
    plan: PrepareLinkPlan<'_>,
) -> Result<PreparedLink<'link>> {
    let PrepareLinkPlan {
        runtime,
        input_estimate,
        pool_lifecycle,
        bootstrap_workers,
        workers,
        layout_prepopulate,
    } = plan;
    let mut route_record = if timer.captures() {
        timer.exclude(|| {
            let mut command = route::CommandShape::default();
            for input in &args.common.inputs {
                let kind = match input.kind {
                    bald_args_common::InputKind::File(_) => route::CommandInputKind::File,
                    bald_args_common::InputKind::Lib(_) => route::CommandInputKind::Library,
                    bald_args_common::InputKind::Framework(_) => route::CommandInputKind::Framework,
                };
                command.observe(kind, input.whole_archive);
            }
            route::WorkloadRecord::new(
                runtime.route,
                runtime.workers,
                route::RecordOptions {
                    requested_threads: args.common.threads,
                    command,
                    semantics: route::SemanticShape {
                        gc_sections: args.gc_sections,
                        icf: match args.common.icf {
                            IcfArg::None => route::IcfMode::None,
                            IcfArg::Safe => route::IcfMode::Safe,
                            IcfArg::All => route::IcfMode::All,
                        },
                        static_mode: args.static_mode,
                        pie: args.pie,
                        shared: args.common.shared,
                        relocatable: args.common.relocatable,
                        incremental: args.incremental,
                        strip_all: args.common.strip_all,
                        strip_debug: args.common.strip_debug,
                        compress_debug: match args.compress_debug {
                            bald_args_elf::DebugCompress::None => route::DebugCompression::None,
                            bald_args_elf::DebugCompress::Zlib => route::DebugCompression::Zlib,
                            bald_args_elf::DebugCompress::Zstd => route::DebugCompression::Zstd,
                        },
                        build_id: args.build_id.is_some(),
                    },
                },
                input_estimate.bytes,
                pool_lifecycle,
                bootstrap_workers,
                workers,
            )
        })
    } else {
        None
    };
    if let Some(record) = &mut route_record {
        timer.exclude(|| record.observe_expanded(&raw));
    }
    let lto_output_kind = if args.common.relocatable {
        lto::OutputKind::Relocatable
    } else if args.common.shared {
        lto::OutputKind::Shared
    } else if args.pie {
        lto::OutputKind::Pie
    } else {
        lto::OutputKind::Executable
    };
    let (raw, lto, excluded_lto_symbols) = lto::run(
        input_context,
        raw,
        lto::RunOptions {
            plugin: lto::PluginOptions {
                path: args.plugin.as_deref(),
                arguments: &args.plugin_opts,
                output: &args.common.output,
                kind: lto_output_kind,
                save_temps: args.save_temps,
            },
            symbols: lto::SymbolOptions {
                entry: &args.common.entry,
                undefined: &args.undefined,
                wrap: &args.wrap,
                defsym_aliases: &args.defsym_aliases,
                exclude_libs: &args.exclude_libs,
                exports_all: args.common.shared || args.export_dynamic || args.common.relocatable,
                dynamic_list: args.dynamic_list.as_ref(),
            },
            libraries: lto::LibraryOptions {
                directories: &args.common.lib_dirs,
                link_static: args.static_mode,
            },
        },
    )?;
    if lto.is_some() {
        // An external plugin transformed inputs; don't claim its output can
        // be reproduced by a stat sweep.
        input_cache::veto_null(input_context.cache());
    }
    if let Some(record) = &mut route_record {
        timer.exclude(|| record.observe_post_lto(&raw));
    }
    timer.phase("lto");
    let archive_options = ArchivePreparationOptions {
        pipelines: ParsePipelineOptions {
            merge: !args.common.relocatable,
            strip_debug: args.common.strip_debug || args.common.strip_all,
            gc: args.gc_sections && !args.common.relocatable,
        },
        roots: ExtractionRoots {
            undefined: &args.undefined,
            undefined_glob: &args.undefined_glob,
            wrap: &args.wrap,
        },
        reports: ExtractionReports {
            why_extract: args.why_extract.as_deref(),
            archive_stats: args.print_archive_stats.as_deref(),
            count_symbols: args.print_symbol_counts.is_some(),
        },
    };
    // A huge sparse archive otherwise pays a serial wide-enum repack for
    // every member before the resolver discards almost all of them. RawInput
    // already implements the exact same extraction view, so keep the compact
    // table through the fixpoint and materialize only selected members. The
    // route is deliberately narrow: below this size the ordinary conversion
    // is cheap, while LTO units need the plugin/fallback materialization path.
    const DIRECT_RAW_EXTRACTION_MEMBERS: usize = 8_192;
    let raw_members = raw
        .iter()
        .filter(|unit| matches!(unit, input_types::RawInput::Member(_)))
        .count();
    if raw_members >= DIRECT_RAW_EXTRACTION_MEMBERS
        && !raw
            .iter()
            .any(|unit| matches!(unit, input_types::RawInput::Lto(_)))
    {
        timer.phase("parse");
        return prepare_large_raw_archive(
            input_context.storage(),
            input_context.cache(),
            output_transaction,
            archive_options,
            timer,
            raw,
            lto,
            route_record,
            layout_prepopulate,
        );
    }
    let loaded = input_materialize::materialize_raw(input_context.storage(), raw)?;
    timer.phase("parse");

    // Phase 2: archive member extraction (reachability fixpoint over cheap
    // symbol summaries), then full parse of extracted members only.
    // Pipeline the extraction fixpoint against the parse of what it extracts:
    // the drain is serial and leaves most of the pool idle, and every member
    // it marks needs a full parse next.
    // Only worth it when there is enough archive material that extraction
    // could plausibly produce real parse work. The musl link has a
    // 1342-member libc.a but pulls 0.04 MB out of it; allocating a slot per
    // member and entering the drain's scope cost it +2.2% instructions for
    // nothing. Same threshold the drain uses to start spawning.
    let lazy_bytes: usize = loaded
        .iter()
        .filter_map(|f| match f {
            input_types::LoadedFile::Lazy { data, .. } => Some(data.len()),
            _ => None,
        })
        .sum();
    let (pre, merge_pipeline, gc_pipeline) =
        parse_pipelines(loaded.len(), lazy_bytes, archive_options.pipelines);
    let analyze = |idx: usize, obj: &'link input_types::ObjectFile<'link>| {
        if let Some(mp) = merge_pipeline.as_ref() {
            mp.fill(input_context.storage(), input_context.cache(), idx, obj);
        }
        if let Some(gp) = gc_pipeline.as_ref() {
            gp.fill(input_context.storage(), input_context.cache(), idx, obj);
        }
    };
    let mut why_records: Vec<resolve::WhyExtract> = Vec::new();
    let mut why = archive_options
        .reports
        .why_extract
        .is_some()
        .then_some(&mut why_records as &mut Vec<resolve::WhyExtract>);
    // `take` so the closure captures a mutable slot rather than the borrow
    // itself: the pipelines beside it are borrowed by the same closure and a
    // `move` would swallow them too.
    let undefined = expand_undefined_globs(
        archive_options.roots.undefined,
        archive_options.roots.undefined_glob,
        loaded.iter().filter_map(|f| match f {
            input_types::LoadedFile::Lazy { syms, .. } => Some(*syms),
            _ => None,
        }),
    );
    let mut select = || {
        resolve::select_live_pipelined(
            input_context.storage(),
            &loaded,
            &undefined,
            archive_options.roots.wrap,
            pre.as_ref(),
            (merge_pipeline.is_some() || gc_pipeline.is_some()).then_some(
                &analyze as &(dyn Fn(usize, &'link input_types::ObjectFile<'link>) + Sync),
            ),
            why.take(),
        )
    };
    // Eager objects are already parsed. Their edge scan can share the same
    // extraction window; the archive fixpoint's symbol-table work and serial
    // drain otherwise leave most of this pool idle.
    let live = if let Some(gp) = gc_pipeline.as_ref() {
        rayon::join(select, || {
            loaded.par_iter().enumerate().for_each(|(idx, f)| {
                if let input_types::LoadedFile::Eager(obj) = f {
                    gp.fill(input_context.storage(), input_context.cache(), idx, obj);
                }
            })
        })
        .0?
    } else {
        select()?
    };
    if let Some(record) = &mut route_record {
        timer.exclude(|| record.observe_extraction(&loaded, &live));
    }
    let archive_counts = timer.exclude(|| -> Result<Vec<(String, usize, usize)>> {
        let name_of = |i: u32| loaded_unit_name(&loaded[i as usize]);
        write_extraction_reports(
            archive_options.reports,
            output_transaction,
            &live,
            &why_records,
            loaded.len(),
            &name_of,
        )
    })?;
    timer.phase("extract");
    let input_materialize::MaterializedInputs {
        files,
        dsos,
        file_indices,
        dso_indices,
    } = input_materialize::materialize_pre_indexed(
        input_context.storage(),
        loaded,
        &live,
        pre.as_ref(),
    )?;
    if let Some(record) = &mut route_record {
        timer.exclude(|| record.observe_live(&files, &dsos));
    }
    Ok(PreparedLink {
        undefined,
        archive_counts,
        excluded_lto_symbols,
        files,
        file_indices,
        dsos,
        dso_indices,
        merge_pipeline,
        gc_pipeline,
        lto,
        route_record,
        layout_prepopulate,
    })
}

#[cfg(test)]
mod tests;
