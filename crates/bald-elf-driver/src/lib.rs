//! ELF linker-driver orchestration and shared backend dispatch.

use anyhow::Result;
use bald_args_common::IcfArg;
use bald_args_diagnostics::Diagnostics;
use bald_args_elf::{BuildId, DebugCompress, LinkArgs};
use bald_elf_driver_inputs::append_dependent_libraries;
use bald_elf_driver_state::TwoStagePlan;
use bald_elf_estimate::{InputEstimate, PrimedSizes, input_bytes_estimate};
#[cfg(test)]
use bald_elf_estimate::{archive_rescue_estimate, is_small_dynamic_link};
use bald_elf_finish::finish_link_expanded;
use bald_elf_memory::{build_primed_route_pool, compact_wide_arena, start_layout_prepopulate};
use bald_elf_prepare::prepare_link_expanded;
use bald_error::{ErrorKind, ResultExt as _};
use bald_fast_relink::complete_fast_relink;
use bald_fast_relink_cache::recent_fast_relink;
use bald_fast_relink_plan::{FastRelinkMiss, FastVerdict};
use bald_fast_relink_probe::{cached_fast_relink, renames_are_name_free};
use bald_input as input;
use bald_input_cache_state as input_cache;
use bald_input_load::InputContext;
use bald_input_types::ExpandedInputs;

use bald_output_io::OutputTransaction;
#[cfg(test)]
use bald_output_policy::memory::PRODUCTION as MEMORY_POLICY;
#[cfg(test)]
use bald_performance_policy::estimate::PRODUCTION as ESTIMATE_POLICY;
use bald_pool as pool;
use bald_pool_policy::AutomaticRoute;
use bald_process_lifetime::LinkLifetime;
use bald_timing::Timer;

fn two_stage_plan(
    requested_threads: Option<usize>,
    workers: bald_env::WorkerConfig,
    automatic_route: Option<AutomaticRoute>,
) -> Option<TwoStagePlan> {
    let automatic = pool::allows_automatic_route(workers, requested_threads);
    automatic_route.map(|plan| {
        let fresh = automatic
            .then(|| pool::fresh_output_widths(plan.post_workers))
            .flatten();
        TwoStagePlan {
            // Expanding a byte-large link scans every archive member's
            // symbols; on eight workers Godot release spent 11 ms there, on
            // the link's width 7 ms, for 1 ms more pool construction.
            bootstrap_workers: fresh.map_or(plan.bootstrap_workers, |(link, _)| link),
            post_workers: fresh.map_or(plan.post_workers, |(link, _)| link),
            precreate_post: automatic,
            late_post: plan.late_post,
            write_workers: fresh.map(|(_, write)| write),
        }
    })
}

/// Invocation-level values used by worker-sizing decisions.
#[derive(Clone, Copy)]
pub struct LinkRuntime<'a> {
    pub workers: bald_env::WorkerConfig,
    pub riscv64: bool,
    /// Input sizes the invocation priced up front, if it did.
    pub primed_sizes: Option<&'a PrimedSizes>,
}

/// Decisions made before the ELF driver takes ownership of execution.
#[derive(Clone, Copy)]
pub struct LinkExecution<'a> {
    pub runtime: LinkRuntime<'a>,
    pub layout_tuning: bald_layout_options::Tuning,
    pub defer_pool: bool,
    pub input_estimate: Option<InputEstimate>,
    pub automatic_route: Option<AutomaticRoute>,
}

pub fn link<'arg: 'link, 'link>(
    input_context: &InputContext<'link>,
    diagnostics: &Diagnostics,
    output_transaction: &OutputTransaction,
    args: &LinkArgs<'_, 'arg>,
    timer: &mut Timer,
    execution: LinkExecution<'_>,
    cache_commit: input_cache::CacheCommit<'link>,
) -> bald_error::Result<()> {
    // A loaded shared library must not change under its process.
    if args.elf.output_kind.is_shared() {
        output_transaction.reuse_in_place_only_when_unused();
    }
    link_inner(
        input_context,
        diagnostics,
        output_transaction,
        args,
        timer,
        execution,
        cache_commit,
    )
    .with_kind(ErrorKind::MalformedInput)
}

fn link_inner<'arg: 'link, 'link>(
    input_context: &InputContext<'link>,
    diagnostics: &Diagnostics,
    output_transaction: &OutputTransaction,
    args: &LinkArgs<'_, 'arg>,
    timer: &mut Timer,
    execution: LinkExecution<'_>,
    cache_commit: input_cache::CacheCommit<'link>,
) -> Result<()> {
    let LinkExecution {
        runtime,
        layout_tuning,
        defer_pool,
        input_estimate,
        automatic_route,
    } = execution;
    let automatic_route_deferred = input_estimate.is_none();
    // Side outputs (and a random build ID) make an invocation the null path
    // can't reproduce by doing nothing; such a link never stores a null key.
    // `.gdb_index` is built inside the output before the link completes, so
    // an unchanged output still carries it; only patches must rebuild it.
    if args.common.map_file.is_some()
        || args.elf.diagnostics.print_map
        || args.elf.diagnostics.separate_debug_file.is_some()
        || args.elf.linking.in_implib.is_some()
        || args.elf.linking.out_implib.is_some()
        || matches!(args.elf.layout.build_id, Some(BuildId::Uuid(_)))
    {
        input_cache::veto_null(input_context.cache_recorder());
    }

    // After one successful warm relink, a cached automatic route uses its
    // retained post pool for the parallel stat proof and defers the four-worker
    // expansion pool until a `Full` verdict. Repeated null/patch links then
    // avoid an unused pool; every full link clears the hint so ordinary
    // edit-and-relink work retains its established ordering. Missing caches
    // and first warm checks also retain that ordering.
    if let Some(estimate) = input_estimate
        && let Some(plan) = two_stage_plan(args.common.threads, runtime.workers, automatic_route)
    {
        let defer_bootstrap = automatic_route.is_some()
            && pool::allows_automatic_route(runtime.workers, args.common.threads)
            && recent_fast_relink(input_context.cache_read());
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
            cache_commit,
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
        cache_commit,
        cached_elf_relink(input_context.cache_read(), args),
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
            pool::allows_automatic_route(runtime.workers, args.common.threads),
        )
    });
    let automatic_route = if automatic_route_deferred && !input_estimate.small_dynamic_link {
        pool::automatic_route(
            runtime.workers,
            args.common.threads,
            args.common.inputs.len(),
            input_estimate.bytes,
            &args.common.output,
        )
    } else {
        automatic_route
    };
    if let Some(plan) = two_stage_plan(args.common.threads, runtime.workers, automatic_route) {
        return link_full_two_stage(
            input_context,
            diagnostics,
            output_transaction,
            args,
            timer,
            cache_commit,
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
        let builder = pool::sized_builder(
            runtime.workers,
            args.common.threads,
            args.common.inputs.len(),
            input_estimate.bytes,
            input_estimate.two_direct_files,
            input_estimate.small_dynamic_link,
        );
        let short_search = runtime.riscv64
            && pool::short_direct_search(
                input_estimate.two_direct_files,
                input_estimate.bytes,
                builder.get_num_threads(),
            );
        let skip_empty = runtime.riscv64;
        let builder = builder
            .short_idle_search(short_search)
            .skip_empty_stealers(skip_empty);
        let executor = if runtime.riscv64 {
            let seed = bald_elf_memory::riscv_arena_seed(
                input_context.storage(),
                &args.common.inputs,
                input_estimate,
                builder.get_num_threads(),
            );
            let startup_wait = pool::direct_startup_wait(short_search, builder.get_num_threads());
            pool::build_seeded(builder, seed, true, startup_wait)?
        } else {
            builder.build()?
        };
        let compact_wide_arena = compact_wide_arena(
            args.common.inputs.len(),
            input_estimate,
            executor.current_num_threads(),
        );
        return input_context.retain_executor(executor).install(|| {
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
    diagnostics: &Diagnostics,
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
    diagnostics: &Diagnostics,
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
    input_context
        .storage()
        .classify_gc_names(args.elf.layout.gc_sections);
    let _compact_arena = compact_wide_arena
        .then(|| bald_input_storage::CompactArena::install_current_pool(input_context.storage()))
        .flatten();
    let workers = rayon::current_num_threads();
    let layout_prepopulate = start_layout_prepopulate(
        &args.common.inputs,
        runtime.primed_sizes,
        output_transaction,
        &args.common.output,
        args.elf.output_kind.is_relocatable(),
        args.elf.layout.gc_sections,
        workers,
        args.common.strip_debug || args.common.strip_all,
    )?;
    let mut expanded = expand_inputs(input_context, args, input_estimate.prefer_known_len)?;
    timer.phase("expand");
    let scripted = bald_args_script::implicit_script_args(args, &mut expanded.scripts)?;
    let scripted = scripted
        .as_ref()
        .map(|(common, elf)| LinkArgs { common, elf });
    let args = scripted.as_ref().unwrap_or(args);
    let mut raw = expanded.units;
    append_dependent_libraries(
        input_context,
        args.elf.linking.dependent_libraries,
        &args.common.inputs,
        args.elf.linking.static_mode,
        args.elf.linking.verbose,
        &args.common.lib_dirs,
        &mut raw,
    )?;
    // ppc64's `-Os` register save/restore routines, which the linker owes
    // the link, are offered like a library member: taken only if named.
    if !args.elf.output_kind.is_relocatable() {
        bald_ppc64_save_restore::append_member(input_context.storage(), &mut raw)?;
    }
    if let Some(post_workers) = pool::expanded_refinement_workers(
        runtime.workers,
        args.common.threads,
        workers,
        args.common.inputs.len(),
        raw.len(),
        expanded.object_bytes,
    )
    .or_else(|| {
        pool::large_expansion_workers(
            runtime.workers,
            args.common.threads,
            workers,
            expanded.object_bytes,
            args.elf.layout.gc_sections,
        )
    }) {
        let pool =
            input_context.retain_executor(build_primed_route_pool(post_workers, runtime.riscv64)?);
        pool.install(|| {
            let prepared = prepare_link_expanded(
                input_context,
                diagnostics,
                output_transaction,
                args,
                timer,
                raw,
                layout_prepopulate,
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
        })
    } else {
        let prepared = prepare_link_expanded(
            input_context,
            diagnostics,
            output_transaction,
            args,
            timer,
            raw,
            layout_prepopulate,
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

/// Where a two-stage link runs its fast-relink check, if it still has one.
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

/// Two-stage ELF execution for the automatic router.
///
/// The bootstrap pool is dropped before post-expand work begins when the
/// route changes width. A route whose bootstrap and post widths match retains
/// that pool instead of rebuilding an identical executor. Automatic links use
/// a retained precreated post pool. Every lifecycle prices its construction
/// in total time. The active post pool is leaked after the write, matching
/// Bald's one-shot global-pool lifecycle and keeping teardown off the critical
/// path.
fn link_full_two_stage<'arg: 'link, 'link>(
    input_context: &InputContext<'link>,
    diagnostics: &Diagnostics,
    output_transaction: &OutputTransaction,
    args: &LinkArgs<'_, 'arg>,
    timer: &mut Timer,
    cache_commit: input_cache::CacheCommit<'link>,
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
    let mut precreated_post_pool = if plan.precreate_post {
        Some(build_primed_route_pool(plan.post_workers, runtime.riscv64)?)
    } else {
        None
    };
    timer.phase("startup");
    let one_shot = input_context.storage().is_one_shot();
    if matches!(fast_relink_check, FastRelinkCheck::PrecreatedPostPool) {
        let Some(post_pool) = precreated_post_pool.as_ref() else {
            anyhow::bail!("deferred bootstrap requires a precreated post pool")
        };
        let verdict = post_pool.install(|| cached_elf_relink(input_context.cache_read(), args));
        if let Some(result) = complete_fast_relink(
            cache_commit,
            verdict,
            &args.common.output,
            output_transaction,
            args.common.stats,
            timer,
        ) {
            if let Some(post_pool) = precreated_post_pool.take() {
                let _retained_pool = LinkLifetime::new(post_pool, one_shot);
            }
            return result;
        }
        timer.phase("fast-relink");
    }
    let bootstrap_pool = build_primed_route_pool(plan.bootstrap_workers, runtime.riscv64)?;
    // Keep bootstrap construction out of the expansion sample.
    timer.phase("bootstrap-pool");
    if matches!(fast_relink_check, FastRelinkCheck::BootstrapPool) {
        let verdict =
            bootstrap_pool.install(|| cached_elf_relink(input_context.cache_read(), args));
        if let Some(result) = complete_fast_relink(
            cache_commit,
            verdict,
            &args.common.output,
            output_transaction,
            args.common.stats,
            timer,
        ) {
            // A one-shot process leaves these to exit. Teardown before the main
            // process notifies its caller would put an executor implementation
            // detail back on the null/patch critical path.
            let _retained_bootstrap_pool = LinkLifetime::new(bootstrap_pool, one_shot);
            if let Some(post_pool) = precreated_post_pool.take() {
                let _retained_post_pool = LinkLifetime::new(post_pool, one_shot);
            }
            return result;
        }
        timer.phase("fast-relink");
    }
    let layout_prepopulate = start_layout_prepopulate(
        &args.common.inputs,
        runtime.primed_sizes,
        output_transaction,
        &args.common.output,
        args.elf.output_kind.is_relocatable(),
        args.elf.layout.gc_sections,
        plan.post_workers,
        args.common.strip_debug || args.common.strip_all,
    )?;
    let (_compact_arena, expanded) = bootstrap_pool.install(|| {
        let compact_arena = compact_wide_arena
            .then(|| {
                bald_input_storage::CompactArena::install_current_pool(input_context.storage())
            })
            .flatten();
        let expanded = expand_inputs(input_context, args, input_estimate.prefer_known_len);
        (compact_arena, expanded)
    });
    let mut expanded = expanded?;
    let scripted = bald_args_script::implicit_script_args(args, &mut expanded.scripts)?;
    let scripted = scripted
        .as_ref()
        .map(|(common, elf)| LinkArgs { common, elf });
    let args = scripted.as_ref().unwrap_or(args);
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
    let (post_pool, refined) = if let Some(late) = plan
        .late_post
        .filter(|late| late.applies(args.common.inputs.len(), raw.len(), expanded.object_bytes))
    {
        let Some(speculative_pool) = precreated_post_pool.take() else {
            anyhow::bail!("late post routing requires a precreated post pool")
        };
        drop(speculative_pool);
        (
            build_primed_route_pool(
                pool::large_expansion_workers(
                    runtime.workers,
                    args.common.threads,
                    late.workers,
                    expanded.object_bytes,
                    args.elf.layout.gc_sections,
                )
                .unwrap_or(late.workers),
                runtime.riscv64,
            )?,
            true,
        )
    } else {
        let post_pool = match retained_bootstrap_pool {
            Some(pool) => pool,
            None => match precreated_post_pool.take() {
                Some(pool) => pool,
                None => build_primed_route_pool(plan.post_workers, runtime.riscv64)?,
            },
        };
        (post_pool, false)
    };
    timer.phase("route-pool");
    let post_pool = input_context.retain_executor(post_pool);
    post_pool.install(|| {
        let mut prepared = prepare_link_expanded(
            input_context,
            diagnostics,
            output_transaction,
            args,
            timer,
            raw,
            layout_prepopulate,
        )?;
        if !refined {
            prepared.write_workers = plan.write_workers;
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
    })
}

#[cfg(test)]
mod tests;

fn expand_inputs<'arg: 'link, 'link>(
    input_context: &InputContext<'link>,
    args: &LinkArgs<'_, 'arg>,
    known_lengths: bool,
) -> bald_error::Result<ExpandedInputs<'link>> {
    let (inputs, lib_dirs) = (&args.common.inputs, &args.common.lib_dirs);
    let static_mode = args.elf.linking.static_mode;
    let expanded = if known_lengths {
        input::expand_inputs_known_lengths_with_stats(input_context, inputs, lib_dirs, static_mode)
    } else {
        input::expand_inputs_with_stats(input_context, inputs, lib_dirs, static_mode)
    }?;
    bald_parallel_write::set_prefetch_ahead(
        bald_performance_policy::input::PRODUCTION.prefetch_ahead(expanded.object_bytes),
    );
    Ok(expanded)
}

fn cached_elf_relink(cache: input_cache::CacheRead<'_>, args: &LinkArgs<'_, '_>) -> FastVerdict {
    let verdict = cached_fast_relink(cache, &args.common.inputs);
    if !renames_are_name_free(&verdict) {
        return FastVerdict::Full(FastRelinkMiss::InputProofFailed);
    }
    // Content and section sizes are inputs to balanced ordering. A patch
    // preserves yesterday's layout, whereas unchanged inputs can still reuse it.
    // Erratum sites depend on instruction bytes, so a code edit that keeps
    // the layout can still need new stubs (or leave stale ones).
    let errata = &args.elf.optimization;
    match verdict {
        // A relocatable output's sections are written from their inputs'
        // relocations and symbols, not from slots the patcher can rewrite.
        FastVerdict::Patch(_) if args.elf.output_kind.is_relocatable() => {
            FastVerdict::Full(FastRelinkMiss::PatchProofFailed)
        }
        FastVerdict::Patch(_) if args.elf.optimization.balanced_order.enabled() => {
            FastVerdict::Full(FastRelinkMiss::OrderingInputsChanged)
        }
        FastVerdict::Patch(_) if errata.fix_cortex_a53_843419 || errata.fix_cortex_a53_835769 => {
            FastVerdict::Full(FastRelinkMiss::ErratumCodeChanged)
        }
        // Identical code folding is decided by section contents.
        FastVerdict::Patch(_) if args.common.icf != IcfArg::None => {
            FastVerdict::Full(FastRelinkMiss::FoldingInputsChanged)
        }
        FastVerdict::Patch(_) if args.elf.linking.z_flags.cet.rewrite_endbr => {
            FastVerdict::Full(FastRelinkMiss::EndbrRewrite)
        }
        // Compressed output sections are written from blobs, not patched.
        FastVerdict::Patch(plan)
            if !args.elf.layout.compress_rules.is_empty()
                || (args.elf.layout.compress_debug != DebugCompress::None
                    && plan.output.changes_debug_sections()) =>
        {
            FastVerdict::Full(FastRelinkMiss::CompressedOutputChanged)
        }
        // A patch rewrites changed sections but not the index built from them.
        FastVerdict::Patch(plan)
            if args.elf.diagnostics.gdb_index && plan.output.changes_gdb_index_sources() =>
        {
            FastVerdict::Full(FastRelinkMiss::GdbIndexChanged)
        }
        // A patch re-relocates changed sections, writing addends back into
        // dynamic-relocation places, cannot move a section that stopped being
        // all zeros out of BSS, nor the emitted relocations past a resize.
        // (riscv64's default is safe: it relocates no riscv64 section.)
        FastVerdict::Patch(plan)
            if args.elf.layout.content.zero_to_bss
                || args.elf.layout.content.apply_dynamic_relocs == Some(false)
                || (args.elf.optimization.emit_relocs && plan.output.resizes()) =>
        {
            FastVerdict::Full(FastRelinkMiss::PatchProofFailed)
        }
        verdict => verdict,
    }
}
