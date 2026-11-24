//! ELF linker-driver orchestration.

use anyhow::Result;
use bald_args_diagnostics::Diagnostics;
use bald_args_elf::{BuildId, LinkArgs};
use bald_args_script::LinkConfiguration;
use bald_elf_driver_inputs::expand_inputs;
use bald_elf_driver_state::TwoStagePlan;
use bald_elf_estimate::{InputEstimate, input_bytes_estimate};
#[cfg(test)]
use bald_elf_estimate::{archive_rescue_estimate, is_small_dynamic_link};
use bald_elf_finish::finish_link_expanded;
use bald_elf_memory::{
    build_primed_route_pool, compact_wide_arena, defer_layout_prepopulate, start_layout_prepopulate,
};
use bald_elf_prepare::prepare_link_expanded;
use bald_elf_relink::{cached as cached_elf_relink, complete as complete_fast_relink};
use bald_error::{ErrorKind, ResultExt as _};
use bald_fast_relink_cache::recent_fast_relink;
use bald_input_cache_state as input_cache;
use bald_input_load::InputContext;
use bald_native_types::{LinkExecution, LinkRuntime};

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
        let fresh = automatic.then(|| pool::fresh_output_widths(plan.post_workers)).flatten();
        TwoStagePlan {
            // Fresh byte-large links share the selected pool for expansion
            // and later phases; other routes retain their bootstrap width.
            bootstrap_workers: fresh.map_or(plan.bootstrap_workers, |(link, _)| link),
            post_workers: fresh.map_or(plan.post_workers, |(link, _)| link),
            precreate_post: automatic,
            late_post: plan.late_post,
            write_workers: fresh.and_then(|(link, write)| (link != write).then_some(write)),
        }
    })
}

pub fn link<'arg: 'link, 'link>(
    input_context: &InputContext<'link>,
    diagnostics: &Diagnostics,
    output_transaction: &OutputTransaction,
    configuration: &mut LinkConfiguration<'_, 'arg>,
    timer: &mut Timer,
    execution: LinkExecution<'_>,
    cache_commit: input_cache::CacheCommit<'link>,
) -> bald_error::Result<()> {
    let args = &configuration.view();
    input_context.set_racy_hash_limit(bald_performance_policy::fast_relink::PRODUCTION.max_rehash_bytes());
    if !args.elf.output_kind.is_relocatable() && args.common.icf == bald_args_common::IcfArg::None {
        input_context.cache_recorder().enable_copy_hash();
    }
    // Executables started through ld.so or an emulator are mmap'ed without
    // execve's ETXTBSY protection, just like shared libraries.
    output_transaction.reuse_in_place_only_when_unused();
    // A first `--incremental` image leaves the room after its debug sections
    // as holes (`bald_layout_unloaded`): no estimate reserves or prepares
    // the file before the layout says where the room is. Later links write
    // over it and keep the holes. Allocated, mold's riscv64 debug build's
    // took 570 MiB of disk. rustc's outputs come back from the copy kept.
    if args.elf.linking.incremental && !args.common.output.exists() && !driven_by_rustc(&args.common.inputs) {
        output_transaction.staging().prefer_fresh_sparse();
    }
    if input_context.cache_recorder().captures_inputs() {
        diagnostics.retain_warnings();
    }
    let result =
        link_inner(input_context, diagnostics, output_transaction, configuration, timer, execution, cache_commit)
            .with_kind(ErrorKind::MalformedInput);
    for text in diagnostics.take_retained_warnings() {
        if !input_cache::fast_relink_committed(input_context.cache_read()) {
            input_cache::note_warning(input_context.cache_recorder(), &text);
        }
    }
    let args = &configuration.view();
    if result.is_ok()
        && let Some(map) = &args.common.map_file
    {
        bald_relink_artifact::after_publish(input_context.cache_read(), &args.common.output, map, output_transaction);
    }
    result
}

fn link_inner<'arg: 'link, 'link>(
    input_context: &InputContext<'link>,
    diagnostics: &Diagnostics,
    output_transaction: &OutputTransaction,
    configuration: &mut LinkConfiguration<'_, 'arg>,
    timer: &mut Timer,
    execution: LinkExecution<'_>,
    cache_commit: input_cache::CacheCommit<'link>,
) -> Result<()> {
    let args = &configuration.view();
    let LinkExecution { runtime, layout_tuning, defer_pool, input_estimate, automatic_route } = execution;
    let automatic_route_deferred = input_estimate.is_none();
    // Side outputs (and a random build ID) make an invocation the null path
    // can't reproduce by doing nothing; such a link never stores a null key.
    // `.gdb_index` is built inside the output before the link completes, so
    // an unchanged output still carries it; only patches must rebuild it.
    if args.elf.diagnostics.print_map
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
        let fast_relink_check =
            if defer_bootstrap { FastRelinkCheck::PrecreatedPostPool } else { FastRelinkCheck::BootstrapPool };
        return link_full_two_stage(
            input_context,
            diagnostics,
            output_transaction,
            configuration,
            timer,
            cache_commit,
            TwoStageExecution {
                runtime,
                layout_tuning,
                input_estimate: estimate,
                compact_wide_arena: compact_wide_arena(args.common.inputs.len(), estimate, plan.bootstrap_workers),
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
        input_context,
        cache_commit,
        cached_elf_relink(input_context, args),
        &args.common.output,
        args.common.map_file.as_deref(),
        output_transaction,
        diagnostics,
        args.common.stats,
        timer,
    ) {
        return result;
    }
    // Once fast relinking declines, the full link needs its worker pool.
    let input_estimate = input_estimate.unwrap_or_else(|| {
        input_bytes_estimate(&args.common.inputs, pool::allows_automatic_route(runtime.workers, args.common.threads))
    });
    if input_estimate.bytes.is_none_or(|bytes| bytes >= 16 << 20) {
        bald_memory_advice::process_heap::advise();
    }
    if bald_elf_memory::may_defer_initial_heap(&args.common.inputs, input_estimate) {
        bald_memory_advice::process_heap::defer();
    }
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
            configuration,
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
        let builder = pool::sized_elf_builder(
            runtime.workers,
            args.common.threads,
            &args.common.inputs,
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
        let builder = builder.short_idle_search(short_search).skip_empty_stealers(skip_empty);
        let executor = if runtime.riscv64 {
            let seed = bald_input_arena_seed::riscv_arena_seed(
                input_context.storage(),
                &args.common.inputs,
                input_estimate,
                builder.get_num_threads(),
            );
            let startup_wait = pool::direct_startup_wait(short_search, builder.get_num_threads());
            pool::build_seeded(builder, seed, input_context.storage().is_one_shot(), startup_wait)?
        } else {
            pool::build_for_link(builder, input_context.storage().is_one_shot(), input_estimate.bytes)?
        };
        let compact_wide_arena =
            compact_wide_arena(args.common.inputs.len(), input_estimate, executor.current_num_threads());
        return input_context.retain_executor(executor).install(|| {
            link_full_scoped(
                input_context,
                diagnostics,
                output_transaction,
                configuration,
                FullLinkExecution { runtime, input_estimate, layout_tuning, compact_wide_arena },
                timer,
            )
        });
    }
    let compact_wide_arena = compact_wide_arena(args.common.inputs.len(), input_estimate, rayon::current_num_threads());

    link_full_scoped(
        input_context,
        diagnostics,
        output_transaction,
        configuration,
        FullLinkExecution { runtime, input_estimate, layout_tuning, compact_wide_arena },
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
    configuration: &mut LinkConfiguration<'_, 'arg>,
    execution: FullLinkExecution<'_>,
    timer: &mut Timer,
) -> Result<()> {
    // Caller-owned lanes and nested links already execute as pool workers.
    // The outer scope spawns no jobs; only outside callers need it to enter
    // a worker context before the link's own nested parallel operations.
    let mut run = || link_full(input_context, diagnostics, output_transaction, configuration, execution, timer);
    if rayon::current_thread_index().is_some() { run() } else { rayon::scope(|_| run()) }
}

fn link_full<'arg: 'link, 'link>(
    input_context: &InputContext<'link>,
    diagnostics: &Diagnostics,
    output_transaction: &OutputTransaction,
    configuration: &mut LinkConfiguration<'_, 'arg>,
    execution: FullLinkExecution<'_>,
    timer: &mut Timer,
) -> Result<()> {
    let args = &configuration.view();
    let FullLinkExecution { runtime, input_estimate, layout_tuning, compact_wide_arena } = execution;
    // Phase 1: mmap and expand inputs; run LTO if any input is IR and a
    // plugin is available (splicing the plugin's machine-code objects back
    // into the input list); then parse everything in parallel.
    timer.phase("startup");
    if args.elf.linking.incremental
        && let Some(cache) = input_context.cache_read().cache_path()
    {
        bald_output_retain::recycle(&args.common.output, cache);
    }
    input_context.storage().classify_gc_names(args.elf.layout.gc_sections);
    if let Some(script) = args.elf.dynamic.version_script.as_ref().filter(|script| script.classifies_by_name()) {
        let script = script.clone();
        input_context.storage().classify_names(Box::new(move |name| script.class_code(name)));
    }
    if args.elf.linking.ld_lld
        && args.elf.script.script_sections.is_none()
        && !args.elf.output_kind.is_relocatable()
        && bald_performance_policy::input::PRODUCTION
            .parse_section_hints(args.common.inputs.len(), input_estimate.bytes)
    {
        input_context
            .storage()
            .hint_sections(args.elf.layout.control.keep_text_section_prefix, bald_section_hints::hint);
    }
    input_context.storage().validate_lld_inputs(args.elf.linking.ld_lld);
    input_context.storage().set_relocatable_output(args.elf.output_kind.is_relocatable());
    let _compact_arena = compact_wide_arena
        .then(|| bald_input_storage::CompactArena::install_current_pool(input_context.storage()))
        .flatten();
    let workers = rayon::current_num_threads();
    let start_preparation = || {
        start_layout_prepopulate(
            &args.common.inputs,
            runtime.primed_sizes,
            input_estimate.bytes,
            output_transaction,
            &args.common.output,
            args.elf.output_kind.is_relocatable(),
            args.elf.layout.gc_sections,
            workers,
            args.common.strip_debug || args.common.strip_all,
            !args.elf.layout.gc_sections
                && args.common.icf == bald_args_common::IcfArg::None
                && !args.elf.linking.incremental,
        )
    };
    let deferred = defer_layout_prepopulate(args.common.inputs.len());
    let mut layout_prepopulate = if deferred { None } else { start_preparation()? };
    let mut expanded = expand_inputs(input_context, args, input_estimate.prefer_known_len)?;
    if deferred {
        layout_prepopulate = start_preparation()?;
    }
    timer.phase("expand");
    if expanded.scripts.iter().any(|script| !script.version.is_empty() || script.implicit_version.is_some()) {
        input_context.storage().invalidate_name_classes();
    }
    let scripted =
        bald_args_script::implicit_script_args_mut(configuration.common, configuration.elf, &mut expanded.scripts)?;
    let args = &configuration.view();
    let scripted = scripted.as_ref().map(|(common, elf)| LinkArgs { common, elf });
    if let Some(scripted) = &scripted
        && scripted.common.output != args.common.output
    {
        layout_prepopulate = None;
        output_transaction.discard(&args.common.output)?;
    }
    let args = scripted.as_ref().unwrap_or(args);
    let script = args.elf.script.script_sections.as_deref();
    bald_fast_relink_probe::veto_rename_for_script(input_context.cache_recorder(), script);
    let mut raw = expanded.units;
    append_implied_inputs(input_context, args, &mut raw)?;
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
        let pool = input_context.retain_executor(build_primed_route_pool(post_workers, runtime.riscv64)?);
        pool.install(|| {
            let prepared = prepare_link_expanded(
                input_context,
                diagnostics,
                output_transaction,
                args,
                timer,
                (raw, &expanded.input_positions),
                layout_prepopulate,
            )?;
            finish_link_expanded(input_context, diagnostics, output_transaction, args, timer, layout_tuning, prepared)
        })
    } else {
        let prepared = prepare_link_expanded(
            input_context,
            diagnostics,
            output_transaction,
            args,
            timer,
            (raw, &expanded.input_positions),
            layout_prepopulate,
        )?;
        finish_link_expanded(input_context, diagnostics, output_transaction, args, timer, layout_tuning, prepared)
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
    configuration: &mut LinkConfiguration<'_, 'arg>,
    timer: &mut Timer,
    cache_commit: input_cache::CacheCommit<'link>,
    execution: TwoStageExecution<'_>,
) -> Result<()> {
    let args = &configuration.view();
    let TwoStageExecution { runtime, layout_tuning, input_estimate, compact_wide_arena, plan, fast_relink_check } =
        execution;
    // Prime the post pool; matching widths may expand on it. Repeated-warm
    // links use it for stat proof and defer bootstrap until full work is needed.
    let mut precreated_post_pool =
        if plan.precreate_post { Some(build_primed_route_pool(plan.post_workers, runtime.riscv64)?) } else { None };
    timer.phase("startup");
    let one_shot = input_context.storage().is_one_shot();
    if matches!(fast_relink_check, FastRelinkCheck::PrecreatedPostPool) {
        let Some(post_pool) = precreated_post_pool.as_ref() else {
            anyhow::bail!("deferred bootstrap requires a precreated post pool")
        };
        let verdict = post_pool.install(|| cached_elf_relink(input_context, args));
        if let Some(result) = complete_fast_relink(
            input_context,
            cache_commit,
            verdict,
            &args.common.output,
            args.common.map_file.as_deref(),
            output_transaction,
            diagnostics,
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
    let bootstrap_pool = match precreated_post_pool.take_if(|_| plan.bootstrap_workers == plan.post_workers) {
        Some(pool) => pool,
        None => build_primed_route_pool(plan.bootstrap_workers, runtime.riscv64)?,
    };
    // Keep bootstrap construction out of the expansion sample.
    timer.phase("bootstrap-pool");
    if matches!(fast_relink_check, FastRelinkCheck::BootstrapPool) {
        let verdict = bootstrap_pool.install(|| cached_elf_relink(input_context, args));
        if let Some(result) = complete_fast_relink(
            input_context,
            cache_commit,
            verdict,
            &args.common.output,
            args.common.map_file.as_deref(),
            output_transaction,
            diagnostics,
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
    let start_preparation = || {
        start_layout_prepopulate(
            &args.common.inputs,
            runtime.primed_sizes,
            input_estimate.bytes,
            output_transaction,
            &args.common.output,
            args.elf.output_kind.is_relocatable(),
            args.elf.layout.gc_sections,
            plan.post_workers,
            args.common.strip_debug || args.common.strip_all,
            !args.elf.layout.gc_sections
                && args.common.icf == bald_args_common::IcfArg::None
                && !args.elf.linking.incremental,
        )
    };
    let deferred = defer_layout_prepopulate(args.common.inputs.len());
    let mut layout_prepopulate = if deferred { None } else { start_preparation()? };
    let (_compact_arena, expanded) = bootstrap_pool.install(|| {
        let compact_arena = compact_wide_arena
            .then(|| bald_input_storage::CompactArena::install_current_pool(input_context.storage()))
            .flatten();
        let expanded = expand_inputs(input_context, args, input_estimate.prefer_known_len);
        (compact_arena, expanded)
    });
    let mut expanded = expanded?;
    if deferred {
        layout_prepopulate = start_preparation()?;
    }
    if expanded.scripts.iter().any(|script| !script.version.is_empty() || script.implicit_version.is_some()) {
        input_context.storage().invalidate_name_classes();
    }
    let scripted =
        bald_args_script::implicit_script_args_mut(configuration.common, configuration.elf, &mut expanded.scripts)?;
    let args = &configuration.view();
    let scripted = scripted.as_ref().map(|(common, elf)| LinkArgs { common, elf });
    if let Some(scripted) = &scripted
        && scripted.common.output != args.common.output
    {
        layout_prepopulate = None;
        output_transaction.discard(&args.common.output)?;
    }
    let args = scripted.as_ref().unwrap_or(args);
    let script = args.elf.script.script_sections.as_deref();
    bald_fast_relink_probe::veto_rename_for_script(input_context.cache_recorder(), script);
    // Measure the fixed-width expansion itself before dropping its executor.
    // The following `expand` boundary preserves the routing objective: it is
    // still after bootstrap teardown, while this sample can diagnose whether
    // idle precreated post workers interfere with the actual input work.
    timer.phase("expand-work");
    let retain_bootstrap = plan.bootstrap_workers == plan.post_workers && precreated_post_pool.is_none();
    let mut retained_bootstrap_pool = if retain_bootstrap {
        Some(bootstrap_pool)
    } else {
        drop(bootstrap_pool);
        None
    };
    timer.phase("expand");

    let mut raw = expanded.units;
    append_implied_inputs(input_context, args, &mut raw)?;
    let (post_pool, refined) = if let Some(late) =
        plan.late_post.filter(|late| late.applies(args.common.inputs.len(), raw.len(), expanded.object_bytes))
    {
        let Some(speculative_pool) = precreated_post_pool.take().or_else(|| retained_bootstrap_pool.take()) else {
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
            (raw, &expanded.input_positions),
            layout_prepopulate,
        )?;
        if !refined {
            prepared.write_workers = plan.write_workers;
        }
        finish_link_expanded(input_context, diagnostics, output_transaction, args, timer, layout_tuning, prepared)
    })
}

#[cfg(test)]
mod tests;
/// What both link routes add after the command line's inputs: `.deplibs`
/// requests, and ppc64's `-Os` save/restore routines (a member, taken if
/// named).
fn append_implied_inputs<'link>(
    input_context: &InputContext<'link>,
    args: &LinkArgs<'_, '_>,
    raw: &mut Vec<bald_input_types::RawInput<'link>>,
) -> Result<()> {
    if !args.elf.output_kind.is_relocatable() {
        bald_ppc64_save_restore::append_member(input_context.storage(), raw)?;
    }
    Ok(())
}

/// Whether rustc runs this link (see `bald_output_retain::driven_by_rustc`).
fn driven_by_rustc(inputs: &[bald_args_common::Input<'_>]) -> bool {
    bald_output_retain::driven_by_rustc(inputs.iter().filter_map(|input| match (&input.kind, input.direct) {
        (bald_args_common::InputKind::File(std::borrow::Cow::Borrowed(path)), true) => Some(*path),
        _ => None,
    }))
}
