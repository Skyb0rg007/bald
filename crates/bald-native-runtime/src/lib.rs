use bald_args as args;
use bald_args_diagnostics::Diagnostics;
use bald_args_types::Args;
use bald_elf_types::Arch as ElfArch;
use bald_error::ErrorKind;
use bald_fast_relink_probe::direct_input_paths;
use bald_input_format::{Detection, InputFormat, detect_with_remap};
use bald_native_types::{CliFailure, Completion, Invocation, LinkExecution, LinkRequest, LinkRuntime, NativeBackend};
use bald_output_io::OutputTransaction;
use bald_pool as pool;
use bald_process_lifetime::LinkLifetime;
use bald_subprocess as subprocess;
use bald_timing::Timer;
/// Run one link with the expanded command line `argv` (no program name).
pub fn link(
    argv: &[&str],
    invocation: Invocation,
    target: Option<InputFormat>,
    backend: &impl NativeBackend,
) -> Result<Completion, CliFailure> {
    let _scope = if invocation.is_one_shot() {
        None
    } else {
        Some(
            bald_execution::Scope::enter(invocation.max_threads())
                .map_err(|e| CliFailure::categorized(ErrorKind::Environment, e, 1))?,
        )
    };
    // The last of these colours this link's errors.
    let color = argv
        .iter()
        .rev()
        .find_map(|arg| match *arg {
            "--color-diagnostics" => Some(true),
            "--no-color-diagnostics" => Some(false),
            _ => None,
        })
        .unwrap_or(false);
    bald_execution::install(|| run(argv, invocation, color, target, backend))
        .map_err(|e| CliFailure::categorized(ErrorKind::Environment, e, 1))?
        .map_err(|failure| failure.with_color(color))
}

use bald_native_types::help_for;

fn run(
    argv: &[&str],
    invocation: Invocation,
    color: bool,
    target: Option<InputFormat>,
    backend: &impl NativeBackend,
) -> Result<Completion, CliFailure> {
    let one_shot = invocation.is_one_shot();
    let timing_start = invocation.start();
    let diagnostics = Diagnostics::default();
    let parsed = match invocation.program() {
        Some(program) => args::parse_with_diagnostics_and_program(&diagnostics, argv.iter().copied(), Some(program)),
        None => args::parse_with_diagnostics(&diagnostics, argv.iter().copied()),
    };
    let mut parsed = match parsed {
        Ok(std::ops::ControlFlow::Continue(args)) => args,
        Ok(std::ops::ControlFlow::Break(text)) => {
            use std::io::Write as _;
            let text = help_for(text, target);
            if let Err(error) = std::io::stdout().lock().write_all(text.as_bytes()) {
                return Err(CliFailure::categorized(
                    ErrorKind::Environment,
                    anyhow::Error::new(error).context("cannot write command output"),
                    1,
                ));
            }
            return Ok(Completion::default());
        }
        Err(error) => return Err(error.into()),
    };
    // --verbose names each file the link opens, in the order it opens them,
    // as GNU ld does; parallel input loading would interleave the lines.
    if parsed.elf.linking.verbose {
        parsed.common.threads = Some(1);
    }
    parsed.common.threads = pool::effective_request(parsed.common.threads);
    if (parsed.macho.ld64_syntax
        || parsed.elf.linking.ld_lld
        || invocation.program().is_some_and(bald_args_spelling::names_ld_lld))
        && let Some(error) = parsed.elf.linking.lld_bracket_error.as_ref()
    {
        return Err(CliFailure::categorized(ErrorKind::InvalidInvocation, anyhow::anyhow!("{error}"), 1));
    }
    if parsed.elf.linking.ld_lld {
        // ld.lld needs a different cache key for the same arguments.
        parsed.elf.dynamic.aux_hash ^= 0x6c64_2e6c_6c64;
    } else {
        // GNU ld searches these for the libraries a shared library needs,
        // so a cached link made under other values is no match.
        // LD_RUN_PATH is also the output's run path when no -rpath is given.
        for var in [bald_env::Var::LdLibraryPath, bald_env::Var::LdRunPath] {
            let value = bald_env::get(var).map(|value| value.into_encoded_bytes());
            let hash = &mut parsed.elf.dynamic.aux_hash;
            *hash = hash.rotate_left(17) ^ value.as_deref().map_or(0, bald_args_values::fnv1a);
            if var == bald_env::Var::LdRunPath {
                parsed.elf.dynamic.run_path = value.map(|value| bald_input_file_name::encode(&value).into_owned());
            }
        }
        // lld's dynamic relocation format, which GNU ld knows nothing of.
        if let Some(rela) = parsed.elf.linking.z_flags.dynamic_rela.take() {
            let keyword = if rela { "rela" } else { "rel" };
            diagnostics.warn(format_args!("-z {keyword} ignored"));
        }
    }
    if !one_shot {
        // Only a one-shot process may fork or leave through a quick exit.
        parsed.common.fork = false;
        parsed.common.quick_exit = false;
    }
    // The output as the command line names it, which `redirect` may point
    // elsewhere: what a build's rules, and so `--dependency-file`, call it.
    let named_output = parsed.common.output.clone();
    // ld.lld, lld-link and ld64.lld 23 link an input that is the output:
    // they read their inputs before replacing the output's name.
    let lld = parsed.pe.lld_link || parsed.elf.linking.ld_lld || parsed.macho.ld64_syntax;
    let existing_output = (!lld).then(|| bald_special_output::OutputFile::existing(&parsed.common.output)).flatten();
    if let Some(input) =
        existing_output.as_ref().and_then(|output| bald_cache_path_policy::input_named_as_output(&parsed, output))
    {
        return Err(CliFailure::categorized(
            ErrorKind::InvalidInvocation,
            bald_special_output::OutputFile::error(&input),
            1,
        ));
    }
    // GNU ld writes through an output's symbolic link to no file (ld.lld and
    // lld-link replace it); a link to a regular file all of them replace.
    let follow = !parsed.pe.lld_link && !parsed.elf.linking.ld_lld;
    let redirect = bald_special_output::redirect(&mut parsed.common.output, follow)
        .map_err(|error| CliFailure::categorized(ErrorKind::Environment, error, 1))?;
    bald_env::check().map_err(invalid_environment)?;
    let worker_environment = bald_env::workers();
    // --verbose: the banner first, then every open the link attempts.
    if parsed.elf.linking.verbose {
        eprintln!("bald {}", env!("CARGO_PKG_VERSION"));
    }
    // --dependency-file: the linker is the only one who knows which archive
    // a -l resolved to, so the recording starts before any input is opened.
    // --reproduce needs the same list, for the same reason.
    let record_dependencies = parsed.common.dependency_file.is_some() || parsed.common.reproduce.is_some();
    // Install --remap-inputs before the first open it rewrites.
    let input_remap = parsed.elf.optimization.input_remap();
    // The argument hashes key only the relink cache, and hashing a large
    // command line costs milliseconds (Chrome: 1.9 MB), so skip it when the
    // cache is off.
    let mut cache_mode = bald_env::cache(redirect.is_some());
    // An output reached through a symbolic link keeps its cache beside the
    // name the build uses, not beside wherever the link points today.
    if matches!(cache_mode, bald_env::CacheMode::Default) && parsed.common.output != parsed.common.output_name {
        cache_mode = bald_env::default_cache_path(&parsed.common.output_name)
            .map_or(bald_env::CacheMode::Disabled, bald_env::CacheMode::Path);
    }
    let cache_paths = bald_cache_path_policy::native(&parsed, &cache_mode)
        .map_err(|error| CliFailure::categorized(ErrorKind::InvalidInvocation, error, 1))?;
    let mut failure_cleanup = bald_cache_path_policy::FailedOutput::new(
        (!lld && redirect.is_none()).then_some(named_output.as_path()),
        &cache_mode,
    );
    let hash_arguments = !matches!(cache_mode, bald_env::CacheMode::Disabled);
    let exe_arg_identity = hash_arguments.then(bald_relink_args::exe_identity).flatten();
    // RUSAGE_SELF resets in a forked child while the phase wall clock starts
    // at process entry, so capture pre-fork usage for the first phase.
    let capture_resources = parsed.common.stats || parsed.common.time_trace.is_some();
    #[cfg(unix)]
    let pre_fork_usage = (parsed.common.fork && capture_resources).then(bald_timing::own_usage);
    #[cfg(windows)]
    let pre_fork_usage: Option<bald_timing::Usage> = None;

    let arena_counter = capture_resources.then(|| std::sync::Arc::new(bald_arena_counter::ArenaCounter::new()));
    // The link before this one may still be writing the cache and the copy
    // of its output this one would patch.
    let began = std::time::Instant::now();
    let cache_file = match &cache_mode {
        bald_env::CacheMode::Disabled => None,
        bald_env::CacheMode::Default => bald_env::default_cache_path(&parsed.common.output),
        bald_env::CacheMode::Path(path) => Some(path.clone()),
    };
    // A build whose patches were refused links some times without a try:
    // all of those but the last as links no patch is asked of.
    let spaced = || bald_elf_replace_spaced::Record::of(cache_file.as_deref()).rests();
    if let Some(left) = (parsed.elf.linking.incremental && !parsed.common.relocatable).then(spaced).flatten() {
        parsed.elf.linking.incremental = false;
        if parsed.common.stats {
            eprintln!("bald: incremental link resting: {left} more links before one a patch may follow");
        }
    }
    if let Some(waited) = cache_file.as_deref().and_then(bald_teardown_marker::wait)
        && parsed.common.stats
    {
        eprintln!("bald: waited {:.3} ms for the previous link's teardown", waited.as_secs_f64() * 1e3);
    }
    // Fork before any threads exist: the parent returns to the build system
    // the moment the output is written; teardown happens in the child.
    // Windows starts a worker process instead (about 4 ms), worth it for
    // links of many inputs: Chromium's teardown took 1.9 s; a few objects'
    // costs less than the start. So do a few big inputs: Debug clang's
    // 140, of 5 GB, took 0.1 s. An incremental link also records its
    // patch state and caches after the output is done (~0.5 s there): the
    // build need not wait for them.
    let worth = parsed.common.inputs.len() >= 256
        || parsed.elf.linking.incremental
        || cfg!(windows)
            && direct_input_paths(&parsed.common.inputs)
                .filter_map(|path| std::fs::metadata(path).ok())
                .map(|metadata| metadata.len())
                .sum::<u64>()
                >= 256 << 20;
    let done_fd = if parsed.common.fork { subprocess::early_exit(&parsed.common.output, worth) } else { None };
    if done_fd.is_some() {
        bald_input_cache_io::output_digest::note_forked();
    }
    // Reserve a plugin process while the CLI is still single-threaded. Format
    // detection may itself start Rayon's lazy pool, so this must precede it.
    // Most GNU driver links name their plugin; raw .bc inputs also give a
    // cheap hint. IR discovered later in archives retains the safe exec path.
    #[cfg(target_os = "linux")]
    let _lto_process = if one_shot && lto_process_hint(&parsed, target) {
        // SAFETY: this is the CLI's pre-thread fork boundary above; embedded
        // links never enter it, and no plugin has been loaded for this link.
        unsafe { bald_lto_process::prepare(bald_lto_index::serve_session) }
    } else {
        None
    };
    let pre_fork_usage = done_fd.is_some().then_some(pre_fork_usage).flatten();
    let mut timer = Timer::new(
        parsed.common.stats,
        parsed.common.time_trace.is_some(),
        timing_start,
        pre_fork_usage,
        arena_counter.clone(),
    );
    // Build pools after fork; defer small pools until fast-relink checks.
    // Stay below the proof's parallel threshold so the serial check cannot
    // start Rayon's lazy global pool first.
    let defer_pool =
        bald_performance_policy::fast_relink::PRODUCTION.defer_pool_before_check(parsed.common.inputs.len());
    // /MACHINE is an explicit PE target whose library inputs may need
    // /LIBPATH lookup before any object is available to inspect.
    let (detection, elf_arch, elf_dense) = if parsed.pe.machine.is_some()
        || parsed.pe.lto_library.is_some()
        || parsed.pe.lto_cache.is_some()
        || parsed.pe.vfs_overlay.is_some()
    {
        (Detection::Recognized(InputFormat::Coff), None, false)
    } else {
        detect_with_remap(
            parsed.common.chroot.as_deref(),
            &parsed.common.inputs,
            &parsed.pe.definitions,
            input_remap.as_deref(),
            parsed.elf.linking.ld_lld,
        )
    };
    // RISC-V relaxation alternates serial planning with short parallel
    // assignment bursts. Skip epoch pinning for empty queues between those bursts.
    let riscv64_input = elf_arch.is_some_and(ElfArch::is_riscv);
    let bitcode_input = matches!(&detection, Detection::AmbiguousBitcode { .. });
    let input_format = match detection {
        Detection::Recognized(format) => format,
        // The ELF input layer recognizes GNU linker scripts.
        Detection::Unknown { .. } => {
            target.unwrap_or(if parsed.macho.arch.is_some() { InputFormat::Macho } else { InputFormat::Elf })
        }
        // lld-link searches /LIBPATH and LIB for a name the working
        // directory lacks (and tries `NAME.obj`); its loader reports it.
        Detection::Unreadable(_) if parsed.pe.lld_link => InputFormat::Coff,
        Detection::Unreadable(error) => {
            // PE-only options are diagnosed ahead of the I/O error.
            if bald_driver_reports::uses_pe_only_options(&parsed) {
                return Err(CliFailure::categorized(
                    ErrorKind::UnsupportedFeature,
                    bald_driver_reports::pe_only_options_error(&parsed),
                    1,
                ));
            }
            let (path, source) = error.into_parts();
            let source = anyhow::Error::new(source)
                .context(format!("cannot read input {} while detecting its format", path.display()));
            return Err(CliFailure::categorized(ErrorKind::Environment, source, 1));
        }
        Detection::AmbiguousBitcode { path } => {
            if let Some(target) = target {
                target
            } else if parsed.macho.lto_library.is_some() || parsed.macho.arch.is_some() {
                InputFormat::Macho
            } else if !parsed.pe.definitions.is_empty() || parsed.pe.lld_link {
                // An lld-link command line, which takes the machine from the
                // bitcode's triple as lld-link does.
                InputFormat::Coff
            } else if parsed.elf.linking.plugin.is_some()
                // An ELF emulation, or ld.lld's name: ld.lld takes bitcode's
                // target from the bitcode itself.
                || parsed.elf.optimization.emulation.is_some()
                || parsed.elf.linking.ld_lld
            {
                InputFormat::Elf
            } else {
                return Err(CliFailure::categorized(
                    ErrorKind::InvalidInvocation,
                    anyhow::anyhow!(
                        "cannot infer the target object format of raw LLVM bitcode {}; pass the target backend's plugin or architecture option",
                        path.display()
                    ),
                    1,
                ));
            }
        }
    };
    if let Some(target) = target
        && target != input_format
    {
        // Rejecting another format is not a failed link of the existing output.
        failure_cleanup.commit();
        return Err(CliFailure::categorized(
            ErrorKind::InvalidInvocation,
            anyhow::anyhow!("this executable links {target:?} inputs; detected {input_format:?}"),
            1,
        ));
    }
    let elf_input = input_format == InputFormat::Elf;
    // A long input list can hide large objects beyond the sampled size prefix.
    // Restore the arena before pool startup even when that sample looks small.
    if one_shot
        && (!elf_input
            || elf_dense
            || bitcode_input
            || parsed.elf.linking.plugin.is_some()
            || parsed.common.inputs.len() >= 64)
    {
        bald_memory_advice::process_heap::advise();
    }
    // A GNU-style ELF link that fails with options only ld.lld takes may
    // have been meant for ld.lld: say how to run bald as one.
    let lld_hint = elf_input && !parsed.elf.linking.ld_lld && parsed.elf.linking.lld_options;
    let linked = (move || -> Result<Completion, CliFailure> {
        let pe_route = (cfg!(windows) && input_format == InputFormat::Coff)
            .then(|| pool::pe_route(worker_environment, parsed.common.threads, parsed.common.inputs.len()))
            .flatten();
        let defer_pool = defer_pool && pe_route.is_none();
        let layout_tuning = if elf_input {
            let environment = bald_env::layout();
            bald_layout_options::Tuning { aarch64_branch_range: environment.aarch64_branch_range }
        } else {
            bald_layout_options::Tuning::default()
        };
        // Fixed-width Mach-O pools need no sampled input stats.
        let fixed_macho_pool = input_format == InputFormat::Macho
            && (!pool::allows_automatic_route(worker_environment, parsed.common.threads)
                || pool::threads(worker_environment, parsed.common.threads) <= 4);
        let allow_automatic_route =
            elf_input && pool::allows_automatic_route(worker_environment, parsed.common.threads);
        let input_estimate = if defer_pool || fixed_macho_pool || pe_route.is_some() {
            None
        } else {
            Some(bald_elf_estimate::input_bytes_estimate(&parsed.common.inputs, allow_automatic_route))
        };
        // Large links retain enough metadata to repay huge-page backing; small
        // links stay on ordinary magazines.
        let mut full_input_bytes = None;
        if one_shot && input_estimate.is_some_and(|estimate| estimate.bytes.is_none_or(|bytes| bytes >= 16 << 20)) {
            bald_memory_advice::process_heap::advise();
        }
        let mut primed_sizes = None;
        if elf_input
            && parsed.common.inputs.len() >= 64
            && input_estimate.and_then(|estimate| estimate.bytes).is_some_and(|bytes| bytes >= 16 << 20)
        {
            // The sampled estimate above stats at most 64 inputs; price them all.
            primed_sizes = bald_elf_estimate::prime_input_sizes(&parsed.common.inputs);
            let input_bytes = parsed
                .common
                .inputs
                .iter()
                .map(|input| bald_elf_estimate::input_size_estimate(primed_sizes.as_ref(), input))
                .fold(0u64, u64::saturating_add);
            full_input_bytes = Some(input_bytes);
            // Only one-shot links set process placement, memory and allocator policy.
            if allow_automatic_route && one_shot {
                pool::prefer_output_placement(input_bytes, parsed.common.inputs.len(), &parsed.common.output);
            }
            if one_shot {
                bald_memory_advice::configure(input_bytes);
                bald_memory_advice::process_heap::advise();
                // On x86-64, small metadata sets waste partially used huge magazines.
                if !cfg!(all(target_os = "linux", target_arch = "x86_64")) || input_bytes >= 256 << 20 {
                    bald_bumpalloc::prefer_huge_pages();
                }
            }
        }
        if allow_automatic_route && one_shot && parsed.elf.output_kind.is_shared() && parsed.elf.layout.gc_sections {
            parsed.common.threads = pool::fresh_hybrid_gc_shared_workers(
                parsed.common.inputs.len(),
                full_input_bytes,
                &parsed.common.output,
            );
        }
        let sized_threads = parsed.common.threads.or_else(|| {
            pool::full_input_single_workers_for_output(
                worker_environment,
                None,
                full_input_bytes,
                parsed.common.inputs.len(),
                &parsed.common.output,
            )
        });
        let automatic_route = input_estimate.and_then(|estimate| {
            elf_input
                .then(|| {
                    (allow_automatic_route && !estimate.small_dynamic_link)
                        .then(|| {
                            pool::automatic_route(
                                worker_environment,
                                sized_threads,
                                parsed.common.inputs.len(),
                                estimate.bytes,
                                &parsed.common.output,
                            )
                        })
                        .flatten()
                        .or_else(|| {
                            pool::explicit_wide_route(
                                worker_environment,
                                sized_threads,
                                parsed.common.inputs.len(),
                                estimate.bytes,
                            )
                        })
                })
                .flatten()
        });
        let storage = if one_shot {
            bald_input_storage::LinkStorage::new_one_shot()
        } else {
            bald_input_storage::LinkStorage::new()
        };
        let link_storage = LinkLifetime::new(
            match arena_counter {
                Some(counter) => storage.with_arena_counter(counter),
                None => storage,
            },
            one_shot,
        );
        let link_storage = link_storage.value();
        let initial_pool = if let Some(route) = pe_route {
            pool::build(worker_environment, Some(route.bootstrap_workers)).map(Some)
        } else if fixed_macho_pool && !defer_pool {
            if one_shot && pool::threads(worker_environment, parsed.common.threads) == 1 {
                pool::build_for_link(rayon::ThreadPoolBuilder::new().num_threads(1), true, None).map(Some)
            } else {
                pool::build(worker_environment, parsed.common.threads).map(Some)
            }
        } else if let Some(estimate) = input_estimate.filter(|_| automatic_route.is_none()) {
            let builder = pool::sized_builder(
                worker_environment,
                sized_threads,
                parsed.common.inputs.len(),
                estimate.bytes,
                estimate.two_direct_files,
                estimate.small_dynamic_link,
            );
            let short_search = riscv64_input
                && pool::short_direct_search(estimate.two_direct_files, estimate.bytes, builder.get_num_threads());
            let builder = builder.short_idle_search(short_search).skip_empty_stealers(riscv64_input);
            if riscv64_input {
                let seed = bald_input_arena_seed::riscv_arena_seed(
                    link_storage,
                    &parsed.common.inputs,
                    estimate,
                    builder.get_num_threads(),
                );
                let startup_wait = pool::direct_startup_wait(short_search, builder.get_num_threads());
                pool::build_seeded(builder, seed, one_shot, startup_wait).map(Some)
            } else {
                #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
                let builder = if one_shot
                    && elf_input
                    && full_input_bytes.is_some_and(|bytes| (1 << 30..2 << 30).contains(&bytes))
                    && (512..16384).contains(&parsed.common.inputs.len())
                    && matches!(builder.get_num_threads(), 16 | 32)
                {
                    arm_seeded_builder(builder, link_storage)
                } else {
                    builder
                };
                pool::build_for_cached_link(
                    builder,
                    one_shot && elf_input,
                    estimate.bytes,
                    &cache_mode,
                    &parsed.common.output,
                )
                .map(Some)
            }
        } else {
            Ok(None)
        };
        let initial_pool = initial_pool.map_err(|error| {
            CliFailure::categorized(
                ErrorKind::Environment,
                anyhow::Error::new(error).context("cannot create worker pool"),
                1,
            )
        })?;
        let pe_or_macho = matches!(input_format, InputFormat::Coff | InputFormat::Macho);
        let hashes = if hash_arguments {
            bald_relink_args::argument_hashes(
                argv,
                direct_input_paths(&parsed.common.inputs),
                parsed.relink_ignored_args.iter(),
                exe_arg_identity,
                parsed.elf.dynamic.aux_hash,
                pe_or_macho || parsed.elf.linking.incremental,
            )
        } else {
            bald_relink_args::ArgumentHashes::default()
        };
        let [args_hash, rename_args_hash, churn_args_hash] = if pe_or_macho {
            let coff = input_format == InputFormat::Coff;
            bald_relink_args::native_relink_hashes(
                hashes,
                coff,
                !parsed.pe.ignore_env,
                if coff { parsed.pe.timestamp } else { 0 },
            )
        } else if bald_fast_relink_probe::elf_input_names_matter(
            parsed.elf.script.script_sections.as_deref(),
            &parsed.elf.dynamic.exclude_libs,
            &parsed.elf.optimization.remap_inputs,
            &parsed.common.inputs,
        ) {
            [hashes.strict, hashes.strict, 0]
        } else {
            // An --incremental re-place adds and drops rustc's codegen units.
            let churn = if parsed.elf.linking.incremental { hashes.churn } else { 0 };
            [hashes.strict, hashes.rename, churn]
        };
        let mut cache_session = if input_format != InputFormat::Coff || parsed.elf.linking.incremental {
            bald_input_cache_state::open_for_output(
                link_storage,
                &cache_mode,
                &parsed.common.output,
                args_hash,
                rename_args_hash,
                churn_args_hash,
                input_format == InputFormat::Elf && parsed.elf.linking.incremental && !parsed.common.relocatable,
            )
        } else {
            None
        };
        let continuation = bald_relink_strategy::continuation::select(
            link_storage,
            &mut cache_session,
            &parsed,
            input_format,
            cache_paths.as_ref(),
        );
        let cache_session = cache_session.map(|s| s.with_chroot(parsed.common.chroot.as_deref()));
        let cache_handles = bald_input_cache_state::CacheHandles::new(cache_session.as_ref());
        let mut strategy = bald_relink_strategy::Strategy::begin(
            cache_handles.commit(),
            &parsed,
            input_format,
            cache_paths.as_ref(),
            link_storage,
            continuation,
        );
        let cache_handles = strategy.handles(cache_handles);
        if bald_driver_reports::reports_reading_inputs(&parsed) {
            bald_input_cache_state::veto_null(cache_handles.recorder());
        }
        let input_context = bald_input_load::InputContext::new(
            link_storage,
            cache_handles.recorder(),
            record_dependencies,
            parsed.elf.linking.verbose,
            input_remap,
        )
        .with_opened(strategy.take_opened())
        .with_script_memory(
            bald_script_types::memory::Memory::capture(parsed.elf.script.script_sections.as_deref()).map(|memory| {
                if parsed.elf.linking.ld_lld {
                    bald_script_types::memory::Order {
                        initial: None,
                        events: parsed
                            .elf
                            .script
                            .cli_script_order
                            .as_ref()
                            .map_or_else(Vec::new, |order| order.memory.clone()),
                    }
                } else {
                    bald_script_types::memory::Order { initial: Some(memory), events: Vec::new() }
                }
            }),
        )
        .with_lld(parsed.elf.linking.ld_lld)
        .without_script_search_dirs(parsed.elf.linking.no_standard_libraries)
        .with_diagnostics(&diagnostics)
        .with_trace_inputs(parsed.common.trace != 0)
        .with_archive_reports(parsed.elf.linking.ld_lld && parsed.elf.diagnostics.print_archive_stats.is_some())
        .with_report_names(
            parsed.common.map_file.is_some()
                || parsed.elf.script.script_sections.as_deref().is_some_and(|script| script.file_sensitive())
                || parsed.elf.diagnostics.print_map
                || parsed.elf.diagnostics.why_extract.is_some()
                || parsed.common.trace != 0,
        )
        .with_wrap(&parsed.elf.dynamic.wrap)
        .with_literal_input_mode(parsed.elf.script.literal_input_mode)
        .with_script_pages((parsed.elf.layout.max_page_size, parsed.elf.linking.z_flags.common_page_size))
        .with_default_library_dirs(
            elf_input && parsed.elf.linking.standard_library_dirs,
            parsed.elf.optimization.emulation,
        )
        .with_sysroot(parsed.elf.linking.sysroot.as_deref())
        .with_chroot(parsed.common.chroot.as_deref())
        .with_output(existing_output)
        .with_cache_paths(cache_paths)
        .with_read_cutoff(full_input_bytes, initial_pool.as_ref().map(rayon::ThreadPool::current_num_threads));
        let output_transaction = OutputTransaction::default();
        let execution = LinkExecution {
            runtime: LinkRuntime {
                workers: worker_environment,
                riscv64: riscv64_input,
                primed_sizes: primed_sizes.as_ref(),
            },
            layout_tuning,
            defer_pool,
            input_estimate,
            automatic_route,
        };
        let link_result = match initial_pool {
            Some(pool) => input_context.retain_executor(pool).install(|| {
                dispatch(
                    backend,
                    LinkRequest {
                        input_context: &input_context,
                        diagnostics: &diagnostics,
                        output_transaction: &output_transaction,
                        args: &mut parsed,
                        timer: &mut timer,
                        input_format,
                        pe_route,
                        execution,
                        cache_commit: cache_handles.commit(),
                    },
                )
            }),
            None => dispatch(
                backend,
                LinkRequest {
                    input_context: &input_context,
                    diagnostics: &diagnostics,
                    output_transaction: &output_transaction,
                    args: &mut parsed,
                    timer: &mut timer,
                    input_format,
                    pe_route,
                    execution,
                    cache_commit: cache_handles.commit(),
                },
            ),
        };
        #[cfg_attr(not(target_os = "linux"), expect(unused_mut))]
        let mut handoff = Completion::default();
        #[cfg(windows)]
        if parsed.common.stats {
            let (mib, ms, slow) = bald_alloc_pages::large_page_report();
            eprintln!(
                "bald: large pages: {mib} MiB in {ms:.1} ms{}",
                if slow { " (then too slow: stopped)" } else { "" }
            );
        }
        match link_result {
            Ok(()) => {
                strategy.linked(cache_handles.commit());
                // A null link or patch read none of the inputs it depends on.
                if bald_input_cache_state::fast_relink_committed(input_context.cache_read()) {
                    input_context.record_cached_dependencies();
                }
                let dependencies = input_context.dependencies();
                // Marked before the build is released, and so can link again.
                // By the path the next link looks under: a first link has
                // no cache yet to ask.
                let tearing_down = done_fd.and(cache_file.as_deref()).and_then(|cache| {
                    // A first link's output is not under its name yet: the
                    // time the link took says what its teardown is worth.
                    let size =
                        std::fs::metadata(&parsed.common.output).map_or(bald_teardown_marker::MIN_OUTPUT, |m| m.len());
                    bald_teardown_marker::hold(cache, size, began.elapsed())
                });
                let completion = bald_link_outcome::complete_link(
                    cache_handles.commit(),
                    &diagnostics,
                    &output_transaction,
                    &parsed,
                    &named_output,
                    argv,
                    &dependencies,
                    timer.samples(),
                    done_fd,
                    redirect.as_ref(),
                    elf_input,
                );
                let outputs = output_transaction.paths();
                // Only a committed generation may reach the cache below.
                let committed = match completion {
                    Ok(()) => output_transaction.commit().map_err(|failure| {
                        let error = bald_error::categorize(ErrorKind::Environment, failure.error);
                        (error, *failure.transaction)
                    }),
                    Err(error) => Err((error, output_transaction)),
                };
                let committed = match committed {
                    Ok(committed) => committed,
                    Err((error, transaction)) => {
                        bald_link_outcome::rollback_output_reporting(color, transaction, redirect.as_ref());
                        bald_link_outcome::disown_failed_commit(cache_handles.commit());
                        return Err(error.into());
                    }
                };
                // Working files of earlier links of these outputs killed outright.
                // Off the caller's path in the forked child; Windows asks the file
                // system for matching names only.
                if done_fd.is_some() || cfg!(windows) {
                    bald_output_stage::cleanup::sweep_leftovers(&outputs);
                }
                // Delete the renamed-aside previous output only after the parent
                // is released: freeing its pages is expensive on kernels with
                // init_on_free, and here it runs in the lingering child.
                for p in committed.take_superseded() {
                    bald_link_outcome::remove_file_after_success(&p);
                }
                // Retain after the cache settles the output for rustc's next link.
                let mut retain: Option<Box<dyn FnOnce() + Send>> = None;
                if elf_input
                    && let Some(cache) = cache_handles.commit().cache_path()
                    && bald_output_retain::driven_by_rustc(direct_input_paths(&parsed.common.inputs))
                {
                    let (output, cache) = (parsed.common.output.to_path_buf(), cache.to_owned());
                    if done_fd.is_some() {
                        let seal = bald_input_cache_state::published_seal(input_context.cache_read(), &output);
                        let unwritten = bald_input_cache_state::output_digests(input_context.cache_read())
                            .map_or_else(Vec::new, |digests| digests.unwritten().to_vec());
                        retain = Some(Box::new(move || {
                            bald_output_retain::retain_sealed(&output, &cache, seal, &unwritten);
                            bald_output_superseded::sweep(&output, &cache);
                        }));
                    } else {
                        input_context.defer(move |context| {
                            bald_output_retain::digest::retain_recorded(context, &output, &cache);
                            bald_output_superseded::sweep(&output, &cache);
                        });
                    }
                }
                if let Err(error) = strategy.finish(
                    cache_handles.commit(),
                    &input_context,
                    || direct_input_paths(&parsed.common.inputs).collect(),
                    dependencies,
                    done_fd.is_none(),
                    retain,
                ) {
                    bald_link_outcome::report_boundary_error(color, ErrorKind::InternalInvariant, error);
                }
                drop(tearing_down);
                if elf_input {
                    let workers = pool::threads(worker_environment, parsed.common.threads);
                    // A quick exit discards the inputs' pages together with its
                    // arenas: one parallel pass instead of two in a row.
                    #[cfg(target_os = "linux")]
                    if parsed.common.quick_exit {
                        handoff.quick_exit = Some((link_storage.clone(), workers, input_context.exit_input_chunks()));
                    }
                    #[cfg(target_os = "linux")]
                    let handed_off = handoff.quick_exit.is_some();
                    #[cfg(not(target_os = "linux"))]
                    let handed_off = false;
                    if !handed_off {
                        input_context.discard_input_pages(workers);
                    }
                }
            }
            Err(error) => {
                let remove_previous = parsed.elf.linking.ld_lld
                    && output_transaction.paths().iter().any(|path| path == &parsed.common.output);
                bald_link_outcome::rollback_output_reporting(color, output_transaction, redirect.as_ref());
                if remove_previous {
                    let _ = std::fs::remove_file(&parsed.common.output);
                }
                bald_link_outcome::disown_failed_commit(cache_handles.commit());
                // Write side reports for failed links too.
                let dependencies = input_context.dependencies();
                let report_transaction = OutputTransaction::default();
                if let Err(side) = bald_driver_reports::write_side_reports(
                    &diagnostics,
                    &report_transaction,
                    &parsed,
                    argv,
                    &dependencies,
                    timer.samples(),
                    elf_input,
                ) {
                    bald_link_outcome::report_boundary_error(color, ErrorKind::Environment, side);
                    bald_link_outcome::rollback_output_reporting(color, report_transaction, None);
                } else {
                    match report_transaction.commit() {
                        // The dropped transaction rolls back.
                        Err(failure) => {
                            bald_link_outcome::report_boundary_error(color, ErrorKind::Environment, failure.error)
                        }
                        Ok(committed) => {
                            for path in committed.take_superseded() {
                                bald_link_outcome::remove_file_after_success(&path);
                            }
                        }
                    }
                }
                return Err(error.into());
            }
        }
        Ok(handoff)
    })();
    if linked.is_ok() || linked.as_ref().is_err_and(|failure| bald_special_output::input_is_output(failure.error())) {
        failure_cleanup.commit();
    } else if linked.as_ref().is_err_and(|failure| bald_cache_path_policy::conflict::is(failure.error())) {
        failure_cleanup.preserve_cache();
    }
    linked.map_err(|failure| match lld_hint {
        true => failure.with_note(LLD_HINT),
        false => failure,
    })
}
/// The note a failed GNU-style link with ld.lld's options gives.
const LLD_HINT: &str = "this command line looks written for ld.lld; run bald through a \
                        symbolic link named ld.lld to follow ld.lld's rules";

#[cold]
#[inline(never)]
fn invalid_environment(error: bald_env::EnvError) -> CliFailure {
    CliFailure::new(bald_error::message(ErrorKind::InvalidInvocation, error.to_string()))
}

fn dispatch<'arg: 'link, 'link>(
    backend: &impl NativeBackend,
    request: LinkRequest<'arg, 'link, '_>,
) -> bald_error::Result<()> {
    validate_format_options(request.args, request.input_format)?;
    backend.link(request)
}

fn validate_format_options(args: &Args<'_>, input_format: InputFormat) -> bald_error::Result<()> {
    if input_format == InputFormat::Coff && args.elf.optimization.emulation.is_some() {
        return Err(bald_error::message(
            ErrorKind::UnsupportedFeature,
            "an ELF -m emulation cannot convert COFF inputs to ELF; use ELF objects for this emulation",
        ));
    }
    if !args.elf.script.script_targets.is_empty() && !matches!(input_format, InputFormat::Elf | InputFormat::Coff) {
        return Err(bald_error::message(
            ErrorKind::UnsupportedFeature,
            format!(
                "OUTPUT_FORMAT/OUTPUT_ARCH in a linker script constrains an ELF target; this link is {input_format:?}"
            ),
        ));
    }
    let script = &args.elf.script;
    if script.script_sections.is_some()
        && !script.defsyms_only
        && !matches!(input_format, InputFormat::Elf | InputFormat::Coff)
    {
        return Err(bald_error::message(
            ErrorKind::UnsupportedFeature,
            "a linker script's SECTIONS command is an ELF feature; this link is not ELF",
        ));
    }
    if let Some(be8) = args.elf.optimization.arm_be8
        && input_format != InputFormat::Elf
    {
        return Err(bald_error::message(
            ErrorKind::InvalidInvocation,
            format!(
                "--be{} applies to big-endian ARM ELF only; this link is {input_format:?}",
                if be8 { 8 } else { 32 }
            ),
        ));
    }
    Ok(())
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
#[cold]
#[inline(never)]
fn arm_seeded_builder(
    builder: rayon::ThreadPoolBuilder,
    storage: &bald_input_storage::LinkStorage,
) -> rayon::ThreadPoolBuilder {
    let workers = builder.get_num_threads();
    if !matches!(workers, 16 | 32) || !bald_memory_advice::arm_seed_page_size_supported() {
        return builder;
    }
    let groups: Option<Vec<_>> = (0..workers / 8)
        .map(|_| bald_input_storage::CompactArenaSeed::reserve_with_block(storage.clone(), 8, 8 << 20))
        .collect();
    let Some(groups) = groups else {
        return builder;
    };
    // Validate every region before consuming any of the shared advice quota.
    if groups.iter().any(|seed| !(seed.mapping_range().0 as usize).is_multiple_of(2 << 20)) {
        return builder;
    }
    for seed in &groups {
        let (address, bytes) = seed.mapping_range();
        // SAFETY: each seed retains a fresh aligned mapping. Advice changes
        // backing policy without reading, writing or discarding its contents.
        unsafe {
            bald_memory_advice::arena(address.cast(), bytes);
        }
    }
    let groups = std::sync::Arc::new(groups);
    builder.start_handler(move |index| {
        if let Some(seed) = groups.get(index / 8) {
            seed.install_worker(index % 8);
        }
    })
}

#[cfg(target_os = "linux")]
fn lto_process_hint(parsed: &Args<'_>, target: Option<InputFormat>) -> bool {
    if target.is_some_and(|format| format != InputFormat::Elf)
        || parsed.pe.lld_link
        || parsed.macho.ld64_syntax
        || parsed.macho.arch.is_some()
    {
        return false;
    }
    use bald_lto_control::ControlKind as Kind;
    let codegen = |options: &[String]| {
        !options.iter().any(|option| {
            option.starts_with("thinlto-index-only")
                || option == "emit-asm"
                || bald_lto_control::Control::is(option, &[Kind::EmitIndexFiles, Kind::EmitAsm, Kind::EmitLlvm])
        })
    };
    if !codegen(&parsed.elf.linking.plugin_opts) {
        return false;
    }

    let nongcc = |path: &str| {
        !std::path::Path::new(path).file_name().is_some_and(|name| name.to_string_lossy().contains("lto_plugin"))
    };
    parsed.elf.linking.plugin.as_deref().is_some_and(nongcc)
        || parsed.elf.linking.plugins.iter().any(|(path, options)| nongcc(path) && codegen(options))
        || parsed.common.inputs.iter().take(16).any(|input| {
            let path = match &input.kind {
                bald_args_common::InputKind::File(path) => std::path::Path::new(path.as_ref()),
                bald_args_common::InputKind::NativeFile(path) => path.as_path(),
                bald_args_common::InputKind::ScriptFile(_)
                | bald_args_common::InputKind::Lib(_)
                | bald_args_common::InputKind::Framework(_) => return false,
            };
            path.extension().is_some_and(|extension| extension == "bc")
        })
}

#[cfg(test)]
mod tests {
    use super::help_for;
    use bald_input_format::InputFormat;

    #[test]
    fn help_names_each_executable_and_keeps_libtools_targets_line() {
        let help = format!("{}\n", bald_args_values::HELP);
        for (target, title) in [
            (None, "bald — a fast linker for ELF, Mach-O, PE/COFF and WebAssembly\n"),
            (Some(InputFormat::Elf), "bald-elf — a fast ELF linker\n"),
            (Some(InputFormat::Macho), "bald-macho — a fast Mach-O linker\n"),
            (Some(InputFormat::Coff), "bald-pe — a fast PE/COFF linker\n"),
        ] {
            let text = help_for(help.clone(), target);
            assert!(text.starts_with(title), "{text}");
            let name = title.split(' ').next().unwrap();
            assert!(text.contains(&format!("\nUSAGE: {name} [OPTIONS]")), "{text}");
            assert!(text.contains(": supported targets: elf64-x86-64"), "{text}");
        }
        // Other informational output is left alone.
        let version = format!("{}\n", bald_args_values::VERSION);
        assert_eq!(help_for(version.clone(), Some(InputFormat::Coff)), version);
    }
}
