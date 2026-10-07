use bald_args as args;
use bald_args_diagnostics::Diagnostics;
use bald_args_types::Args;
use bald_elf::Arch as ElfArch;
use bald_error::ErrorKind;
use bald_fast_relink_probe::direct_input_paths;
use bald_input_format::{Detection, InputFormat, detect_with_elf_arch};
use bald_output_io::OutputTransaction;
use bald_pool as pool;
use bald_process_lifetime::ProcessLifetime;
use bald_response::Arguments;
use bald_subprocess as subprocess;
use bald_timing::Timer;
use std::sync::atomic::{AtomicBool, Ordering};
#[global_allocator]
static GLOBAL: bald_bumpalloc::Bump = bald_bumpalloc::Bump;
static COLOR_DIAGNOSTICS: AtomicBool = AtomicBool::new(false);

struct CliFailure {
    error: bald_error::Error,
    exit_code: i32,
}

impl CliFailure {
    fn new(error: bald_error::Error) -> Self {
        Self {
            error,
            exit_code: 1,
        }
    }

    fn categorized(kind: ErrorKind, error: impl Into<anyhow::Error>, exit_code: i32) -> Self {
        Self {
            error: bald_error::categorize(kind, error),
            exit_code,
        }
    }
}

impl From<bald_error::Error> for CliFailure {
    fn from(error: bald_error::Error) -> Self {
        Self::new(error)
    }
}

/// What a quick exit discards: the link's storage, its worker count, and
/// the read-only input ranges to discard with the arenas.
#[cfg(target_os = "linux")]
type ExitStorage = (bald_input_storage::LinkStorage, usize, Vec<(usize, usize)>);

#[cfg(target_os = "linux")]
static EXIT_STORAGE: std::sync::OnceLock<ExitStorage> = std::sync::OnceLock::new();

fn main() {
    if let Err(failure) = run() {
        report_error(&failure.error);
        std::process::exit(failure.exit_code);
    }
    #[cfg(target_os = "linux")]
    if let Some((storage, workers, inputs)) = EXIT_STORAGE.get() {
        // A loaded plugin may need exit handlers, which a heap discard skips.
        let plugin = bald_dynamic_library::library::any_opened();
        let heap = bald_bumpalloc::carved_range().filter(|_| !plugin);
        // SAFETY: all link jobs, reports and scoped drops are done; retained
        // pools and storage are never read again. Deferred teardown joins.
        unsafe {
            storage.exit_after_arena_cleanup(
                *workers,
                heap,
                inputs,
                bald_output_unmap::join_deferred,
            )
        }
    }
}

fn run() -> std::result::Result<(), CliFailure> {
    bald_memory_advice::clear_inherited_thp_disable();
    if let Err(error) = bald_gcc_lto_route::maybe_run_gcc_make_wrapper() {
        let exit_code = error.exit_code();
        return Err(CliFailure::categorized(
            ErrorKind::Environment,
            error,
            exit_code,
        ));
    }
    let timing_start = std::time::Instant::now();
    bald_bumpalloc::configure_one_shot_process();
    // The expanded command line is both parsed and hashed (keying the
    // null-link fast path).
    let diagnostics = Diagnostics::default();
    let arguments = Arguments::load()?;
    let argv: Vec<&str> = arguments.iter().collect();
    // mold's `bald -run COMMAND...`: does not return when it runs.
    bald_run_wrapper::exec_if_requested(argv.first().copied())
        .map_err(|error| CliFailure::categorized(ErrorKind::Environment, error, 1))?;
    bald_chroot::prescan(&argv);
    let wasm_program_name = std::env::args_os().next().is_some_and(|program| {
        matches!(
            std::path::Path::new(&program)
                .file_stem()
                .and_then(|name| name.to_str()),
            Some("wasm-ld" | "bald-wasm")
        )
    });
    if wasm_program_name
        || argv.first() == Some(&"--wasm")
        || argv
            .iter()
            .any(|arg| matches!(*arg, "-mwasm32" | "-mwasm64"))
        || argv.windows(2).any(|pair| {
            (pair == ["-m", "wasm32"] || pair == ["-m", "wasm64"]) || pair == ["-flavor", "wasm"]
        })
    {
        bald_bumpalloc::prefer_huge_pages();
        return bald_wasm::run_one_shot(&argv)
            .map_err(|error| CliFailure::categorized(ErrorKind::InvalidInvocation, error, 1));
    }
    for arg in &argv {
        if matches!(*arg, "--color-diagnostics" | "--no-color-diagnostics") {
            COLOR_DIAGNOSTICS.store(*arg == "--color-diagnostics", Ordering::Relaxed);
        }
    }
    let mut parsed = match args::parse_with_diagnostics(&diagnostics, argv.iter().copied()) {
        Ok(std::ops::ControlFlow::Continue(args)) => args,
        Ok(std::ops::ControlFlow::Break(text)) => {
            use std::io::Write as _;
            if let Err(error) = std::io::stdout().lock().write_all(text.as_bytes()) {
                return Err(CliFailure::categorized(
                    ErrorKind::Environment,
                    anyhow::Error::new(error).context("cannot write command output"),
                    1,
                ));
            }
            return Ok(());
        }
        Err(error) => return Err(error.into()),
    };
    bald_special_output::redirect(&mut parsed.common.output);
    let worker_environment = bald_env::workers();
    if worker_environment.invalid() {
        return Err(invalid_worker_count());
    }
    // --verbose: the banner first, then every open the link attempts.
    if parsed.elf.linking.verbose {
        eprintln!("bald {}", env!("CARGO_PKG_VERSION"));
    }
    // --dependency-file: the linker is the only one who knows which archive
    // a -l resolved to, so the recording starts before any input is opened.
    // --reproduce needs the same list, for the same reason.
    let record_dependencies =
        parsed.common.dependency_file.is_some() || parsed.common.reproduce.is_some();
    // --remap-inputs: installed before the first open, since that is what it
    // rewrites. Uses the same glob matcher as version scripts.
    let input_remap: Option<bald_input_load::Remap> =
        if parsed.elf.optimization.remap_inputs.is_empty() {
            None
        } else {
            let rules: Vec<(bald_version_script::Pattern, std::path::PathBuf)> = parsed
                .elf
                .optimization
                .remap_inputs
                .iter()
                .map(|(from, to)| {
                    (
                        bald_version_script::Pattern::parse(from),
                        std::path::PathBuf::from(to),
                    )
                })
                .collect();
            Some(Box::new(move |path: &std::path::Path| {
                let name = path.to_string_lossy();
                rules
                    .iter()
                    .find(|(from, _)| from.matches(name.as_bytes()))
                    .map(|(_, to)| to.clone())
            }))
        };
    // Rust gives every codegen object a fresh hash-bearing path after an
    // edit, so a second identity replaces direct input path tokens with a
    // marker. The cache still proves every renamed file's bytes; this identity
    // only proves that non-file arguments and input positions stayed fixed.
    // The hashes key only the relink cache, and hashing a large command line
    // costs milliseconds (Chrome: 1.9 MB), so skip it when the cache is off.
    let cache_mode = bald_env::cache();
    let hash_arguments = !matches!(cache_mode, bald_env::CacheMode::Disabled);
    let exe_arg_identity = hash_arguments
        .then(std::env::current_exe)
        .and_then(Result::ok)
        .and_then(|exe| std::fs::metadata(exe).ok())
        .map(|m| {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                [m.size(), m.mtime() as u64, m.mtime_nsec() as u64]
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                [m.file_size(), m.last_write_time() * 100, m.creation_time()]
            }
        });
    let (args_hash, rename_args_hash, stable_args_hash, churn_args_hash) = if !hash_arguments {
        (0, 0, 0, 0)
    } else {
        let mut strict = 0xCBF2_9CE4_8422_2325u64;
        let mut rename = strict;
        // Direct inputs by their stable names: renames only rustc's
        // per-link temporary directory, which a PE link names stably.
        let mut stable = strict;
        // The stable names without rustc's codegen-unit objects, whose set
        // changes as it repartitions a crate: a PE patch adds and removes
        // those objects itself.
        let mut churn = strict;
        let mut direct_inputs = direct_input_paths(&parsed.common.inputs);
        let mut next_direct = direct_inputs.next();
        for a in &argv {
            // GCC's driver passes the LTO plugin a fresh temp path every
            // invocation (-plugin-opt=-fresolution=/tmp/ccXXXXXX.res). The
            // resolution file is an output for the driver, not an input to
            // the link (and real LTO vetoes the fast paths anyway), so it
            // must not churn the args identity.
            if a.starts_with("-plugin-opt=-fresolution=") {
                continue;
            }
            // Neither changes the output: --stats must not make a relink full.
            if matches!(&a[..], "--stats" | "--no-fork") {
                continue;
            }
            let is_direct = next_direct
                .is_some_and(|input| input.as_ptr() == a.as_ptr() && input.len() == a.len());
            if is_direct {
                next_direct = direct_inputs.next();
            }
            for &b in a.as_bytes() {
                hash_byte(&mut strict, b);
            }
            let named = if is_direct {
                bald_input_name::stable_input_name(a)
            } else {
                std::borrow::Cow::Borrowed(&a[..])
            };
            for &b in named.as_bytes() {
                hash_byte(&mut stable, b);
            }
            hash_byte(&mut stable, 0);
            if !(is_direct && named.ends_with(".rcgu.o")) {
                for &b in named.as_bytes() {
                    hash_byte(&mut churn, b);
                }
                hash_byte(&mut churn, 0);
            }
            if is_direct {
                // 0xff cannot occur in a UTF-8 command argument, so this is
                // unambiguous with a literal path. Input count and position
                // remain represented by one marker and terminator per token.
                hash_byte(&mut rename, 0xff);
            } else {
                for &b in a.as_bytes() {
                    hash_byte(&mut rename, b);
                }
            }
            hash_byte(&mut strict, 0);
            hash_byte(&mut rename, 0);
        }
        // Include the linker executable's size and mtime so upgrades invalidate
        // cached output. As with input files, identical size and mtime are
        // indistinguishable within the cache's stat-based trust boundary.
        if let Some(identity) = exe_arg_identity {
            for v in identity {
                for b in v.to_le_bytes() {
                    hash_byte(&mut strict, b);
                    hash_byte(&mut rename, b);
                    hash_byte(&mut stable, b);
                    hash_byte(&mut churn, b);
                }
            }
        }
        (
            strict ^ parsed.elf.dynamic.aux_hash,
            rename ^ parsed.elf.dynamic.aux_hash,
            stable ^ parsed.elf.dynamic.aux_hash,
            churn ^ parsed.elf.dynamic.aux_hash,
        )
    };
    // RUSAGE_SELF resets in a forked child while the phase wall clock starts
    // at process entry, so capture pre-fork usage for the first phase.
    let capture_resources = parsed.common.stats || parsed.common.time_trace.is_some();
    #[cfg(unix)]
    let pre_fork_usage = (parsed.common.fork && capture_resources).then(bald_timing::own_usage);
    #[cfg(windows)]
    let pre_fork_usage: Option<bald_timing::Usage> = None;

    let arena_counter =
        capture_resources.then(|| std::sync::Arc::new(bald_arena_counter::ArenaCounter::new()));

    // Fork before any threads exist: the parent returns to the build system
    // the moment the output is written; teardown happens in the child.
    bald_output_stage::cleanup::remove_working_files_on_interrupt();
    let done_fd = if parsed.common.fork {
        subprocess::fork_early_exit(&parsed.common.output)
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
    // Pools are built after the fork (threads do not survive it). Building
    // one costs more than a small project's whole null link, so below the
    // cutoff the pool waits until the fast-relink check has run. The cutoff
    // sits under the cache proof's own parallel threshold, so the serial check
    // cannot start Rayon's lazy global pool first.
    let defer_pool = bald_performance_policy::fast_relink::PRODUCTION
        .defer_pool_before_check(parsed.common.inputs.len());
    // /MACHINE is an explicit PE target whose library inputs may need
    // /LIBPATH lookup before any object is available to inspect.
    let (detection, elf_arch) = if parsed.pe.machine.is_some()
        || parsed.pe.lto_library.is_some()
        || parsed.pe.lto_cache.is_some()
    {
        (Detection::Recognized(InputFormat::Coff), None)
    } else {
        detect_with_elf_arch(&parsed.common.inputs, &parsed.pe.definitions)
    };
    // RISC-V relaxation alternates serial planning with short parallel
    // assignment bursts. Skip epoch pinning for empty queues between those bursts.
    let riscv64_input = elf_arch.is_some_and(ElfArch::is_riscv);
    let input_format = match detection {
        Detection::Recognized(format) => format,
        // Plain text may be a GNU linker script, which the ELF input layer
        // recognizes.
        Detection::Unknown { .. } => InputFormat::Elf,
        Detection::Unreadable(error) => {
            // PE-only options are diagnosed ahead of the I/O error.
            if bald_driver_reports::uses_pe_only_options(&parsed) {
                return Err(CliFailure::categorized(
                    ErrorKind::UnsupportedFeature,
                    bald_driver_reports::pe_only_options_error(),
                    1,
                ));
            }
            let (path, source) = error.into_parts();
            let source = anyhow::Error::new(source).context(format!(
                "cannot read input {} while detecting its format",
                path.display()
            ));
            return Err(CliFailure::categorized(ErrorKind::Environment, source, 1));
        }
        Detection::AmbiguousBitcode { path } => {
            if parsed.macho.lto_library.is_some() || parsed.macho.arch.is_some() {
                InputFormat::Macho
            } else if !parsed.pe.definitions.is_empty() {
                InputFormat::Coff
            } else if parsed.elf.linking.plugin.is_some() {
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
    let elf_input = input_format == InputFormat::Elf;
    let pe_route = (cfg!(windows) && input_format == InputFormat::Coff)
        .then(|| {
            pool::pe_route(
                worker_environment,
                parsed.common.threads,
                parsed.common.inputs.len(),
            )
        })
        .flatten();
    let defer_pool = defer_pool && pe_route.is_none();
    let layout_tuning = if elf_input {
        let environment = bald_env::layout();
        bald_layout_options::Tuning {
            aarch64_branch_range: environment.aarch64_branch_range,
        }
    } else {
        bald_layout_options::Tuning::default()
    };
    // Mach-O uses the estimate only to size the initial pool; when the width
    // is fixed, skip the up to 64 stats it costs.
    let fixed_macho_pool = input_format == InputFormat::Macho
        && (!pool::allows_automatic_route(worker_environment, parsed.common.threads)
            || pool::threads(worker_environment, parsed.common.threads) <= 4);
    let allow_automatic_route =
        elf_input && pool::allows_automatic_route(worker_environment, parsed.common.threads);
    let input_estimate = if defer_pool || fixed_macho_pool || pe_route.is_some() {
        None
    } else {
        Some(bald_elf_estimate::input_bytes_estimate(
            &parsed.common.inputs,
            allow_automatic_route,
        ))
    };
    // Large links retain enough metadata to repay huge-page backing; small
    // links stay on ordinary magazines.
    let mut full_input_bytes = None;
    if elf_input
        && parsed.common.inputs.len() >= 64
        && input_estimate
            .and_then(|estimate| estimate.bytes)
            .is_some_and(|bytes| bytes >= 16 << 20)
    {
        // The sampled estimate above stats at most 64 inputs; price them all.
        bald_elf_estimate::prime_input_sizes(&parsed.common.inputs);
        let input_bytes = parsed
            .common
            .inputs
            .iter()
            .map(bald_elf_estimate::input_size_estimate)
            .fold(0u64, u64::saturating_add);
        full_input_bytes = Some(input_bytes);
        if allow_automatic_route {
            pool::prefer_output_placement(
                input_bytes,
                parsed.common.inputs.len(),
                &parsed.common.output,
            );
        }
        bald_memory_advice::configure(input_bytes);
        bald_bumpalloc::prefer_huge_pages();
    }
    let sized_threads = parsed.common.threads.or_else(|| {
        pool::full_input_single_workers(
            worker_environment,
            None,
            full_input_bytes,
            parsed.common.inputs.len(),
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
    let link_storage = ProcessLifetime::new(
        arena_counter.map_or_else(bald_input_storage::LinkStorage::new_one_shot, |counter| {
            bald_input_storage::LinkStorage::new_one_shot().with_arena_counter(counter)
        }),
    );
    let link_storage = link_storage.value();
    let initial_pool = if let Some(route) = pe_route {
        pool::build(worker_environment, Some(route.bootstrap_workers)).map(Some)
    } else if fixed_macho_pool && !defer_pool {
        pool::build(worker_environment, parsed.common.threads).map(Some)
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
            && pool::short_direct_search(
                estimate.two_direct_files,
                estimate.bytes,
                builder.get_num_threads(),
            );
        let builder = builder
            .short_idle_search(short_search)
            .skip_empty_stealers(riscv64_input);
        if riscv64_input {
            let seed = bald_elf_memory::riscv_arena_seed(
                link_storage,
                &parsed.common.inputs,
                estimate,
                builder.get_num_threads(),
            );
            let startup_wait = pool::direct_startup_wait(short_search, builder.get_num_threads());
            pool::build_seeded(builder, seed, true, startup_wait).map(Some)
        } else {
            builder.build().map(Some)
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
    let (args_hash, rename_args_hash, churn_args_hash) =
        if matches!(input_format, InputFormat::Coff | InputFormat::Macho) {
            let (mut strict, mut rename) = if input_format == InputFormat::Coff {
                (args_hash, stable_args_hash)
            } else {
                (args_hash, rename_args_hash)
            };
            let mut churn = churn_args_hash;
            // Native worker discovery depends on the search environment even
            // with an explicit libLTO. File probes cover installation/replacement.
            for value in [
                Some(std::ffi::OsString::from(
                    if input_format == InputFormat::Coff {
                        "PE-relink-v1"
                    } else {
                        "MachO-relink-v1"
                    },
                )),
                std::env::var_os("PATH"),
                std::env::var_os("BALD_LTO_ADAPTER"),
                std::env::current_exe().ok().map(|p| p.into_os_string()),
                std::env::current_dir().ok().map(|p| p.into_os_string()),
                (input_format == InputFormat::Coff && !parsed.pe.ignore_env)
                    .then(|| std::env::var_os("LIB"))
                    .flatten(),
            ] {
                if let Some(value) = value {
                    for &b in value.as_encoded_bytes() {
                        hash_byte(&mut strict, b);
                        hash_byte(&mut rename, b);
                        hash_byte(&mut churn, b);
                    }
                }
                hash_byte(&mut strict, 0);
                hash_byte(&mut rename, 0);
                hash_byte(&mut churn, 0);
            }
            // PE PDB module names include input paths, so the only renames a
            // PE relink accepts are those its stable input names hide.
            (strict, rename, churn)
        } else {
            (args_hash, rename_args_hash, 0)
        };
    let cache_session = if input_format != InputFormat::Coff || parsed.elf.linking.incremental {
        bald_input_cache_state::open_for_output(
            link_storage,
            &cache_mode,
            &parsed.common.output,
            args_hash,
            rename_args_hash,
            churn_args_hash,
            input_format == InputFormat::Elf
                && parsed.elf.linking.incremental
                && !parsed.common.relocatable
                && parsed.common.icf == Default::default(),
        )
    } else {
        None
    };
    let cache_handles = bald_input_cache_state::CacheHandles::new(cache_session.as_ref());
    let input_context = bald_input_load::InputContext::new(
        link_storage,
        cache_handles.recorder(),
        record_dependencies,
        parsed.elf.linking.verbose,
        input_remap,
    )
    .with_sysroot(parsed.elf.linking.sysroot.as_deref())
    .with_read_cutoff(
        full_input_bytes,
        initial_pool
            .as_ref()
            .map(rayon::ThreadPool::current_num_threads),
    );
    let output_transaction = OutputTransaction::default();
    let execution = bald_elf_driver::LinkExecution {
        runtime: bald_elf_driver::LinkRuntime {
            workers: worker_environment,
            riscv64: riscv64_input,
        },
        layout_tuning,
        defer_pool,
        input_estimate,
        automatic_route,
    };
    let link_result = match initial_pool {
        Some(pool) => input_context.retain_executor(pool).install(|| {
            link(
                &input_context,
                &diagnostics,
                &output_transaction,
                &parsed,
                &mut timer,
                input_format,
                pe_route,
                execution,
                cache_handles.commit(),
            )
        }),
        None => link(
            &input_context,
            &diagnostics,
            &output_transaction,
            &parsed,
            &mut timer,
            input_format,
            pe_route,
            execution,
            cache_handles.commit(),
        ),
    };
    match link_result {
        Ok(()) => {
            let dependencies = input_context.dependencies();
            let completion = complete_link(
                cache_handles.commit(),
                &diagnostics,
                &output_transaction,
                &parsed,
                &argv,
                &dependencies,
                timer.samples(),
                done_fd,
            );
            if let Err(error) = completion {
                rollback_output_reporting(&output_transaction);
                return Err(error.into());
            }
            let outputs = output_transaction.paths();
            if let Err(error) = output_transaction.commit() {
                report_boundary_error(ErrorKind::Environment, error);
            }
            // Working files of earlier links of these outputs killed outright.
            // Off the caller's path in the forked child; Windows asks the file
            // system for matching names only.
            if done_fd.is_some() || cfg!(windows) {
                bald_output_stage::cleanup::sweep_leftovers(&outputs);
            }
            // Delete the renamed-aside previous output only after the parent
            // is released: freeing its pages is expensive on kernels with
            // init_on_free, and here it runs in the lingering child.
            for p in output_transaction.take_superseded() {
                remove_file_after_success(&p);
            }
            let cache_commit = cache_handles.commit();
            let direct_inputs = if bald_input_cache_state::needs_direct_inputs(cache_commit) {
                direct_input_paths(&parsed.common.inputs).collect()
            } else {
                Vec::new()
            };
            // Refresh the relink cache, also off the critical path.
            // Persistence is best-effort.
            match bald_input_cache_state::finish_recording(cache_commit, direct_inputs) {
                Ok(finalized) => {
                    bald_input_cache_store::persist_best_effort(finalized, done_fd.is_none());
                }
                Err(error) => report_boundary_error(ErrorKind::InternalInvariant, error),
            }
            bald_input_cache_store::finalize_output_best_effort(cache_commit);
            input_context.run_deferred();
            if elf_input {
                let workers = pool::threads(worker_environment, parsed.common.threads);
                // A quick exit discards the inputs' pages together with its
                // arenas: one parallel pass instead of two in a row.
                #[cfg(target_os = "linux")]
                let handed_off = parsed.common.quick_exit
                    && EXIT_STORAGE
                        .set((
                            link_storage.clone(),
                            workers,
                            input_context.exit_input_chunks(),
                        ))
                        .is_ok();
                #[cfg(not(target_os = "linux"))]
                let handed_off = false;
                if !handed_off {
                    input_context.discard_input_pages(workers);
                }
            }
        }
        Err(error) => {
            rollback_output_reporting(&output_transaction);
            // A failed link is the one worth reproducing, so side reports
            // are still written.
            let dependencies = input_context.dependencies();
            let report_transaction = OutputTransaction::default();
            if let Err(side) = bald_driver_reports::write_side_reports(
                &diagnostics,
                &report_transaction,
                &parsed,
                &argv,
                &dependencies,
                timer.samples(),
            ) {
                report_boundary_error(ErrorKind::Environment, side);
                rollback_output_reporting(&report_transaction);
            } else if let Err(error) = report_transaction.commit() {
                report_boundary_error(ErrorKind::Environment, error);
            } else {
                for path in report_transaction.take_superseded() {
                    remove_file_after_success(&path);
                }
            }
            return Err(error.into());
        }
    }
    Ok(())
}

/// One FNV-1a step.
fn hash_byte(h: &mut u64, b: u8) {
    *h = (*h ^ b as u64).wrapping_mul(0x0000_0100_0000_01B3);
}

#[cold]
#[inline(never)]
fn invalid_worker_count() -> CliFailure {
    CliFailure::new(bald_error::message(
        ErrorKind::InvalidInvocation,
        "invalid RAYON_NUM_THREADS: expected a positive integer",
    ))
}

#[expect(
    clippy::too_many_arguments,
    reason = "completion consumes independent reporting and transaction capabilities"
)]
fn complete_link(
    cache_commit: bald_input_cache_state::CacheCommit<'_>,
    diagnostics: &Diagnostics,
    output_transaction: &OutputTransaction,
    args: &Args<'_>,
    argv: &[&str],
    dependencies: &[std::path::PathBuf],
    phases: &[bald_timing::PhaseSample],
    done_fd: Option<i32>,
) -> bald_error::Result<()> {
    use bald_error::ResultExt as _;

    bald_input_cache_state::validate_recording(cache_commit)
        .with_kind(ErrorKind::InternalInvariant)?;
    bald_driver_reports::write_side_reports(
        diagnostics,
        output_transaction,
        args,
        argv,
        dependencies,
        phases,
    )
    .with_kind(ErrorKind::Environment)?;
    // Written before the caller is released so the build sees it on completion.
    if let Some(path) = &args.common.dependency_file {
        bald_elf_driver_inputs::write_dependency_file(
            path,
            &args.common.output,
            dependencies,
            output_transaction,
        )
        .with_kind(ErrorKind::Environment)?;
    }
    if args.common.fatal_warnings && diagnostics.warnings() > 0 {
        let warnings = diagnostics.warnings();
        return Err(bald_error::message(
            ErrorKind::MalformedInput,
            format!("{warnings} warning(s) treated as errors (--fatal-warnings)"),
        ));
    }
    // Rename the finished outputs into place before anything reads them by
    // name, and before the build system is told the link is done.
    output_transaction
        .publish()
        .with_kind(ErrorKind::Environment)?;
    bald_special_output::finish().with_kind(ErrorKind::Environment)?;
    bald_input_cache_store::settle_output_before_release(cache_commit);
    if let Some(fd) = done_fd {
        subprocess::notify_parent(fd)
            .map_err(|error| anyhow::Error::new(error).context("cannot signal completed link"))
            .with_kind(ErrorKind::Environment)?;
    }
    bald_special_output::discard();
    Ok(())
}

fn rollback_output_reporting(transaction: &OutputTransaction) {
    bald_special_output::discard();
    if let Err(error) = transaction.rollback() {
        report_boundary_error(
            ErrorKind::Environment,
            error.context("cannot clean up failed output"),
        );
    }
}

fn report_error(error: &bald_error::Error) {
    let kind = bald_error::kind(error);
    if COLOR_DIAGNOSTICS.load(Ordering::Relaxed) {
        eprintln!("bald: \x1b[1;31merror[{}]:\x1b[0m {error:#}", kind.code());
    } else {
        eprintln!("bald: error[{}]: {error:#}", kind.code());
    }
}

fn report_boundary_error(default_kind: ErrorKind, error: impl Into<anyhow::Error>) {
    report_error(&bald_error::categorize(default_kind, error));
}

/// Successful forked links reach this point after stdout/stderr and the
/// parent-completion pipe have been closed. Cleanup must remain off the
/// caller-visible path, and there is deliberately no channel left to report it.
fn remove_file_after_success(path: &std::path::Path) {
    let _cleanup_result = std::fs::remove_file(path);
}

#[expect(
    clippy::too_many_arguments,
    reason = "backend dispatch keeps the cache commit capability explicit instead of hiding it in a context bag"
)]
fn link<'arg: 'link, 'link>(
    input_context: &bald_input_load::InputContext<'link>,
    diagnostics: &Diagnostics,
    output_transaction: &OutputTransaction,
    args: &Args<'arg>,
    timer: &mut Timer,
    input_format: InputFormat,
    pe_route: Option<bald_pool_policy::PeRoute>,
    execution: bald_elf_driver::LinkExecution,
    cache_commit: bald_input_cache_state::CacheCommit<'link>,
) -> bald_error::Result<()> {
    let elf_args = bald_args_elf::LinkArgs {
        common: &args.common,
        elf: &args.elf,
    };
    if !args.elf.script.script_targets.is_empty() && input_format != InputFormat::Elf {
        return Err(bald_error::message(
            ErrorKind::UnsupportedFeature,
            format!(
                "OUTPUT_FORMAT/OUTPUT_ARCH in a linker script constrains an ELF target; this link is {input_format:?}"
            ),
        ));
    }
    if args.elf.script.script_sections.is_some() && input_format != InputFormat::Elf {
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
    // Mach-O and COFF skip the ELF fast-path check, so a deferred pool is
    // entered before handing either one off.
    match input_format {
        InputFormat::Macho => {
            let request = bald_macho_driver::LinkRequest {
                inputs: &args.common.inputs,
                lib_dirs: &args.common.lib_dirs,
                output: &args.common.output,
                output_transaction,
                // ld64 names the entry exactly; empty means `_main`.
                entry: if args.common.entry_explicit {
                    &args.common.entry
                } else {
                    ""
                },
                strip_all: args.common.strip_all,
                strip_debug: args.common.strip_debug,
                discard_locals: args.common.discard_locals,
                icf: args.common.icf,
                shared: args.common.shared,
                soname: args.common.soname.as_deref(),
                relocatable: args.common.relocatable,
                rpaths: &args.common.rpath,
                init: args.common.init.as_deref(),
                map_file: args.common.map_file.as_deref(),
                trace: args.common.trace,
                why_load: args.macho.why_load,
                llvm_options: &args.common.llvm_options,
                options: &args.macho,
                undefined: &args.elf.dynamic.undefined,
                static_executable: args.elf.linking.static_mode,
                widen_pool: pool::allows_automatic_route(
                    execution.runtime.workers,
                    args.common.threads,
                ),
                stats: args.common.stats,
                incremental: args.elf.linking.incremental,
            };
            let run = || {
                bald_macho_driver::link(input_context, cache_commit, diagnostics, request, timer)
            };
            return if execution.defer_pool {
                pool::install_one_shot(
                    pool::build(execution.runtime.workers, args.common.threads)
                        .map_err(|error| bald_error::categorize(ErrorKind::Environment, error))?,
                    run,
                )
            } else {
                run()
            };
        }
        InputFormat::Coff => {
            let mut request = bald_pe_driver_types::LinkRequest {
                worker_route: pe_route,
                inputs: &args.common.inputs,
                lib_dirs: &args.common.lib_dirs,
                output: &args.common.output,
                output_transaction,
                entry: &args.common.entry,
                shared: args.common.shared,
                image_base: args.common.image_base,
                allow_multiple_definition: args.common.allow_multiple_def,
                llvm_options: &args.common.llvm_options,
                options: &args.pe,
                gc_sections: args.elf.layout.gc_sections,
                icf: match args.common.icf {
                    bald_args_common::IcfArg::None => bald_pe_write_plan::IcfMode::None,
                    bald_args_common::IcfArg::Safe => bald_pe_write_plan::IcfMode::Safe,
                    bald_args_common::IcfArg::All => bald_pe_write_plan::IcfMode::All,
                },
                incremental: args.elf.linking.incremental,
            };
            if let Some(result) = bald_pe_driver_relink::relink::try_relink(
                input_context,
                cache_commit,
                &request,
                args.common.stats,
                timer,
            ) {
                return result;
            }
            // Price only cold deferred Linux links: cache hits avoid metadata
            // probes and explicit worker settings remain authoritative.
            if cfg!(target_os = "linux")
                && execution.defer_pool
                && pool::allows_automatic_route(execution.runtime.workers, args.common.threads)
            {
                let estimate = bald_elf_estimate::input_bytes_estimate(&args.common.inputs, false);
                request.worker_route = pool::pe_small_route(
                    execution.runtime.workers,
                    args.common.threads,
                    args.common.inputs.len(),
                    estimate.bytes,
                );
            }
            let workers = request.worker_route.map(|route| route.bootstrap_workers);
            let run = || bald_pe_driver::link(input_context, cache_commit, request, timer);
            return if execution.defer_pool {
                pool::install_one_shot(
                    pool::build(execution.runtime.workers, workers.or(args.common.threads))
                        .map_err(|error| bald_error::categorize(ErrorKind::Environment, error))?,
                    run,
                )
            } else {
                run()
            };
        }
        InputFormat::Elf => {
            if args.macho.lto_adapter.is_some() {
                return Err(bald_error::message(
                    ErrorKind::UnsupportedFeature,
                    "--lto-adapter is not supported for ELF; use --plugin to select the LTO plugin",
                ));
            }
        }
    }
    if bald_driver_reports::uses_pe_only_options(args) {
        return Err(bald_driver_reports::pe_only_options_error());
    }
    bald_elf_driver::link(
        input_context,
        diagnostics,
        output_transaction,
        &elf_args,
        timer,
        execution,
        cache_commit,
    )
}
