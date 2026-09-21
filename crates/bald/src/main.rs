use bald_args as args;
use bald_args_diagnostics::Diagnostics;
use bald_args_types::Args;
use bald_elf::Arch as ElfArch;
use bald_error::ErrorKind;
use bald_fast_relink_probe::direct_input_paths;
use bald_input_format::Detection;
use bald_input_format::InputFormat;
use bald_input_format::detect_with_elf_arch;
use bald_output_io::OutputTransaction;
use bald_pool as pool;
use bald_process_lifetime::ProcessLifetime;
use bald_response::Arguments;
use bald_route as route;
use bald_subprocess as subprocess;
use bald_timing::Timer;
#[global_allocator]
static GLOBAL: bald_bumpalloc::Bump = bald_bumpalloc::Bump;
static COLOR_DIAGNOSTICS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

use anyhow::Result as AnyResult;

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

#[cfg(target_os = "linux")]
static EXIT_STORAGE: std::sync::OnceLock<(bald_input_storage::LinkStorage, usize)> =
    std::sync::OnceLock::new();

fn main() {
    if let Err(failure) = run() {
        report_error(&failure.error);
        std::process::exit(failure.exit_code);
    }
    #[cfg(target_os = "linux")]
    if let Some((storage, workers)) = EXIT_STORAGE.get() {
        // SAFETY: run returned after all link jobs, reports and scoped drops.
        // ProcessLifetime retains idle pools and storage; nothing reads their
        // arena data again, and this call never returns to link code.
        unsafe { storage.exit_after_arena_cleanup(*workers) }
    }
}

fn run() -> std::result::Result<(), CliFailure> {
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
    // Collect the expanded command line once: args::parse consumes it, and
    // its hash (with aux-input content folded in after parse) keys the
    // null-link fast path.
    let diagnostics = Diagnostics::default();
    let arguments = Arguments::load()?;
    let argv: Vec<&str> = arguments.iter().collect();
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
            COLOR_DIAGNOSTICS.store(
                *arg == "--color-diagnostics",
                std::sync::atomic::Ordering::Relaxed,
            );
        }
    }
    let parsed = match args::parse_with_diagnostics(&diagnostics, argv.iter().copied()) {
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
    let worker_environment = bald_env::workers();
    if worker_environment.invalid() {
        return Err(invalid_worker_count());
    }
    let route_config = route::Config::new(bald_env::route());
    // --verbose: the banner first, then every open the link attempts.
    if parsed.elf.linking.verbose {
        eprintln!("bald {}", env!("CARGO_PKG_VERSION"));
    }
    // --print-output-format: the name of what this link would write.
    // -w/--no-warnings, before anything can warn.
    // --dependency-file: the linker is the only one who knows which archive
    // a -l resolved to, so the recording starts before any input is opened.
    // --reproduce needs the same list, for the same reason.
    let record_dependencies =
        parsed.common.dependency_file.is_some() || parsed.common.reproduce.is_some();
    // --remap-inputs: installed before the first open, since that is what it
    // rewrites. The glob is the same matcher version scripts and
    // --compress-sections use, so one spelling of `*` serves the whole
    // command line.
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
    // edit. Keep a second command identity which replaces only DIRECT input
    // path tokens with an impossible UTF-8 marker. The cache still proves
    // every renamed file's bytes before using it; this identity merely proves
    // that all non-file arguments and every input position stayed fixed.
    let exe_arg_identity = std::env::current_exe()
        .and_then(std::fs::metadata)
        .ok()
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
    let (args_hash, rename_args_hash) = {
        let mut strict = 0xCBF2_9CE4_8422_2325u64;
        let mut rename = strict;
        let hash_byte =
            |h: &mut u64, b: u8| *h = (*h ^ b as u64).wrapping_mul(0x0000_0100_0000_01B3);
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
            let is_direct = next_direct
                .is_some_and(|input| input.as_ptr() == a.as_ptr() && input.len() == a.len());
            if is_direct {
                next_direct = direct_inputs.next();
            }
            for &b in a.as_bytes() {
                hash_byte(&mut strict, b);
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
        // The LINKER is an input to the link. Without this, upgrading bald
        // and relinking unchanged sources takes the null path — the stored
        // proof covers every input file, every library-search probe and the
        // output's own stat, but said nothing about the binary that produced
        // it — and the build keeps the PREVIOUS bald's output. Found the hard
        // way: a change to which symbols reach .symtab appeared to produce
        // nondeterministic output, when in fact the first link had null-linked
        // to the old bytes.
        //
        // Identity is the executable's size and mtime, the same stat-based
        // standard the cache already applies to input files (a rewrite with
        // identical size AND identical nanosecond mtime is indistinguishable
        // — documented in the trust boundary, and not a case that occurs for
        // a compiler-produced binary).
        // `current_exe`, not /proc/self/exe: there is no /proc on macOS, so
        // this silently folded in nothing there and the exact failure the
        // comment above describes — relinking with an upgraded bald and
        // getting the previous binary's output — happened on every macOS
        // build. Cost several debugging sessions before it was spotted.
        if let Some(identity) = exe_arg_identity {
            for v in identity {
                for b in v.to_le_bytes() {
                    hash_byte(&mut strict, b);
                    hash_byte(&mut rename, b);
                }
            }
        }
        (
            strict ^ parsed.elf.dynamic.aux_hash,
            rename ^ parsed.elf.dynamic.aux_hash,
        )
    };
    // Preserve the coordinator's startup resources before a measurement-enabled
    // fork. RUSAGE_SELF resets in the child, although the phase wall clock
    // deliberately starts at process entry. Without this offset the first
    // phase omitted argument parsing and other pre-fork CPU/fault work.
    let capture_resources =
        parsed.common.stats || route_config.enabled() || parsed.common.time_trace.is_some();
    #[cfg(unix)]
    let pre_fork_usage = (parsed.common.fork && capture_resources).then(bald_timing::own_usage);
    #[cfg(windows)]
    let pre_fork_usage: Option<bald_timing::Usage> = None;

    let arena_counter =
        capture_resources.then(|| std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)));

    // Fork before any threads exist: the parent returns to the build system
    // the moment the output is written; teardown happens in the child.
    let done_fd = if parsed.common.fork {
        subprocess::fork_early_exit()
    } else {
        None
    };
    let pre_fork_usage = done_fd.is_some().then_some(pre_fork_usage).flatten();
    let mut timer = Timer::new(
        parsed.common.stats,
        route_config.enabled(),
        parsed.common.time_trace.is_some(),
        timing_start,
        pre_fork_usage,
        arena_counter.clone(),
    );
    // After the fork (threads do not survive it), before any rayon use.
    //
    // Building the pool costs ~0.25 ms plus ~25 us per thread, and on a null
    // link of a small project that is nearly the whole link: the fast-path
    // check itself measures 0.074 ms on a 3-input link against 0.59 ms to
    // build a 12-thread pool it then barely uses. Below the cutoff the pool
    // waits until the check has had its say, so an unchanged small project
    // relinks without ever spawning a worker.
    //
    // The cutoff sits under the one in the fast-relink cache proof, which only
    // reaches for rayon at 64 files or more; below that the check is serial
    // and cannot trigger Rayon's lazy global executor before Bald enters its
    // explicitly sized local one.
    // Above the cutoff the check's parallel stat sweep is worth far more
    // than the pool costs — 2000 inputs measure 0.67 ms parallel against
    // 2.34 ms serial.
    let defer_pool = bald_performance_policy::fast_relink::PRODUCTION
        .defer_pool_before_check(parsed.common.inputs.len());
    // ELF links with no explicit width may select the automatic two-stage
    // route. Mach-O and COFF retain their established single pool.
    // Detect once and carry the answer through policy selection and backend
    // dispatch. The old pair of boolean probes reopened the same first input
    // here and then repeated both probes inside `link`.
    // /MACHINE is an explicit PE target. Its library inputs can require
    // /LIBPATH lookup before any concrete object is available to inspect.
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
    let riscv64_input = elf_arch == Some(ElfArch::Riscv64);
    let input_format = match detection {
        Detection::Recognized(format) => format,
        // Plain text can be a GNU linker script. The ELF input layer owns
        // that content-level decision, so weak/unknown evidence retains the
        // established ELF fallback.
        Detection::Unknown { .. } => InputFormat::Elf,
        Detection::Unreadable(error) => {
            // Backend-only options have a stable diagnostic even when no
            // input header is available to select a backend. Preserve that
            // argument contract before reporting the independent I/O error.
            if uses_pe_only_options(&parsed) {
                return Err(CliFailure::categorized(
                    ErrorKind::UnsupportedFeature,
                    pe_only_options_error(),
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
    // Mach-O only consumes this estimate while sizing the initial pool. If
    // the pool is explicit, or the machine has at most the four-worker floor,
    // no byte total can change that decision. Avoid up to 64 path-based stats
    // before opening the same object files on the hot macOS link path.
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
    // Large non-GC links retain enough symbol and section metadata to repay
    // huge-page backing. Keep small links and the established GC route on
    // ordinary magazines. Price all named inputs only on this large route to
    // avoid requesting huge pages beyond the available high-order memory.
    let mut full_input_bytes = None;
    if elf_input
        && !parsed.elf.layout.gc_sections
        && parsed.common.inputs.len() >= 64
        && input_estimate
            .and_then(|estimate| estimate.bytes)
            .is_some_and(|bytes| bytes >= 16 << 20)
    {
        let input_bytes = parsed
            .common
            .inputs
            .iter()
            .map(bald_elf_estimate::input_size_estimate)
            .fold(0u64, u64::saturating_add);
        full_input_bytes = Some(input_bytes);
        if allow_automatic_route {
            pool::prefer_output_placement(input_bytes, &parsed.common.output);
        }
        bald_memory_advice::configure(input_bytes);
        bald_bumpalloc::prefer_huge_pages();
    }
    let sized_threads = parsed
        .common
        .threads
        .or_else(|| pool::full_input_single_workers(worker_environment, None, full_input_bytes));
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
        let skip_empty = riscv64_input;
        let builder = builder
            .short_idle_search(short_search)
            .skip_empty_stealers(skip_empty);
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
    let (args_hash, rename_args_hash) =
        if matches!(input_format, InputFormat::Coff | InputFormat::Macho) {
            let (mut strict, mut rename) = (args_hash, rename_args_hash);
            let hash_byte =
                |h: &mut u64, b: u8| *h = (*h ^ b as u64).wrapping_mul(0x0000_0100_0000_01B3);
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
                    }
                }
                hash_byte(&mut strict, 0);
                hash_byte(&mut rename, 0);
            }
            // PE PDB module names include input paths, so positional renames
            // require a fresh link even when their object bytes are unchanged.
            (
                strict,
                if input_format == InputFormat::Coff {
                    strict
                } else {
                    rename
                },
            )
        } else {
            (args_hash, rename_args_hash)
        };
    let cache_session = if input_format != InputFormat::Coff || parsed.elf.linking.incremental {
        let cache_mode = bald_env::cache();
        bald_input_cache_state::open_for_output(
            link_storage,
            &cache_mode,
            &parsed.common.output,
            args_hash,
            rename_args_hash,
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
    );
    let output_transaction = OutputTransaction::default();
    let execution = bald_elf_driver::LinkExecution {
        runtime: bald_elf_prepare::LinkRuntime {
            workers: worker_environment,
            route: &route_config,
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
            output_transaction.commit();
            // Delete the renamed-aside previous output only AFTER the parent
            // is released: evicting its pages zeroes them on kernels with
            // init_on_free, which measured ~40% of the link's CPU when it
            // ran concurrently with the write phase. Here it happens in the
            // lingering teardown child, invisible to the build.
            for p in output_transaction.take_superseded() {
                remove_file_after_success(&p);
            }
            let cache_commit = cache_handles.commit();
            let direct_inputs = if bald_input_cache_state::needs_direct_inputs(cache_commit) {
                direct_input_paths(&parsed.common.inputs).collect()
            } else {
                Vec::new()
            };
            // Refresh the warm-relink hash cache — also in the lingering
            // child, so no link ever pays the write on its critical path.
            // Cache persistence is explicitly best-effort: rewrite when
            // inputs or arguments changed, otherwise just re-stamp the
            // output identity used by the null-link path.
            match bald_input_cache_state::finish_recording(cache_commit, direct_inputs) {
                Ok(finalized) => bald_input_cache_store::persist_best_effort(finalized),
                Err(error) => report_boundary_error(ErrorKind::InternalInvariant, error),
            }
            bald_input_cache_store::finalize_output_best_effort(cache_commit);
            if elf_input && !parsed.elf.layout.gc_sections {
                let workers = pool::threads(worker_environment, parsed.common.threads);
                input_context.discard_input_pages(workers);
                #[cfg(target_os = "linux")]
                let _ = EXIT_STORAGE.set((link_storage.clone(), workers));
            }
        }
        Err(error) => {
            rollback_output_reporting(&output_transaction);
            // A link that failed is exactly the one worth reproducing
            // elsewhere, so the tar and the trace are written before the
            // error takes the process down.
            let dependencies = input_context.dependencies();
            let report_transaction = OutputTransaction::default();
            if let Err(side) = write_side_reports(
                &diagnostics,
                &report_transaction,
                &parsed,
                &argv,
                &dependencies,
                timer.samples(),
            ) {
                report_boundary_error(ErrorKind::Environment, side);
                rollback_output_reporting(&report_transaction);
            } else {
                report_transaction.commit();
                for path in report_transaction.take_superseded() {
                    remove_file_after_success(&path);
                }
            }
            return Err(error.into());
        }
    }
    Ok(())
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
    write_side_reports(
        diagnostics,
        output_transaction,
        args,
        argv,
        dependencies,
        phases,
    )
    .with_kind(ErrorKind::Environment)?;
    // --dependency-file: the make rule, written before the caller is released
    // so the build system finds it the moment the link is reported done.
    if let Some(path) = &args.common.dependency_file {
        bald_elf_driver_inputs::write_dependency_file(
            path,
            &args.common.output,
            dependencies,
            output_transaction,
        )
        .with_kind(ErrorKind::Environment)?;
    }
    // --fatal-warnings: the link ran, but a link that warned did not succeed.
    if args.common.fatal_warnings && diagnostics.warnings() > 0 {
        let warnings = diagnostics.warnings();
        return Err(bald_error::message(
            ErrorKind::MalformedInput,
            format!("{warnings} warning(s) treated as errors (--fatal-warnings)"),
        ));
    }
    if let Some(fd) = done_fd {
        subprocess::notify_parent(fd)
            .map_err(|error| anyhow::Error::new(error).context("cannot signal completed link"))
            .with_kind(ErrorKind::Environment)?;
    }
    Ok(())
}

fn rollback_output_reporting(transaction: &OutputTransaction) {
    if let Err(error) = transaction.rollback() {
        report_boundary_error(
            ErrorKind::Environment,
            error.context("cannot clean up failed output"),
        );
    }
}

fn report_error(error: &bald_error::Error) {
    let kind = bald_error::kind(error);
    if COLOR_DIAGNOSTICS.load(std::sync::atomic::Ordering::Relaxed) {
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
    execution: bald_elf_driver::LinkExecution<'_>,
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
    // Mach-O and COFF do not go through the ELF fast-path check below, so a
    // deferred pool has to be entered before handing either one off.
    // A SECTIONS command is an ELF layout: the Mach-O and PE backends have
    // no place to apply one, and applying nothing quietly would produce an
    // image that ignores what the script asked for.
    if args.elf.script.script_sections.is_some() && input_format != InputFormat::Elf {
        return Err(bald_error::message(
            ErrorKind::UnsupportedFeature,
            "a linker script's SECTIONS command is an ELF feature; this link is not ELF",
        ));
    }
    match input_format {
        InputFormat::Macho => {
            let request = bald_macho_driver::LinkRequest {
                inputs: &args.common.inputs,
                lib_dirs: &args.common.lib_dirs,
                output: &args.common.output,
                output_transaction,
                entry: &args.common.entry,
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
            let mut request = bald_pe_driver_relink::LinkRequest {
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
            if !args.common.llvm_options.is_empty() || args.macho.lto_adapter.is_some() {
                return Err(bald_error::message(
                    ErrorKind::UnsupportedFeature,
                    "use --plugin-opt for ELF LTO backend options",
                ));
            }
        }
    }
    if uses_pe_only_options(args) {
        return Err(pe_only_options_error());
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

fn uses_pe_only_options(args: &Args<'_>) -> bool {
    args.pe.pdb.is_some()
        || args.pe.out_implib.is_some()
        || args.pe.output_def.is_some()
        || args.pe.export_all_symbols
        || !args.pe.exports.is_empty()
        || !args.pe.definitions.is_empty()
}

fn pe_only_options_error() -> bald_error::Error {
    bald_error::message(
        ErrorKind::UnsupportedFeature,
        "--pdb/--out-implib/--output-def/--export-all-symbols/--export and /DEF require a PE/COFF link",
    )
}

/// The reports that describe the link rather than change it: the phase trace
/// and the reproduction tar. Both are written after the link, wherever it
/// ended.
fn write_side_reports(
    diagnostics: &Diagnostics,
    output_transaction: &OutputTransaction,
    args: &Args<'_>,
    argv: &[&str],
    dependencies: &[std::path::PathBuf],
    phases: &[bald_timing::PhaseSample],
) -> AnyResult<()> {
    if let Some(path) = &args.common.time_trace {
        bald_timing::write_time_trace(
            path,
            args.common.time_trace_granularity,
            phases,
            output_transaction,
        )?;
    }
    if let Some(path) = &args.common.reproduce {
        bald_reproduce::write(
            path,
            &args.common.output,
            &args.common.aux_files,
            dependencies.iter().cloned(),
            argv,
            env!("CARGO_PKG_VERSION"),
            output_transaction,
            |file, error| {
                diagnostics.warn(format_args!(
                    "--reproduce: cannot read {}: {error}",
                    file.display()
                ));
            },
        )?;
    }
    Ok(())
}
